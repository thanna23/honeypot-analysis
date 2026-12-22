"""Building blocks that work on plain lists of Cowrie events (dicts).

No pandas and no file paths here, on purpose: the same functions are used by
the offline scripts (load.py, classify.py, make_sample.py) and will be used by
the live pipeline, where a Lambda receives a small batch of new log lines from
S3 and only has the standard library (and geoip2) to work with.
"""
import json
import re
from collections import Counter

# --- reading -----------------------------------------------------------------

def parse_lines(lines):
    """Turn Cowrie JSON lines into a list of event dicts.

    Blank lines and lines that aren't a JSON object (e.g. a line cut in half
    at the end of a chunk) are skipped instead of stopping the whole batch.
    """
    events = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict):
            events.append(event)
    return events


# --- my own test sessions ----------------------------------------------------

def parse_my_ips(value):
    """My own IPs from a comma-separated string (the MY_IPS setting).

    127.0.0.1 is always included: those are my tests from the server itself.
    """
    value = value or ""
    return {"127.0.0.1"} | {ip.strip() for ip in value.split(",") if ip.strip()}


def drop_mine(events, exclude_ips):
    """Remove events that came from one of my own IPs."""
    return [e for e in events if e.get("src_ip") not in exclude_ips]


# --- values never to publish ---------------------------------------------------

def parse_hidden_terms(value):
    """Words that must never be published, from a comma-separated string (the
    HIDDEN_TERMS setting, kept out of the repo like MY_IPS).

    For values that look like someone's real secrets rather than bot noise,
    e.g. a real password for another server tried against the honeypot.
    """
    value = value or ""
    return {t.strip().lower() for t in value.split(",") if t.strip()}


def is_hidden(value, terms):
    """True if the value contains one of the hidden terms (case ignored)."""
    text = str(value).lower()
    return any(term in text for term in terms)


# --- masking IPs before anything is published ---------------------------------

# an IPv4 address; group 1 keeps the first two parts
IPV4 = re.compile(r"\b(\d{1,3}\.\d{1,3})\.\d{1,3}\.\d{1,3}\b")


def mask(value):
    """Mask every IPv4 address in a value (strings, and lists/dicts of them).

    185.220.101.7 -> 185.220.x.x
    """
    if isinstance(value, str):
        return IPV4.sub(r"\1.x.x", value)
    if isinstance(value, list):
        return [mask(v) for v in value]
    if isinstance(value, dict):
        return {k: mask(v) for k, v in value.items()}
    return value  # numbers and booleans can't contain an IP


def anonymize(event):
    """Mask every IP in an event and hide the sensor name."""
    event = mask(event)
    if "sensor" in event:
        event["sensor"] = "honeypot"  # e.g. ip-172-31-44-174 -> honeypot
    return event


# --- attack classification ---------------------------------------------------

# Each rule is (label, keywords). A session gets the label if any of its
# commands contains one of the keywords.
# Checked in order: the first matching rule wins, so the most specific
# (and most serious) behaviour goes first. For example a session that
# downloads xmrig with curl is a "crypto-miner", not a "malware download".
RULES = [
    ("crypto-miner", ["xmrig", "miner"]),                  # mining software
    ("persistence", ["authorized_keys"]),                  # adds their SSH key as a backdoor
    ("malware download", ["wget", "curl", "tftp"]),        # fetches a file from the internet
    ("reconnaissance", ["uname", "/proc/cpuinfo", "free -m", "whoami", "/etc/passwd"]),  # looks around the system
]

# commands that fetch a file, used for the separate "downloaded" flag
DOWNLOAD_KEYWORDS = ["wget", "curl", "tftp"]


def label_commands(commands):
    """Return one label for a list of commands from a single session."""
    # join all the session's commands into one lowercase string to search
    text = " ".join(commands).lower()
    for label, keywords in RULES:
        if any(k in text for k in keywords):
            return label
    # ran commands, but none matched a rule (e.g. only "ls" or "exit")
    return "other"


def tried_download(commands):
    """True if any command fetches a file (whatever the session's label)."""
    text = " ".join(commands).lower()
    return any(k in text for k in DOWNLOAD_KEYWORDS)


def group_sessions(events):
    """Group events by session id, keeping their order: {session: [events]}."""
    sessions = {}
    for e in events:
        sessions.setdefault(e.get("session"), []).append(e)
    return sessions


def summarize_session(events):
    """Classify one session from its events.

    Returns a dict (session, src_ip, n_commands, attack_type, downloaded),
    or None if the session ran no commands.
    """
    commands = [e.get("input") or "" for e in events
                if e.get("eventid") == "cowrie.command.input"]
    if not commands:
        return None
    return {
        "session": events[0].get("session"),
        "src_ip": events[0].get("src_ip"),
        "n_commands": len(commands),
        "attack_type": label_commands(commands),
        "downloaded": tried_download(commands),
    }


# --- counting, for the dashboard ---------------------------------------------

LOGIN_EVENTS = {"cowrie.login.failed", "cowrie.login.success"}


def clean_command(text):
    """Trim a command, cut long junk to 60 characters and mask IPs in it.

    Same cleaning as stats.py, plus masking: commands can contain target
    lists or download URLs with third-party IPs, which must never be published.
    """
    return mask((text or "").strip()[:60])


def count_events(events, country=None):
    """Count a batch of events, per day, ready to be added to running totals.

    Returns a Counter keyed by (day, metric, key), e.g.
        ("2026-11-24", "connections", "")          -> 12
        ("2026-11-24", "hour", "11")               -> 5
        ("2026-11-24", "country", "United States") -> 4
        ("2026-11-24", "password", "123456")       -> 2
    Counters from different batches can simply be added together.

    `country` is a function ip -> country name (geo.country); without it
    no country counts are made. Usernames, passwords and commands are
    masked so no IP can leak through them. Raw IPs are never in the keys.
    """
    counts = Counter()
    for e in events:
        timestamp = e.get("timestamp") or ""
        day, hour = timestamp[:10], timestamp[11:13]
        eventid = e.get("eventid")

        if eventid == "cowrie.session.connect":
            counts[(day, "connections", "")] += 1
            counts[(day, "hour", hour)] += 1
            if country is not None:
                counts[(day, "country", country(e.get("src_ip")))] += 1

        elif eventid in LOGIN_EVENTS:
            counts[(day, "login_attempts", "")] += 1
            if eventid == "cowrie.login.success":
                counts[(day, "logins_accepted", "")] += 1
            counts[(day, "username", mask(str(e.get("username", ""))))] += 1
            counts[(day, "password", mask(str(e.get("password", ""))))] += 1

        elif eventid == "cowrie.command.input":
            counts[(day, "commands", "")] += 1
            command = clean_command(e.get("input"))
            if command:
                counts[(day, "command", command)] += 1

        elif eventid == "cowrie.session.file_upload":    # pushed via SFTP/SCP
            counts[(day, "file_uploads", "")] += 1

        elif eventid == "cowrie.session.file_download":  # fetched with wget/curl
            counts[(day, "file_downloads", "")] += 1

    return counts
