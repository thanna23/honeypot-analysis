"""AWS Lambda: turn the counters in DynamoDB into stats.json for the public dashboard.

Runs every 5 minutes (EventBridge schedule). It reads only the counter items
(pk=TOTAL and pk=DAY#...) and the short "latest activity" list (pk=RECENT),
never the IP hashes, sessions or file markers, builds one small JSON file
and writes it to the dashboard's S3 bucket.

This is the last check before anything becomes public, so it cleans every
text value again, whatever the counting Lambda already did:
  - IPs are masked (185.220.x.x),
  - URLs and host/path pairs are replaced by <url>, so the dashboard never
    advertises where malware is downloaded from,
  - in the top lists, usernames, passwords and commands only appear if they
    were seen several times (one-off junk typed by a single bot is left out);
    the "latest activity" list shows single sessions' usernames and commands,
    cleaned the same way, but never their passwords,
  - long values are cut,
  - values containing a HIDDEN_TERMS word are left out (e.g. what looks like
    a real password for someone else's server, not a bot's guess).

Settings (Lambda environment variables):
    TABLE_NAME   DynamoDB table with the counters
    SITE_BUCKET  S3 bucket of the dashboard
    HIDDEN_TERMS words never to publish, comma-separated, case ignored (optional,
                 never in the repo; locally read from .env)
    STATS_KEY    file name in that bucket (default: stats.json)
    FIRST_DAY    first day of data (default: 2026-11-24, when the honeypot went live)

Local preview, without AWS (writes dashboard/stats.json from data/raw/ or
data/sample/, using the same rules as the Lambdas):
    python pipeline/publish.py --local
"""
import datetime
import json
import os
import re
import sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
if __name__ == "__main__":
    # run from the command line: make analysis/ importable (in the Lambda,
    # events.py is packaged next to this file)
    sys.path.insert(0, os.path.join(os.path.dirname(HERE), "analysis"))

import events as ev  # noqa: E402

TOP_N = 10
TOP_COUNTRIES = 15
MIN_CREDENTIAL_COUNT = 2   # usernames / passwords seen at least this often
MIN_COMMAND_COUNT = 3      # commands seen at least this often
RECENT_DAYS = 30
LATEST_N = 10              # sessions in the "latest activity" list
LATEST_COMMANDS = 10       # commands shown per session
LATEST_COMMAND_LEN = 160
HIDDEN = "[hidden]"
FIRST_DAY = "2026-11-24"
TOTAL_METRICS = ["connections", "unique_ips", "login_attempts", "logins_accepted",
                 "commands", "command_sessions", "file_uploads", "file_downloads"]

# http://..., ftp://..., and scheme-less host/path like evil.example/bot.sh
URL = re.compile(r"\b(?:https?|s?ftp|tftp)://\S+|\b[\w-]+(?:\.[\w-]+)+/\S*", re.IGNORECASE)
# control characters (terminal escape codes typed by bots)
CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def scrub(text, max_len):
    """Make a text value safe to publish (see the module docstring)."""
    text = URL.sub("<url>", str(text))
    # newlines and escape codes become spaces, so multi-line scripts stay readable
    text = CONTROL.sub(" ", ev.mask(text))
    return " ".join(text.split())[:max_len]


def split_metrics(counters):
    """{"country#France": 3, "connections": 9} -> {"country": {"France": 3},
    "connections": {"": 9}}"""
    metrics = {}
    for sk, n in counters.items():
        metric, _, key = sk.partition("#")
        metrics.setdefault(metric, {})[key] = int(n)
    return metrics


def top(counts, n, min_count, max_len, hidden=()):
    """The n most frequent values as [[value, count], ...], cleaned.

    Values that become the same after cleaning (two commands that only
    differ by their URL) are added together. Values containing a hidden
    term are dropped.
    """
    merged = Counter()
    for value, count in counts.items():
        if ev.is_hidden(value, hidden):
            continue
        merged[scrub(value, max_len)] += count
    items = [(v, c) for v, c in merged.items() if v and c >= min_count]
    items.sort(key=lambda vc: (-vc[1], vc[0]))
    return [[v, c] for v, c in items[:n]]


def summarize(counters, with_unique_ips=True, hidden=()):
    """Headline numbers and top lists for one period."""
    m = split_metrics(counters)
    totals = {name: m.get(name, {}).get("", 0) for name in TOTAL_METRICS}
    countries = {k: v for k, v in m.get("country", {}).items() if k != "Unknown" and v > 0}
    totals["countries"] = len(countries)
    if not with_unique_ips:
        # unique IPs are counted per day and all time; daily counts can't be
        # added up into a 30-day unique count (same IP on several days)
        totals["unique_ips"] = None
    return {
        "totals": totals,
        "per_hour": [m.get("hour", {}).get(f"{h:02d}", 0) for h in range(24)],
        "countries": top(countries, TOP_COUNTRIES, 1, 60),
        "usernames": top(m.get("username", {}), TOP_N, MIN_CREDENTIAL_COUNT, 40, hidden),
        "passwords": top(m.get("password", {}), TOP_N, MIN_CREDENTIAL_COUNT, 40, hidden),
        "commands": top(m.get("command", {}), TOP_N, MIN_COMMAND_COUNT, 60, hidden),
        "attack_types": {k: v for k, v in sorted(m.get("attack_type", {}).items()) if v > 0},
    }


def latest_entry(entry, hidden=()):
    """One session of the "latest activity" list, made safe to publish.

    These are single sessions, so unlike the top lists nothing here has been
    seen several times: every text goes through scrub() (IPs masked, links
    removed), anything with a hidden term is replaced by [hidden], and
    passwords are never part of it.
    """
    def clean(value, max_len):
        return HIDDEN if ev.is_hidden(value, hidden) else scrub(value, max_len)

    commands = list(entry.get("commands") or [])
    return {
        "time": str(entry["time"]),
        "country": str(entry.get("country") or "Unknown"),
        "usernames": [clean(u, 40) for u in entry.get("usernames") or []],
        "logins": int(entry.get("logins") or 0),
        "login_ok": bool(entry.get("login_ok")),
        "attack_type": entry.get("attack_type"),
        "n_commands": int(entry.get("n_commands") or 0),
        "commands": [clean(c, LATEST_COMMAND_LEN) for c in commands[:LATEST_COMMANDS]],
        "files": [clean(f, 60) for f in entry.get("files") or []],
    }


def date_range(first, last):
    day = datetime.date.fromisoformat(first)
    end = datetime.date.fromisoformat(last)
    while day <= end:
        yield day.isoformat()
        day += datetime.timedelta(days=1)


def build_stats(total, days, now, hidden=(), recent_sessions=()):
    """The whole stats.json.

    total: {sk: n} of the TOTAL counters; days: {"2026-11-24": {sk: n}, ...};
    now: a timezone-aware datetime; hidden: terms never to publish;
    recent_sessions: latest finished sessions, newest first (events.recent_entry).
    """
    today = now.date().isoformat()
    recent_first = (now.date() - datetime.timedelta(days=RECENT_DAYS - 1)).isoformat()
    first = min(days) if days else today

    recent = Counter()
    for day, counters in days.items():
        if recent_first <= day <= today:
            recent.update({sk: int(n) for sk, n in counters.items()})

    return {
        "updated": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "first_day": first,
        # every day from the first one to today, 0 on quiet days
        "per_day": [[d, int(days.get(d, {}).get("connections", 0))]
                    for d in date_range(first, today)],
        "all_time": summarize(total, hidden=hidden),
        "last_30_days": summarize(recent, with_unique_ips=False, hidden=hidden),
        "latest": [latest_entry(e, hidden) for e in list(recent_sessions)[:LATEST_N]],
    }


# --- reading the counters from DynamoDB ---------------------------------------

def read_partition(table, pk):
    """All counters of one partition as {sk: n}."""
    from boto3.dynamodb.conditions import Key

    items, kwargs = [], {"KeyConditionExpression": Key("pk").eq(pk)}
    while True:
        page = table.query(**kwargs)
        items += page["Items"]
        if "LastEvaluatedKey" not in page:
            break
        kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]
    return {item["sk"]: int(item["n"]) for item in items if "n" in item}


def read_counters(table, first_day, today):
    """(TOTAL counters, {day: counters}) from the table. Only counter items:
    the IP, SESSION and OBJECT partitions are never read."""
    days = {}
    for day in date_range(first_day, today):
        counters = read_partition(table, f"DAY#{day}")
        if counters:
            days[day] = counters
    return read_partition(table, "TOTAL"), days


def read_recent(table, n=LATEST_N):
    """The n most recently finished sessions (pk=RECENT), newest first."""
    from boto3.dynamodb.conditions import Key

    page = table.query(KeyConditionExpression=Key("pk").eq("RECENT"),
                       ScanIndexForward=False, Limit=n)
    return page["Items"]


def publish(table, s3, bucket, key="stats.json", first_day=FIRST_DAY, now=None, hidden=()):
    now = now or datetime.datetime.now(datetime.timezone.utc)
    total, days = read_counters(table, first_day, now.date().isoformat())
    stats = build_stats(total, days, now, hidden, read_recent(table))
    s3.put_object(Bucket=bucket, Key=key, Body=json.dumps(stats).encode(),
                  ContentType="application/json",
                  CacheControl="public, max-age=60")
    return stats


def lambda_handler(event, context):
    import boto3  # included in the Lambda runtime

    table = boto3.resource("dynamodb").Table(os.environ["TABLE_NAME"])
    stats = publish(table, boto3.client("s3"), os.environ["SITE_BUCKET"],
                    key=os.environ.get("STATS_KEY", "stats.json"),
                    first_day=os.environ.get("FIRST_DAY", FIRST_DAY),
                    hidden=ev.parse_hidden_terms(os.environ.get("HIDDEN_TERMS")))
    result = {"updated": stats["updated"],
              "connections": stats["all_time"]["totals"]["connections"]}
    print(result)
    return result


# --- local preview (no AWS) ---------------------------------------------------

def counters_from_events(events, country):
    """The same counters the counting Lambda would store, from local events.

    Returns (total, days) like read_counters. Sessions are only counted once
    they're closed, as in the Lambda.
    """
    from handler import counter_sk

    total, days = Counter(), {}

    def add(day, sk, n=1):
        if day:
            days.setdefault(day, Counter())[sk] += n

    for (day, metric, key), n in ev.count_events(events, country=country).items():
        if day:
            add(day, counter_sk(metric, key), n)
            total[counter_sk(metric, key)] += n

    seen_all, seen_day = set(), set()
    for e in events:
        if e.get("eventid") == "cowrie.session.connect" and e.get("src_ip"):
            day = (e.get("timestamp") or "")[:10]
            if day and (day, e["src_ip"]) not in seen_day:
                seen_day.add((day, e["src_ip"]))
                add(day, "unique_ips")
            seen_all.add(e["src_ip"])
    total["unique_ips"] = len(seen_all)

    for session_events in ev.group_sessions(events).values():
        closed = [e for e in session_events if e.get("eventid") == "cowrie.session.closed"]
        summary = ev.summarize_session(session_events)
        if not closed or summary is None:
            continue
        day = (closed[-1].get("timestamp") or "")[:10]
        changes = {"command_sessions": 1, f"attack_type#{summary['attack_type']}": 1}
        if summary["downloaded"]:
            changes["download_sessions"] = 1
        for sk, n in changes.items():
            add(day, sk, n)
            total[sk] += n
    return dict(total), {d: dict(c) for d, c in days.items()}


def recent_from_events(events, country, n=LATEST_N):
    """The "latest activity" list the Lambdas would build, from local events."""
    keyed = []
    for session, facts in ev.session_facts(events, country).items():
        entry = ev.recent_entry(facts)
        if entry is not None:
            keyed.append((f"{entry['closed_at']}#{session}", entry))  # the RECENT sort key
    keyed.sort(key=lambda ke: ke[0], reverse=True)
    return [entry for _, entry in keyed[:n]]


def main():
    import argparse
    import glob

    from load import default_path, hidden_terms, my_ips

    root = os.path.dirname(HERE)
    parser = argparse.ArgumentParser(description="Write a local stats.json preview.")
    parser.add_argument("--local", action="store_true", required=True)
    parser.add_argument("--out", default=os.path.join(root, "dashboard", "stats.json"))
    args = parser.parse_args()

    import geo
    events = []
    for f in sorted(glob.glob(f"{default_path()}/cowrie.json*")):
        with open(f) as fh:
            events += ev.parse_lines(fh)
    events = ev.drop_mine(events, my_ips())

    total, days = counters_from_events(events, geo.country)
    stats = build_stats(total, days, datetime.datetime.now(datetime.timezone.utc),
                        hidden_terms(), recent_from_events(events, geo.country))
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w") as fh:
        json.dump(stats, fh, indent=1)
    print(f"Wrote {args.out}: {stats['all_time']['totals']['connections']} connections")


if __name__ == "__main__":
    main()
