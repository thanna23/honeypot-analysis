"""AWS Lambda: turn new Cowrie log chunks in S3 into running totals in DynamoDB.

Trigger: an S3 "ObjectCreated" notification for each new chunk of
cowrie.json lines (plain or .gz) that the honeypot uploads.

For each chunk it:
  1. parses the lines and drops my own test sessions (MY_IPS),
  2. counts connections, logins, passwords, commands, countries... per day
     (events.count_events) and adds them to counters in DynamoDB,
  3. counts unique attacker IPs, using only a salted hash of each IP,
  4. collects each session's commands, and labels the session with the same
     rules as classify.py once its "cowrie.session.closed" event arrives
     (a session can be spread over several chunks),
  5. keeps finished sessions that logged in, ran commands or dropped files
     in a short "latest activity" list (country, time, commands; no IP).

Chunks may be processed in any order and several at once: counters use
atomic ADDs, and "already seen/counted" checks are conditional writes, so
the totals come out the same. No reserved concurrency is needed.

No raw IP is ever written to the table: counter keys and stored commands are
masked (185.220.x.x) and IPs are only kept as salted hashes. So whatever the
dashboard reads from the table can never leak an attacker's address.

Table layout (one table, partition key "pk", sort key "sk", TTL on "expires"):
    pk=DAY#2026-11-24  sk=connections            n=12   counters for one day
    pk=DAY#2026-11-24  sk=country#United States  n=4
    pk=TOTAL           sk=connections            n=1177 same counters, all time
    pk=IP#<hash>       sk=ALL / DAY#2026-11-24          "already seen" markers
    pk=SESSION#<id>    sk=STATE  commands=[...]         sessions and their label (TTL)
    pk=RECENT          sk=<closed time>#<id>            latest activity list (TTL)
    pk=OBJECT#<bucket>/<key>  sk=PROCESSED              chunks already counted

Settings (Lambda environment variables, never in the repo):
    TABLE_NAME    DynamoDB table name
    IP_HASH_SALT  long random string; without it IPv4 hashes can be reversed
    MY_IPS        my own IPs, comma-separated (127.0.0.1 is always excluded)
    GEOIP_DB      path to the .mmdb (default: next to this file in the package)
"""
import gzip
import hashlib
import os
import time
import urllib.parse
from collections import Counter

from botocore.exceptions import ClientError

import events as ev
import geo

KEY_MAX = 200                 # cut long counter keys (e.g. a 5 kB "password")
SESSION_TTL = 2 * 24 * 3600   # forget sessions 2 days after their last event
DAY_MARKER_TTL = 3 * 24 * 3600
RECENT_TTL = 7 * 24 * 3600    # the "latest activity" list only needs the last few
DEFAULT_GEOIP_DB = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "dbip-country-lite.mmdb")


# --- small DynamoDB helpers ----------------------------------------------------

def counter_sk(metric, key):
    """Sort key of a counter: "connections", or "country#United States"."""
    return metric if key == "" else f"{metric}#{str(key)[:KEY_MAX]}"


def add_counts(table, counts):
    """Add a Counter of (day, metric, key) -> n to the day and all-time totals.

    ADD is atomic, so two Lambdas updating the same counter never lose a count.
    """
    for (day, metric, key), n in counts.items():
        if not day or not n:
            continue  # an event without a timestamp can't be put on a day
        sk = counter_sk(metric, key)
        for pk in (f"DAY#{day}", "TOTAL"):
            table.update_item(Key={"pk": pk, "sk": sk},
                              UpdateExpression="ADD n :n",
                              ExpressionAttributeValues={":n": n})


def put_if_new(table, item):
    """Write `item` only if it doesn't exist yet. True if it was new."""
    try:
        table.put_item(Item=item, ConditionExpression="attribute_not_exists(pk)")
        return True
    except ClientError as err:
        if err.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise


def hash_ip(ip, salt):
    return hashlib.sha256(f"{salt}{ip}".encode()).hexdigest()


# --- one chunk of log lines ----------------------------------------------------

def read_lines(s3, bucket, key):
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    if key.endswith(".gz"):
        body = gzip.decompress(body)
    return body.decode("utf-8", errors="replace").splitlines()


def add_one(table, pk, sk):
    table.update_item(Key={"pk": pk, "sk": sk}, UpdateExpression="ADD n :n",
                      ExpressionAttributeValues={":n": 1})


def count_unique_ips(table, events, salt, now):
    """Count IPs never seen before, per day and all time.

    Unique counts can't simply be added up like the other counters (the same
    IP on two days is one IP in total), so they're counted separately, using
    an "already seen" marker per hashed IP.
    """
    seen = {(e.get("timestamp", "")[:10], e["src_ip"]) for e in events
            if e.get("eventid") == "cowrie.session.connect" and e.get("src_ip")}
    for day, ip in sorted(seen):
        if not day:
            continue
        h = hash_ip(ip, salt)
        if put_if_new(table, {"pk": f"IP#{h}", "sk": f"DAY#{day}",
                              "expires": now + DAY_MARKER_TTL}):
            add_one(table, f"DAY#{day}", "unique_ips")
        if put_if_new(table, {"pk": f"IP#{h}", "sk": "ALL"}):
            add_one(table, "TOTAL", "unique_ips")


def track_sessions(table, events, now, country=None):
    """Store what each session did; label finished sessions; list recent ones.

    Chunks can be processed in any order and at the same time (Lambda runs
    them in parallel), so a session's "closed" event may be seen before some
    of its commands. Each session item therefore keeps everything seen so
    far, and after every change the session is re-labelled (see
    label_session): it's counted once it has both commands and a "closed"
    event, and its label is corrected if more commands show up later.
    Finished sessions that did something are also written to the "latest
    activity" list (see save_recent).

    Commands, usernames and file names are masked before they're stored.
    Returns a Counter of the changes to make to the session counters (some
    can be -1).
    """
    counts = Counter()
    for session, f in ev.session_facts(events, country).items():
        parts = ["expires = :ttl"]
        values = {":ttl": now + SESSION_TTL, ":one": 1}
        for name in ("commands", "usernames", "files"):  # lists grow chunk by chunk
            if f[name]:
                parts.append(f"{name} = list_append(if_not_exists({name}, :empty), :{name})")
                values.update({":empty": [], f":{name}": f[name]})
        if f.get("closed_at"):
            parts += ["closed_at = :closed", "closed_day = :day"]
            values.update({":closed": f["closed_at"], ":day": f["closed_at"][:10]})
        for name in ("started_at", "country"):
            if f.get(name):
                parts.append(f"{name} = if_not_exists({name}, :{name})")
                values[f":{name}"] = f[name]
        if f["login_ok"]:
            parts.append("login_ok = :true")
            values[":true"] = True
        # v: a version number, so an older copy never overwrites a newer one
        adds = ["v :one"] + (["logins :logins"] if f["logins"] else [])
        if f["logins"]:
            values[":logins"] = f["logins"]
        item = table.update_item(
            Key={"pk": f"SESSION#{session}", "sk": "STATE"},
            UpdateExpression="SET " + ", ".join(parts) + " ADD " + ", ".join(adds),
            ExpressionAttributeValues=values,
            ReturnValues="ALL_NEW")["Attributes"]
        counts.update(label_session(table, item))  # update() keeps the -1s
        save_recent(table, session, item, now)
    return counts


def save_recent(table, session, item, now):
    """Write a finished session to the "latest activity" list (pk=RECENT).

    Sorted by close time, newest last; publish.py reads the newest few. Late
    chunks rewrite the entry with the fuller session, and the version check
    stops a slower Lambda from putting back an older copy.
    """
    entry = ev.recent_entry(item)
    if entry is None:
        return
    try:
        table.put_item(
            Item={"pk": "RECENT", "sk": f"{entry.pop('closed_at')}#{session}",
                  "v": item["v"], "expires": now + RECENT_TTL, **entry},
            ConditionExpression="attribute_not_exists(pk) OR v < :v",
            ExpressionAttributeValues={":v": item["v"]})
    except ClientError as err:
        if err.response["Error"]["Code"] != "ConditionalCheckFailedException":
            raise  # else: a newer copy is already there


def label_session(table, item, attempts=5):
    """Count (or correct) one session's attack type, exactly once.

    The label that's already in the counters is stored on the session item
    (counted_label, counted_download). Moving from the old label to the new
    one is a conditional write: it only succeeds if nobody changed the label
    or added commands in the meantime. If another Lambda got there first,
    re-read the session and try again, so the counters always end up matching
    the session's full list of commands, never counted twice.
    """
    key = {"pk": item["pk"], "sk": item["sk"]}
    for _ in range(attempts):
        commands = list(item.get("commands", []))
        day = item.get("closed_day")
        if not day or not commands:
            return Counter()  # not finished yet, or never ran a command

        label, downloaded = ev.label_commands(commands), ev.tried_download(commands)
        old_label = item.get("counted_label")
        old_downloaded = bool(item.get("counted_download", False))
        if (old_label, old_downloaded) == (label, downloaded):
            return Counter()  # already counted correctly

        condition = "size(commands) = :n AND " + (
            "attribute_not_exists(counted_label)" if old_label is None
            else "counted_label = :old")
        values = {":n": len(commands), ":new": label, ":dl": downloaded}
        if old_label is not None:
            values[":old"] = old_label
        try:
            table.update_item(Key=key,
                              UpdateExpression="SET counted_label = :new, counted_download = :dl",
                              ConditionExpression=condition,
                              ExpressionAttributeValues=values)
        except ClientError as err:
            if err.response["Error"]["Code"] != "ConditionalCheckFailedException":
                raise
            item = table.get_item(Key=key, ConsistentRead=True)["Item"]
            continue  # changed under us: look again

        counts = Counter()
        if old_label is None:
            counts[(day, "command_sessions", "")] += 1
        else:
            counts[(day, "attack_type", old_label)] -= 1
        counts[(day, "attack_type", label)] += 1
        counts[(day, "download_sessions", "")] += int(downloaded) - int(old_downloaded)
        return counts
    raise RuntimeError(f"session {item['pk']} kept changing, giving up for now")


def process_lines(lines, table, *, country, exclude_ips, salt, now):
    """Count one chunk of Cowrie JSON lines into the table. Returns #events."""
    events = ev.drop_mine(ev.parse_lines(lines), exclude_ips)
    add_counts(table, ev.count_events(events, country=country))
    count_unique_ips(table, events, salt, now)
    add_counts(table, track_sessions(table, events, now, country))
    return len(events)


def process_object(s3, table, bucket, key, **settings):
    """Count one S3 object, at most once even if S3 notifies twice.

    The file is read and parsed before it's marked as processed, so a bad
    download doesn't mark it. If writing the counts fails half-way, the mark
    is removed again so a retry can count it (some counters may then be
    counted twice: rare, and better than losing the whole chunk).
    Returns the number of events counted, or None if it was already done.
    """
    lines = read_lines(s3, bucket, key)
    marker = {"pk": f"OBJECT#{bucket}/{key}", "sk": "PROCESSED"}
    if not put_if_new(table, marker):
        return None
    try:
        return process_lines(lines, table, **settings)
    except Exception:
        table.delete_item(Key=marker)
        raise


# --- Lambda entry point --------------------------------------------------------

_geo_ready = False


def settings_from_env():
    global _geo_ready
    salt = os.environ.get("IP_HASH_SALT", "")
    if not salt:
        raise RuntimeError("IP_HASH_SALT is not set: refusing to store reversible IP hashes")
    if not _geo_ready:  # open the country database once per Lambda container
        geo.open_reader(os.environ.get("GEOIP_DB", DEFAULT_GEOIP_DB))
        _geo_ready = True
    return {"country": geo.country,
            "exclude_ips": ev.parse_my_ips(os.environ.get("MY_IPS")),
            "salt": salt,
            "now": int(time.time())}


def lambda_handler(event, context):
    import boto3  # included in the Lambda runtime

    settings = settings_from_env()
    table = boto3.resource("dynamodb").Table(os.environ["TABLE_NAME"])
    s3 = boto3.client("s3")

    done = skipped = n_events = 0
    for record in event.get("Records", []):
        bucket = record["s3"]["bucket"]["name"]
        # S3 sends keys URL-encoded ("raw/2026-12-22/a+b.json")
        key = urllib.parse.unquote_plus(record["s3"]["object"]["key"])
        n = process_object(s3, table, bucket, key, **settings)
        if n is None:
            skipped += 1
        else:
            done += 1
            n_events += n
    # logged to CloudWatch; deliberately no IPs or commands in the log
    result = {"objects": done, "already_done": skipped, "events": n_events}
    print(result)
    return result
