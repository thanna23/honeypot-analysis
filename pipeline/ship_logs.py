#!/usr/bin/env python3
"""Ship new Cowrie log lines from the honeypot to S3, where the Lambda counts them.

Runs on the honeypot every few minutes (systemd timer, see
setup/install_shipper.sh). Each run uploads the complete lines added to
cowrie.json since the last run, gzipped, as
    raw/YYYY/MM/DD/cowrie-<inode>-<start>-<end>.json.gz

- Only whole lines are sent: a line Cowrie is still writing waits for the
  next run.
- Cowrie renames cowrie.json to cowrie.json.YYYY-MM-DD every day. The file
  keeps its inode, so the shipper finds it again, sends what was left of it,
  then starts on the new cowrie.json. Nothing is lost or sent twice.
- Before each upload the exact byte range is saved as "pending". If the
  upload or the run fails, the next run re-sends exactly that range under the
  same S3 key, and the Lambda recognises the key and doesn't count it again.
- --backfill uploads, once, the rotated files from before the shipper's
  first run (later ones are shipped by the normal runs).

Needs only the standard library and boto3 (Ubuntu: apt install python3-boto3).
AWS credentials come from the instance's IAM role: no keys on the server.

Usage (as the cowrie user, which can read the logs):
    ship_logs.py --bucket BUCKET              # ship new lines
    ship_logs.py --bucket BUCKET --backfill   # also upload older rotated files
    ship_logs.py --check                      # show which AWS role is used
"""
import argparse
import datetime
import fcntl
import gzip
import hashlib
import json
import os
import re
import sys

LOG_DIR = "/home/cowrie/my-honeypot/var/log/cowrie"
STATE_FILE = "/var/lib/honeypot-shipper/state.json"
PREFIX = "raw/"
MAX_CHUNK = 5 * 1024 * 1024   # bytes per upload, keeps each Lambda run short
CURRENT = "cowrie.json"
ROTATED = re.compile(r"^cowrie\.json\.(\d{4}-\d{2}-\d{2})$")


# --- state: where the last run stopped ------------------------------------------

def load_state(path):
    try:
        with open(path) as fh:
            return json.load(fh)
    except FileNotFoundError:
        return {}


def save_state(path, state):
    """Write the state atomically, so a crash never leaves half a file."""
    tmp = f"{path}.tmp"
    with open(tmp, "w") as fh:
        json.dump(state, fh)
    os.replace(tmp, path)


# --- reading the logs ---------------------------------------------------------

def today():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")


def find_by_inode(log_dir, inode):
    """Path of the log file (current or rotated) with this inode, or None."""
    for name in os.listdir(log_dir):
        if name == CURRENT or ROTATED.match(name):
            path = os.path.join(log_dir, name)
            if os.stat(path).st_ino == inode:
                return path
    return None


def read_complete_lines(path, start, max_bytes):
    """Bytes from `start`, up to about max_bytes, ending with a whole line.

    A line longer than max_bytes is still read whole, so it can't get stuck.
    """
    with open(path, "rb") as fh:
        fh.seek(start)
        data = fh.read(max_bytes)
        while data and b"\n" not in data:
            more = fh.read(max_bytes)
            if not more:
                break
            data += more
    cut = data.rfind(b"\n")
    return data[:cut + 1] if cut >= 0 else b""


FINGERPRINT_BYTES = 512


def fingerprint(path, n):
    """Hash of the first n bytes of a file.

    Together with the inode it tells files apart: after a file is deleted,
    Linux can give its inode number to a new file, which must then be read
    from the beginning, not from the old file's offset.
    """
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read(n)).hexdigest()


def same_file(path, state):
    """False if the file at `path` doesn't start like the one in `state`."""
    n = state.get("fp_len", 0)
    return n == 0 or (os.path.getsize(path) >= n and fingerprint(path, n) == state.get("fp"))


def read_range(path, start, end):
    with open(path, "rb") as fh:
        fh.seek(start)
        return fh.read(end - start)


def first_day(data):
    """Day of the first event in a chunk ("2026-11-24"), for the S3 folder."""
    for line in data.splitlines():
        try:
            day = str(json.loads(line).get("timestamp", ""))[:10]
        except (ValueError, AttributeError):
            continue
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", day):
            return day
    return today()


def chunk_key(prefix, data, inode, start, end):
    """Same bytes -> same key, so a re-sent chunk is recognised by the Lambda."""
    y, m, d = first_day(data).split("-")
    return f"{prefix}{y}/{m}/{d}/cowrie-{inode}-{start}-{end}.json.gz"


def next_chunk(log_dir, state, max_bytes):
    """The next range of complete lines to send, or None if there's nothing new.

    Moves `state` on to the new cowrie.json once a rotated file is finished.
    """
    current = os.path.join(log_dir, CURRENT)
    if not os.path.exists(current):
        return None  # Cowrie not running yet
    current_inode = os.stat(current).st_ino

    if state.get("inode") is None:
        start_file(state, current_inode)

    if state["inode"] == current_inode:
        path = current
    else:
        path = find_by_inode(log_dir, state["inode"])
        if path is None:
            # the old file is gone (deleted by hand?): continue with the new one
            print("previous log file not found, starting the current one from the beginning",
                  file=sys.stderr)
            start_file(state, current_inode)
            path = current

    if os.path.getsize(path) < state["offset"] or not same_file(path, state):
        # emptied and started again, or a new file that got the old inode number
        start_file(state, state["inode"])

    data = read_complete_lines(path, state["offset"], max_bytes)
    if not data:
        if state["inode"] != current_inode:
            # finished the rotated file: move on to today's cowrie.json
            start_file(state, current_inode)
            return next_chunk(log_dir, state, max_bytes)
        return None
    start = state["offset"]
    return {"inode": state["inode"], "start": start, "end": start + len(data),
            "data": data, "path": path}


def start_file(state, inode):
    """Point the state at the beginning of a (new) file."""
    state.update(inode=inode, offset=0, fp_len=0, fp=None)


def done_up_to(state, chunk, path):
    """Record that the chunk was sent, with the file's fingerprint."""
    n = min(FINGERPRINT_BYTES, chunk["end"])
    state.update(inode=chunk["inode"], offset=chunk["end"],
                 fp_len=n, fp=fingerprint(path, n))


# --- uploading ----------------------------------------------------------------

def upload(s3, bucket, key, data):
    s3.put_object(Bucket=bucket, Key=key, Body=gzip.compress(data),
                  ContentType="application/json", ContentEncoding="gzip")


def resend_pending(s3, bucket, prefix, log_dir, state):
    """Re-send the chunk that was being uploaded when the last run stopped."""
    pending = state.get("pending")
    if not pending:
        return 0
    path = find_by_inode(log_dir, pending["inode"])
    del state["pending"]
    if path is None:
        return 0  # the file is gone: next_chunk moves on to the current one
    data = read_range(path, pending["start"], pending["end"])
    upload(s3, bucket, chunk_key(prefix, data, **pending), data)
    done_up_to(state, pending, path)
    return 1


def ship(s3, bucket, *, prefix=PREFIX, log_dir=LOG_DIR, state_file=STATE_FILE,
         max_bytes=MAX_CHUNK):
    """Upload everything new. Returns the number of chunks uploaded."""
    state = load_state(state_file)
    if "started_day" not in state:
        # remember where shipping began, so --backfill knows which older
        # rotated files the normal runs will never send
        current = os.path.join(log_dir, CURRENT)
        head = read_complete_lines(current, 0, 64 * 1024) if os.path.exists(current) else b""
        state["started_day"] = first_day(head)
        save_state(state_file, state)

    sent = resend_pending(s3, bucket, prefix, log_dir, state)
    save_state(state_file, state)

    while True:
        chunk = next_chunk(log_dir, state, max_bytes)
        if chunk is None:
            break
        data, path = chunk.pop("data"), chunk.pop("path")
        state["pending"] = chunk
        save_state(state_file, state)          # 1. remember what's being sent
        upload(s3, bucket, chunk_key(prefix, data, **chunk), data)  # 2. send it
        del state["pending"]
        done_up_to(state, chunk, path)
        save_state(state_file, state)          # 3. move on
        sent += 1

    save_state(state_file, state)
    return sent


def backfill(s3, bucket, *, prefix=PREFIX, log_dir=LOG_DIR, state_file=STATE_FILE):
    """Upload the rotated files from before the shipper's first run.

    Safe to run again: each file always gets the same key, so the Lambda
    skips files it has already counted. Returns the uploaded file names.
    """
    state = load_state(state_file)
    if "started_day" not in state:
        raise SystemExit("Run the shipper once (without --backfill) before backfilling.")
    names = sorted(name for name in os.listdir(log_dir)
                   if (m := ROTATED.match(name)) and m.group(1) < state["started_day"])
    for name in names:
        with open(os.path.join(log_dir, name), "rb") as fh:
            upload(s3, bucket, f"{prefix}backfill/{name}.gz", fh.read())
    return names


# --- command line -------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--bucket", default=os.environ.get("BUCKET"))
    parser.add_argument("--prefix", default=os.environ.get("PREFIX", PREFIX))
    parser.add_argument("--log-dir", default=os.environ.get("LOG_DIR", LOG_DIR))
    parser.add_argument("--state-file", default=os.environ.get("STATE_FILE", STATE_FILE))
    parser.add_argument("--backfill", action="store_true",
                        help="also upload rotated files from before the first run")
    parser.add_argument("--check", action="store_true",
                        help="only show which AWS identity (IAM role) is used")
    args = parser.parse_args(argv)

    import boto3  # imported here so the tests can run the rest without AWS

    if args.check:
        print(boto3.client("sts").get_caller_identity()["Arn"])
        return
    if not args.bucket:
        parser.error("--bucket (or BUCKET) is required")

    # one run at a time: the timer and a manual --backfill share the state file
    lock = open(f"{args.state_file}.lock", "w")
    fcntl.flock(lock, fcntl.LOCK_EX)

    s3 = boto3.client("s3")
    sent = ship(s3, args.bucket, prefix=args.prefix, log_dir=args.log_dir,
                state_file=args.state_file)
    print(f"uploaded {sent} new chunk(s)")
    if args.backfill:
        names = backfill(s3, args.bucket, prefix=args.prefix, log_dir=args.log_dir,
                         state_file=args.state_file)
        print(f"backfilled {len(names)} older file(s): {', '.join(names) or 'none'}")


if __name__ == "__main__":
    main()
