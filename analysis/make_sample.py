"""Make a small anonymized sample of the logs that is safe to publish on GitHub.

Reads data/raw/cowrie.json*, writes data/sample/cowrie.json (~500 events).

- Whole sessions are sampled (not single events), so each session keeps its
  connect, login and command events together and classify.py still works.
- Every IPv4 address anywhere in an event is masked: 185.220.101.7 -> 185.220.x.x
  (src_ip, but also connection messages, download URLs, etc.).
- The sensor name (which contains the server's private IP) is replaced.
- Your own IPs are dropped completely: 127.0.0.1 (tests on the server) and any
  IPs in MY_IPS, set in .env (comma-separated, never committed):
      MY_IPS=203.0.113.7,198.51.100.4

Run from the project root:
    python analysis/make_sample.py
"""
import glob
import json
import random
from pathlib import Path

# masking is shared with the live pipeline, so both hide IPs the same way
from events import anonymize, group_sessions, mask, parse_lines  # noqa: F401
from load import my_ips  # 127.0.0.1 + MY_IPS from .env

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "data" / "raw"
OUT = ROOT / "data" / "sample" / "cowrie.json"
TARGET_EVENTS = 500
SEED = 0  # fixed, so running it twice on the same logs gives the same sample


def sample_sessions(events, exclude_ips, target=TARGET_EVENTS, seed=SEED):
    """Pick random whole sessions until about `target` events are collected."""
    sessions = group_sessions(events)

    # drop any session that came from one of my own IPs
    kept = [evs for evs in sessions.values()
            if not any(e.get("src_ip") in exclude_ips for e in evs)]

    random.Random(seed).shuffle(kept)
    picked = []
    for evs in kept:
        if len(picked) >= target:
            break
        picked += evs
    return sorted(picked, key=lambda e: e.get("timestamp", ""))


def main():
    events = []
    for f in sorted(glob.glob(str(RAW / "cowrie.json*"))):
        with open(f) as fh:
            events += parse_lines(fh)
    if not events:
        raise SystemExit(f"No logs found in {RAW}. Run ./setup/fetch_logs.sh first.")

    sample = [anonymize(e) for e in sample_sessions(events, my_ips())]

    OUT.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT, "w") as fh:
        for e in sample:
            fh.write(json.dumps(e) + "\n")

    n_sessions = len({e.get("session") for e in sample})
    print(f"Wrote {len(sample)} events from {n_sessions} sessions to {OUT}")


if __name__ == "__main__":
    main()
