"""Tests for the log shipper in pipeline/ship_logs.py, against fake S3 (moto)."""
import gzip
import json
import os

import boto3
import pytest
from moto import mock_aws

import handler
import ship_logs

BUCKET = "honeypot-logs-test"


@pytest.fixture
def s3(monkeypatch):
    for name, value in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
                        "AWS_SESSION_TOKEN": "testing", "AWS_DEFAULT_REGION": "eu-west-3"}.items():
        monkeypatch.setenv(name, value)
    with mock_aws():
        client = boto3.client("s3")
        client.create_bucket(Bucket=BUCKET,
                             CreateBucketConfiguration={"LocationConstraint": "eu-west-3"})
        yield client


@pytest.fixture
def logs(tmp_path):
    d = tmp_path / "cowrie"
    d.mkdir()
    return d


@pytest.fixture
def state(tmp_path):
    return str(tmp_path / "state.json")


def event(i, day="2026-11-24"):
    return {"eventid": "cowrie.session.connect", "session": f"s{i}",
            "src_ip": f"185.220.101.{i % 250}", "timestamp": f"{day}T11:00:{i % 60:02d}Z"}


def line(i, day="2026-11-24"):
    return json.dumps(event(i, day)) + "\n"


def append(path, text):
    with open(path, "a") as fh:
        fh.write(text)


def ship(s3, logs, state, **kw):
    return ship_logs.ship(s3, BUCKET, log_dir=str(logs), state_file=state, **kw)


def uploaded(s3):
    """{key: decompressed text} of everything in the bucket."""
    keys = [o["Key"] for o in s3.list_objects_v2(Bucket=BUCKET).get("Contents", [])]
    return {k: gzip.decompress(s3.get_object(Bucket=BUCKET, Key=k)["Body"].read()).decode()
            for k in keys}


def all_lines(s3):
    return "".join(uploaded(s3)[k] for k in sorted(uploaded(s3)))


# --- normal runs ----------------------------------------------------------------

def test_first_run_ships_the_current_file(s3, logs, state):
    append(logs / "cowrie.json", line(1) + line(2))
    assert ship(s3, logs, state) == 1

    [(key, body)] = uploaded(s3).items()
    inode = os.stat(logs / "cowrie.json").st_ino
    size = (logs / "cowrie.json").stat().st_size
    assert key == f"raw/2026/11/24/cowrie-{inode}-0-{size}.json.gz"
    assert body == line(1) + line(2)


def test_only_new_lines_are_shipped(s3, logs, state):
    append(logs / "cowrie.json", line(1))
    ship(s3, logs, state)
    append(logs / "cowrie.json", line(2))
    assert ship(s3, logs, state) == 1
    assert ship(s3, logs, state) == 0  # nothing new
    assert all_lines(s3).count("\n") == 2
    assert sorted(uploaded(s3).values()) == sorted([line(1), line(2)])


def test_half_written_line_waits(s3, logs, state):
    half = line(2)[:20]
    append(logs / "cowrie.json", line(1) + half)
    ship(s3, logs, state)
    assert list(uploaded(s3).values()) == [line(1)]

    append(logs / "cowrie.json", line(2)[20:])  # Cowrie finishes the line
    ship(s3, logs, state)
    assert sorted(uploaded(s3).values()) == sorted([line(1), line(2)])


def test_big_backlog_is_split_into_chunks(s3, logs, state):
    append(logs / "cowrie.json", "".join(line(i) for i in range(100)))
    n = ship(s3, logs, state, max_bytes=1000)
    assert n > 1
    assert all(len(body) <= 1000 for body in uploaded(s3).values())
    assert sorted(all_lines(s3).splitlines()) == sorted(line(i).strip() for i in range(100))


def test_line_longer_than_a_chunk_still_ships(s3, logs, state):
    long_event = {**event(1), "input": "x" * 5000}
    append(logs / "cowrie.json", json.dumps(long_event) + "\n" + line(2))
    ship(s3, logs, state, max_bytes=100)
    assert json.dumps(long_event) in all_lines(s3)
    assert line(2) in all_lines(s3)


def test_no_log_file_yet(s3, logs, state):
    assert ship(s3, logs, state) == 0


def test_chunk_folder_comes_from_the_events_day(s3, logs, state):
    append(logs / "cowrie.json", line(1, day="2026-12-31"))
    ship(s3, logs, state)
    assert list(uploaded(s3))[0].startswith("raw/2026/12/31/")


# --- daily rotation -------------------------------------------------------------

def test_rotation_ships_the_rest_of_the_old_file_then_the_new_one(s3, logs, state):
    current = logs / "cowrie.json"
    append(current, line(1))
    ship(s3, logs, state)

    append(current, line(2))                              # written before midnight
    os.rename(current, logs / "cowrie.json.2026-11-24")   # Cowrie rotates
    append(current, line(3, day="2026-11-25"))            # new day, new file

    assert ship(s3, logs, state) == 2
    assert sorted(all_lines(s3).splitlines()) == sorted(
        [line(1).strip(), line(2).strip(), line(3, day="2026-11-25").strip()])
    assert ship_logs.load_state(state)["inode"] == os.stat(current).st_ino


def test_rotation_with_nothing_left_in_the_old_file(s3, logs, state):
    current = logs / "cowrie.json"
    append(current, line(1))
    ship(s3, logs, state)
    os.rename(current, logs / "cowrie.json.2026-11-24")
    append(current, line(2, day="2026-11-25"))

    assert ship(s3, logs, state) == 1
    assert len(uploaded(s3)) == 2


def test_old_file_deleted_starts_the_new_one_from_the_beginning(s3, logs, state):
    current = logs / "cowrie.json"
    append(current, line(1))
    ship(s3, logs, state)
    os.rename(current, logs / "old")
    os.remove(logs / "old")
    append(current, line(2))
    ship(s3, logs, state)
    assert line(2) in all_lines(s3)


def test_emptied_file_starts_again(s3, logs, state):
    current = logs / "cowrie.json"
    append(current, line(1) + line(2))
    ship(s3, logs, state)
    with open(current, "r+") as fh:  # same inode, emptied
        fh.truncate(0)
    append(current, line(3))
    ship(s3, logs, state)
    assert line(3) in all_lines(s3)


# --- failures -------------------------------------------------------------------

def test_failed_upload_is_resent_with_the_same_key(s3, logs, state, monkeypatch):
    current = logs / "cowrie.json"
    append(current, line(1))
    real_put = s3.put_object

    def crash_after_upload(**kwargs):
        real_put(**kwargs)               # the upload worked...
        raise RuntimeError("network down")  # ...but the run died before saving
    monkeypatch.setattr(s3, "put_object", crash_after_upload)
    with pytest.raises(RuntimeError):
        ship(s3, logs, state)
    first_keys = set(uploaded(s3))

    monkeypatch.setattr(s3, "put_object", real_put)
    append(current, line(2))             # more lines arrived meanwhile
    ship(s3, logs, state)

    keys = set(uploaded(s3))
    assert first_keys <= keys            # the first chunk was re-sent under its own key
    assert len(keys) == 2                # and line 2 went in a separate chunk
    assert sorted(all_lines(s3).splitlines()) == sorted([line(1).strip(), line(2).strip()])


def test_failed_upload_survives_a_rotation(s3, logs, state, monkeypatch):
    current = logs / "cowrie.json"
    append(current, line(1))

    def fail(**kwargs):
        raise RuntimeError("network down")
    real_put = s3.put_object
    monkeypatch.setattr(s3, "put_object", fail)
    with pytest.raises(RuntimeError):
        ship(s3, logs, state)

    os.rename(current, logs / "cowrie.json.2026-11-24")
    append(current, line(2, day="2026-11-25"))
    monkeypatch.setattr(s3, "put_object", real_put)
    ship(s3, logs, state)
    assert sorted(all_lines(s3).splitlines()) == sorted(
        [line(1).strip(), line(2, day="2026-11-25").strip()])


# --- backfill -------------------------------------------------------------------

def test_backfill_uploads_only_files_from_before_the_first_run(s3, logs, state):
    append(logs / "cowrie.json.2026-11-23", line(1, day="2026-11-23"))
    append(logs / "cowrie.json.2026-11-24", line(2, day="2026-11-24"))
    append(logs / "cowrie.json", line(3, day="2026-11-25"))
    ship(s3, logs, state)  # first run: shipping starts on 2026-11-25

    names = ship_logs.backfill(s3, BUCKET, log_dir=str(logs), state_file=state)
    assert names == ["cowrie.json.2026-11-23", "cowrie.json.2026-11-24"]

    # later rotations are shipped by the normal runs, not backfilled again
    os.rename(logs / "cowrie.json", logs / "cowrie.json.2026-11-25")
    append(logs / "cowrie.json", line(4, day="2026-11-26"))
    assert ship_logs.backfill(s3, BUCKET, log_dir=str(logs), state_file=state) == names
    assert uploaded(s3)["raw/backfill/cowrie.json.2026-11-23.gz"] == line(1, day="2026-11-23")


def test_backfill_needs_a_first_run(s3, logs, state):
    with pytest.raises(SystemExit):
        ship_logs.backfill(s3, BUCKET, log_dir=str(logs), state_file=state)


def test_other_files_are_never_shipped(s3, logs, state):
    append(logs / "cowrie.json", line(1))
    append(logs / "cowrie.log.2026-11-23", "plain text log\n")
    append(logs / "cowrie.json.2026-11-01.bak", line(9))
    ship(s3, logs, state)
    ship_logs.backfill(s3, BUCKET, log_dir=str(logs), state_file=state)
    assert "plain text log" not in all_lines(s3)
    assert len(uploaded(s3)) == 1


# --- end to end with the Lambda -------------------------------------------------

def test_lambda_counts_every_event_once(s3, logs, state, monkeypatch):
    """Rotation, a crash and a re-sent chunk, a backfill run twice: the Lambda
    still counts each connection exactly once."""
    current = logs / "cowrie.json"
    append(logs / "cowrie.json.2026-11-23", "".join(line(i, "2026-11-23") for i in range(5)))
    append(current, "".join(line(i) for i in range(10, 20)))
    ship(s3, logs, state, max_bytes=500)

    real_put = s3.put_object

    def crash_after_upload(**kwargs):
        real_put(**kwargs)
        raise RuntimeError("network down")
    append(current, line(20))
    monkeypatch.setattr(s3, "put_object", crash_after_upload)
    with pytest.raises(RuntimeError):
        ship(s3, logs, state)
    monkeypatch.setattr(s3, "put_object", real_put)

    os.rename(current, logs / "cowrie.json.2026-11-24")
    append(current, "".join(line(i, "2026-11-25") for i in range(30, 33)))
    ship(s3, logs, state)
    ship_logs.backfill(s3, BUCKET, log_dir=str(logs), state_file=state)
    ship_logs.backfill(s3, BUCKET, log_dir=str(logs), state_file=state)

    table = boto3.resource("dynamodb").create_table(
        TableName="stats",
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"},
                   {"AttributeName": "sk", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"},
                              {"AttributeName": "sk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST")
    settings = {"country": lambda ip: "Unknown", "exclude_ips": set(),
                "salt": "s", "now": 0}
    for key in uploaded(s3):  # S3 may notify twice: process every key twice
        handler.process_object(s3, table, BUCKET, key, **settings)
        handler.process_object(s3, table, BUCKET, key, **settings)

    total = table.get_item(Key={"pk": "TOTAL", "sk": "connections"})["Item"]["n"]
    assert total == 5 + 11 + 3


# --- command line ---------------------------------------------------------------

def test_command_line_uses_environment_settings(s3, logs, state, monkeypatch, capsys):
    # the systemd service passes its settings as environment variables
    append(logs / "cowrie.json.2026-11-23", line(1, "2026-11-23"))
    append(logs / "cowrie.json", line(2))
    monkeypatch.setenv("BUCKET", BUCKET)
    monkeypatch.setenv("LOG_DIR", str(logs))
    monkeypatch.setenv("STATE_FILE", state)

    ship_logs.main(["--backfill"])
    out = capsys.readouterr().out
    assert "uploaded 1 new chunk(s)" in out
    assert "backfilled 1 older file(s): cowrie.json.2026-11-23" in out


def test_command_line_needs_a_bucket(monkeypatch):
    monkeypatch.delenv("BUCKET", raising=False)
    with pytest.raises(SystemExit):
        ship_logs.main([])
