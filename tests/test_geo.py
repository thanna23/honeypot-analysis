"""Tests for the IP-to-country lookup in analysis/geo.py.

The country database isn't in the repo (its licence doesn't allow it), so
the lookup tests are skipped when dbip-country-lite.mmdb isn't in the project
root. The tests about loading the database run either way.
"""
import os
import subprocess
import sys
from pathlib import Path

import pytest

import geo
from geo import country

DB = Path(__file__).resolve().parent.parent / "dbip-country-lite.mmdb"
needs_db = pytest.mark.skipif(not DB.exists(), reason="dbip-country-lite.mmdb not downloaded")


# --- without the database ------------------------------------------------------

def test_import_works_without_the_database(tmp_path):
    # the live pipeline imports geo before it knows where the database is,
    # so importing it from a folder without the .mmdb must not fail
    analysis = Path(geo.__file__).resolve().parent
    result = subprocess.run([sys.executable, "-c", "import geo"], cwd=tmp_path,
                            env={**os.environ, "PYTHONPATH": str(analysis)})
    assert result.returncode == 0


def test_missing_database_is_an_error(tmp_path, monkeypatch):
    # must fail loudly, not turn every attacker into "Unknown"
    monkeypatch.setattr(geo, "_reader", None)
    monkeypatch.chdir(tmp_path)  # no .mmdb here
    with pytest.raises(FileNotFoundError):
        country("8.8.8.8")


# --- with the database ---------------------------------------------------------
# geo.py opens the database with a relative path, so run pytest from the project root

@needs_db
def test_open_reader_with_explicit_path(tmp_path, monkeypatch):
    monkeypatch.setattr(geo, "_reader", None)
    monkeypatch.chdir(tmp_path)  # the default relative path wouldn't work here
    geo.open_reader(str(DB))
    assert country("8.8.8.8") == "United States"


@needs_db
def test_public_ip_has_a_country():
    # Google's public DNS, registered in the United States
    assert country("8.8.8.8") == "United States"


@needs_db
@pytest.mark.parametrize("ip", ["127.0.0.1", "172.31.44.174", "10.0.0.1"])
def test_private_ips_are_unknown(ip):
    assert country(ip) == "Unknown"


@needs_db
@pytest.mark.parametrize("ip", ["not-an-ip", "", None])
def test_bad_input_is_unknown(ip):
    assert country(ip) == "Unknown"
