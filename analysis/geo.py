"""Look up which country an IP address comes from."""
import geoip2.database

# Free IP-to-country database (DB-IP Lite, same format as MaxMind GeoLite2).
# Its licence doesn't allow committing it, so *.mmdb is in .gitignore.
# By default it's read from the folder you run the scripts from (the project
# root); the live pipeline passes its own path to open_reader() instead.
DEFAULT_DB = "dbip-country-lite.mmdb"

# opened on the first lookup, not on import, so importing this module never
# fails just because the database is somewhere else (or not downloaded yet)
_reader = None


def open_reader(path=DEFAULT_DB):
    """Open the country database at `path` and use it for every lookup."""
    global _reader
    _reader = geoip2.database.Reader(path)
    return _reader


def country(ip):
    """Return the country name for `ip`, or "Unknown" if it can't be found.

    Private and local addresses (127.0.0.1, 172.31.x.x) aren't in the
    database and raise an error, so they come back as "Unknown".
    A missing database file is still an error: it must not silently turn
    every attacker into "Unknown".
    """
    if _reader is None:
        open_reader()
    try:
        return _reader.country(ip).country.name
    except Exception:
        return "Unknown"
