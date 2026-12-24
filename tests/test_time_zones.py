"""Timestamps read back in another time zone mean the same moment.

PostgreSQL returns timestamptz values in the server's or session's time zone.
The audit chain hashes the ISO text of each event's time, so anything that is
hashed or compared must first be brought back to UTC."""
from __future__ import annotations

import datetime as dt
from zoneinfo import ZoneInfo

from certadillo.audit.log import GENESIS, _digest
from certadillo.db import as_utc


def test_as_utc_converts_other_zones():
    utc = dt.datetime(2026, 12, 24, 17, 49, 35, 520568, tzinfo=dt.timezone.utc)
    phoenix = utc.astimezone(ZoneInfo("America/Phoenix"))
    assert as_utc(phoenix) == utc and as_utc(phoenix).utcoffset() == dt.timedelta(0)
    assert as_utc(phoenix).isoformat() == utc.isoformat()
    assert as_utc(utc.replace(tzinfo=None)) == utc  # SQLite: naive means UTC


def test_audit_hash_does_not_depend_on_the_read_zone():
    utc = dt.datetime(2026, 12, 24, 17, 49, 35, 520568, tzinfo=dt.timezone.utc)
    for zone in ("America/Phoenix", "Asia/Kolkata", "Pacific/Chatham"):
        assert _digest(GENESIS, utc.astimezone(ZoneInfo(zone)), "a", "b", "c", {}) == \
            _digest(GENESIS, utc, "a", "b", "c", {})
