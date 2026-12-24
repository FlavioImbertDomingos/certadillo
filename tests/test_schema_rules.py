"""Schema rules that only some databases enforce.

Oracle reads '' back as NULL, so a NOT NULL text column must never hold an
empty string: on Oracle the insert fails, while SQLite and PostgreSQL accept
it. The test suite runs on SQLite, so this checks the models directly.
"""
from __future__ import annotations

from sqlalchemy import String, Text

from certadillo.db import Base


def test_no_not_null_text_column_defaults_to_an_empty_string():
    bad = []
    for table in Base.metadata.sorted_tables:
        for col in table.columns:
            if not isinstance(col.type, (String, Text)) or col.nullable:
                continue
            default = col.default.arg if col.default is not None and not callable(col.default.arg) else None
            if default == "":
                bad.append(f"{table.name}.{col.name}")
    assert bad == [], f"NOT NULL text columns defaulting to '' (fails on Oracle): {bad}"
