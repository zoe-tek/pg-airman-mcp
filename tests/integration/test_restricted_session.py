"""Restricted query settings should apply only inside the checked transaction."""

from typing import LiteralString

import psycopg
import pytest

from pg_airman_mcp.sql import SafeSqlDriver, SqlDriver


@pytest.mark.asyncio
async def test_restricted_query_settings(test_postgres_connection_string):
    uri, _ = test_postgres_connection_string
    async with await psycopg.AsyncConnection.connect(uri, autocommit=True) as conn:
        # PostgreSQL 19 removed the legacy string mode.
        legacy_strings = conn.info.server_version < 190000
        if legacy_strings:
            await conn.execute("SET standard_conforming_strings = off")
        await conn.execute("SET client_encoding = LATIN1")
        driver = SafeSqlDriver(SqlDriver(conn=conn))
        checks: tuple[tuple[LiteralString, str], ...] = (
            ("SHOW standard_conforming_strings", "on"),
            ("SHOW client_encoding", "UTF8"),
            ("SHOW transaction_read_only", "on"),
        )
        for query, expected in checks:
            rows = await driver.execute_query(query)
            assert rows and rows[0].cells[query.removeprefix("SHOW ")] == expected
        rows = await driver.execute_query(
            "SELECT example.label FROM (VALUES ('sample')) AS example(label)"
        )
        assert rows and rows[0].cells["label"] == "sample"
        assert conn.info.parameter_status("standard_conforming_strings") == (
            "off" if legacy_strings else "on"
        )
        assert conn.info.parameter_status("client_encoding") == "LATIN1"
