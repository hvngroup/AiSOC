"""``DATABASE_URL`` may name libpq's ``sslmode``, and the engine must honour it.

The encrypted-transport overlay hands every service
``postgresql+asyncpg://...?sslmode=verify-full``. SQLAlchemy forwards query
parameters to ``asyncpg.connect()`` as keyword arguments, and asyncpg spells
this one ``ssl``, so the connectors service answered every query with
``TypeError: connect() got an unexpected keyword argument 'sslmode'``.

These tests go through the real engine, dialect and driver to a real socket and
read what arrives on it. Checking the URL alone would pass on an engine that
dropped ``sslmode`` and connected in the clear.
"""

from __future__ import annotations

import asyncio
import struct
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import certifi
import pytest
from app.db import engine as engine_module

pytestmark = pytest.mark.asyncio

# The code a client sends in place of a protocol version to ask for TLS.
SSL_REQUEST = 80877103
PROTOCOL_3_0 = 196608


@asynccontextmanager
async def _postgres_without_tls() -> AsyncIterator[tuple[int, list[int]]]:
    """A listener that refuses TLS, recording how each client opened."""
    openings: list[int] = []

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            _length, code = struct.unpack("!ii", await reader.readexactly(8))
            openings.append(code)
            if code == SSL_REQUEST:
                writer.write(b"N")
                await writer.drain()
        finally:
            writer.close()

    server = await asyncio.start_server(_handle, "127.0.0.1", 0)
    try:
        yield server.sockets[0].getsockname()[1], openings
    finally:
        server.close()
        await server.wait_closed()


async def _connect(monkeypatch: pytest.MonkeyPatch, scheme: str, query: str) -> tuple[Exception, list[int]]:
    """Open a connection through ``get_engine``; return its failure and what was sent."""
    async with _postgres_without_tls() as (port, openings):
        monkeypatch.setenv("DATABASE_URL", f"{scheme}://user:p%40ss@127.0.0.1:{port}/aisoc{query}")
        # ``verify-full`` will not start without a CA to verify against.
        monkeypatch.setenv("PGSSLROOTCERT", certifi.where())
        engine_module.set_engine(None)
        try:
            with pytest.raises(Exception) as caught:  # noqa: PT011 - the listener never completes a login
                async with engine_module.get_engine().connect():
                    pass
        finally:
            await engine_module.dispose_engine()
    return caught.value, openings


@pytest.mark.parametrize("scheme", ["postgresql+asyncpg", "postgresql", "postgres"])
@pytest.mark.parametrize("mode", ["require", "verify-full"])
async def test_sslmode_asks_for_tls_and_never_falls_back(monkeypatch, scheme, mode):
    error, openings = await _connect(monkeypatch, scheme, f"?sslmode={mode}")

    assert "rejected SSL upgrade" in str(error)
    assert openings == [SSL_REQUEST]


async def test_channel_binding_does_not_reach_the_driver(monkeypatch):
    error, openings = await _connect(monkeypatch, "postgresql", "?sslmode=require&channel_binding=require")

    assert "rejected SSL upgrade" in str(error)
    assert openings == [SSL_REQUEST]


async def test_sslmode_disable_opens_in_the_clear(monkeypatch):
    _error, openings = await _connect(monkeypatch, "postgresql", "?sslmode=disable")

    assert openings == [PROTOCOL_3_0]


async def test_a_misspelled_mode_is_refused_before_connecting(monkeypatch):
    """Dropping an unknown mode would leave asyncpg's default, which permits cleartext."""
    error, openings = await _connect(monkeypatch, "postgresql", "?sslmode=encrypted")

    assert "sslmode" in str(error)
    assert openings == []


async def test_the_drivers_own_spelling_still_works(monkeypatch):
    error, openings = await _connect(monkeypatch, "postgresql+asyncpg", "?ssl=require")

    assert "rejected SSL upgrade" in str(error)
    assert openings == [SSL_REQUEST]


async def test_credentials_and_other_parameters_survive(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:p%40ss@db:5432/aisoc?sslmode=require&prepared_statement_cache_size=0")

    url, connect_args = engine_module._resolve_database_url()

    assert url.password == "p@ss"
    assert dict(url.query) == {"prepared_statement_cache_size": "0"}
    assert connect_args == {"ssl": "require"}
