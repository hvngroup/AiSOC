"""Each Cloudflare audit event is delivered once, even when it appears late.

A poll asked for exactly the last interval, and the next poll for the interval
after it. An entry Cloudflare published after its window had been read, or any
entry in the window of a run the scheduler skipped, was never requested again.

These tests replay polls against a transport that filters on ``since`` and
withholds an entry until it is published, carrying the cursor between fresh
connector instances the way the scheduler does.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
import respx
from app.connectors import cloudflare as cloudflare_module
from app.connectors.cloudflare import CloudflareConnector

_ACCOUNT = "0123456789abcdef0123456789abcdef"
_URL = f"https://api.cloudflare.com/client/v4/accounts/{_ACCOUNT}/audit_logs"
_ORIGIN = datetime(2031, 5, 1, 12, 0, tzinfo=UTC)
_INTERVAL_S = 300


class _Account:
    """An audit log that shows an entry only once it has been published."""

    def __init__(self) -> None:
        self.now = _ORIGIN
        self.checkpoint: dict[str, Any] | None = None
        self.entries: list[tuple[datetime, datetime, str]] = []

    def record(self, event_id: str, *, at: int, published_after: int = 0) -> None:
        when = _ORIGIN + timedelta(seconds=at)
        self.entries.append((when, when + timedelta(seconds=published_after), event_id))

    def handler(self, request: httpx.Request) -> httpx.Response:
        since = datetime.strptime(request.url.params["since"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
        rows = [
            {
                "id": event_id,
                "when": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "action": {"type": "delete", "result": True},
                "actor": {"type": "user", "email": "ops@example.com"},
                "resource": {"type": "dns.record", "id": "rec-1"},
            }
            for when, published, event_id in sorted(self.entries, reverse=True)
            if when >= since and published <= self.now
        ]
        return httpx.Response(200, json={"result": rows})

    async def poll(self, *, at: int, accepted: bool = True) -> list[str]:
        self.now = _ORIGIN + timedelta(seconds=at)
        connector = CloudflareConnector(_ACCOUNT, "t")
        connector.set_checkpoint(self.checkpoint)
        events = await connector.fetch_alerts(since_seconds=_INTERVAL_S)
        if accepted:
            self.checkpoint = connector.get_checkpoint() or self.checkpoint
        return [event["external_id"] for event in events]


@pytest.fixture
def account(monkeypatch: pytest.MonkeyPatch) -> Any:
    state = _Account()

    class _Clock(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:  # type: ignore[override]  # noqa: ARG003 — signature match
            return state.now

    monkeypatch.setattr(cloudflare_module, "datetime", _Clock)
    with respx.mock:
        respx.get(_URL).mock(side_effect=state.handler)
        yield state


@pytest.mark.asyncio
async def test_an_entry_published_after_its_window_is_delivered_once(account: _Account) -> None:
    account.record("late", at=290, published_after=600)
    delivered = [await account.poll(at=at) for at in range(300, 3000, _INTERVAL_S)]
    assert sum(delivered, []) == ["late"]


@pytest.mark.asyncio
async def test_a_late_entry_older_than_one_already_delivered_is_not_dropped(account: _Account) -> None:
    account.record("late", at=100, published_after=400)
    account.record("prompt", at=200)
    assert await account.poll(at=300) == ["prompt"]
    assert await account.poll(at=600) == ["late"]
    assert await account.poll(at=900) == []


@pytest.mark.asyncio
async def test_a_skipped_run_loses_nothing(account: _Account) -> None:
    account.record("during-skipped-run", at=400)
    assert await account.poll(at=300) == []
    assert await account.poll(at=900) == ["during-skipped-run"]


@pytest.mark.asyncio
async def test_a_batch_ingest_did_not_accept_is_read_again(account: _Account) -> None:
    account.record("evt", at=200)
    assert await account.poll(at=300, accepted=False) == ["evt"]
    assert await account.poll(at=600) == ["evt"]
    assert await account.poll(at=900) == []
