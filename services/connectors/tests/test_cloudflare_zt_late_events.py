"""Each WAF and Access event is delivered once, even when it appears late.

A poll asked for exactly the last interval, and the next poll for the interval
after it. An event Cloudflare published after its window had been read, or any
event in the window of a run the scheduler skipped, was never requested again.

These tests replay polls against transports that apply the filters, order and
limit the request carries and withhold an event until it is published. The
cursor travels between fresh connector instances the way the scheduler does it.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
import respx
from app.connectors import cloudflare_zt as cloudflare_zt_module
from app.connectors.cloudflare_zt import CloudflareZTConnector

_GRAPHQL_URL = "https://api.cloudflare.com/client/v4/graphql"
_ACCESS_URL = "https://api.cloudflare.com/client/v4/accounts/a/access/logs/access_requests"
_ORIGIN = datetime(2031, 5, 1, 12, 0, tzinfo=UTC)
_INTERVAL_S = 300


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


class _Cloudflare:
    """Both event streams, showing an event only once it has been published."""

    def __init__(self, mode: str) -> None:
        self.mode = mode
        self.now = _ORIGIN
        self.checkpoint: dict[str, Any] | None = None
        self.events: list[tuple[datetime, datetime, str]] = []

    def record(self, ray: str, *, at: int, published_after: int = 0) -> None:
        when = _ORIGIN + timedelta(seconds=at)
        self.events.append((when, when + timedelta(seconds=published_after), ray))

    def _published(self, *, descending: bool) -> list[tuple[datetime, str]]:
        rows = [(when, ray) for when, published, ray in self.events if published <= self.now]
        return sorted(rows, key=lambda row: row[0], reverse=descending)

    def graphql(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        variables = body["variables"]
        since, until = _parse(variables["since"]), _parse(variables["until"])
        rows = [
            {"action": "block", "clientIP": "203.0.113.7", "datetime": _iso(when), "rayName": ray, "ruleId": "r1"}
            for when, ray in self._published(descending="datetime_DESC" in body["query"])
            if since <= when <= until
        ][: variables["limit"]]
        return httpx.Response(200, json={"data": {"viewer": {"zones": [{"firewallEventsAdaptive": rows}]}}})

    def access(self, request: httpx.Request) -> httpx.Response:
        params = request.url.params
        rows = [
            {"action": "login", "allowed": True, "created_at": _iso(when), "ray_id": ray}
            for when, ray in self._published(descending=True)
            if when >= _parse(params["since"])
        ]
        start = int(params.get("cursor") or 0)
        end = start + int(params["limit"])
        info = {"cursor": str(end)} if end < len(rows) else {}
        return httpx.Response(200, json={"result": rows[start:end], "result_info": info})

    async def poll(self, *, at: int, accepted: bool = True) -> list[str]:
        self.now = _ORIGIN + timedelta(seconds=at)
        connector = CloudflareZTConnector(mode=self.mode, account_id="a", api_token="t", zone_id="z")
        connector.set_checkpoint(self.checkpoint)
        events = await connector.fetch_alerts(since_seconds=_INTERVAL_S)
        if accepted:
            self.checkpoint = connector.get_checkpoint() or self.checkpoint
        return [event["external_id"] for event in events]


@pytest.fixture(params=["waf", "access"])
def cloudflare(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Any:
    yield from _serve(request.param, monkeypatch)


@pytest.fixture
def waf(monkeypatch: pytest.MonkeyPatch) -> Any:
    yield from _serve("waf", monkeypatch)


def _serve(mode: str, monkeypatch: pytest.MonkeyPatch) -> Any:
    state = _Cloudflare(mode)

    class _Clock(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:  # type: ignore[override]  # noqa: ARG003 — signature match
            return state.now

    monkeypatch.setattr(cloudflare_zt_module, "datetime", _Clock)
    with respx.mock(assert_all_called=False) as router:
        router.post(_GRAPHQL_URL).mock(side_effect=state.graphql)
        router.get(_ACCESS_URL).mock(side_effect=state.access)
        yield state


@pytest.mark.asyncio
async def test_an_event_published_after_its_window_is_delivered_once(cloudflare: _Cloudflare) -> None:
    cloudflare.record("late", at=290, published_after=600)
    delivered = [await cloudflare.poll(at=at) for at in range(300, 3900, _INTERVAL_S)]
    assert sum(delivered, []) == ["late"]


@pytest.mark.asyncio
async def test_a_late_event_older_than_one_already_delivered_is_not_dropped(cloudflare: _Cloudflare) -> None:
    cloudflare.record("late", at=100, published_after=400)
    cloudflare.record("prompt", at=200)
    assert await cloudflare.poll(at=300) == ["prompt"]
    assert await cloudflare.poll(at=600) == ["late"]
    assert await cloudflare.poll(at=900) == []


@pytest.mark.asyncio
async def test_a_skipped_run_loses_nothing(cloudflare: _Cloudflare) -> None:
    cloudflare.record("during-skipped-run", at=400)
    assert await cloudflare.poll(at=300) == []
    assert await cloudflare.poll(at=900) == ["during-skipped-run"]


@pytest.mark.asyncio
async def test_a_batch_ingest_did_not_accept_is_read_again(cloudflare: _Cloudflare) -> None:
    cloudflare.record("evt", at=200)
    assert await cloudflare.poll(at=300, accepted=False) == ["evt"]
    assert await cloudflare.poll(at=600) == ["evt"]
    assert await cloudflare.poll(at=900) == []


@pytest.mark.asyncio
async def test_a_backlog_over_the_page_cap_does_not_hold_back_new_events(cloudflare: _Cloudflare) -> None:
    """The overlap re-reads events already delivered. When it holds more than a
    poll may read, the newest events must come first, or a busy zone would
    report an attack half an hour after it began."""
    for second in range(300):
        for n in range(8):
            cloudflare.record(f"old-{second}-{n}", at=second)
    await cloudflare.poll(at=300)
    cloudflare.record("new", at=590)
    assert "new" in await cloudflare.poll(at=600)


@pytest.mark.asyncio
async def test_a_second_fuller_than_a_page_does_not_hide_the_rest_of_the_window(waf: _Cloudflare) -> None:
    """Paging is by timestamp, so a page filled by one second cannot advance on
    its own and has to step past it."""
    waf.record("before", at=100)
    for n in range(150):
        waf.record(f"burst-{n}", at=200)
    waf.record("after", at=250)
    delivered = await waf.poll(at=300)
    assert {"before", "after"} <= set(delivered)
    assert len(delivered) == len(set(delivered))
