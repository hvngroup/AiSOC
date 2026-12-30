"""``CloudflareConnector`` reads the vocabulary Cloudflare actually writes.

The audit log names an action by a bare verb plus a separate resource type
(``delete`` on ``dns.record``) or by a snake_case phrase
(``access_create_policy``, ``rulesets_update``). The connector compared
``action.type`` against camelCase names such as ``dnsRecordDelete``, which the
API does not return, so every real event was ``info`` and none of the shipped
Cloudflare detections could match. The older tests passed because their
fixtures used the invented names.

The payloads below keep the field structure of real audit log rows; every
value in them is made up.

The engine half of this proof is
``services/fusion/tests/test_cloudflare_rules_are_reachable.py``. Both services
name their top-level package ``app``, so one interpreter cannot import both;
the dictionaries pinned in ``TestTheEnvelopeTheEngineReplays`` are the seam.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest
import respx
from app.connectors import cloudflare as cloudflare_module
from app.connectors._paging import DEFAULT_MAX_PAGES
from app.connectors.cloudflare import CloudflareConnector

_ACCOUNT = "0123456789abcdef0123456789abcdef"
_URL = f"https://api.cloudflare.com/client/v4/accounts/{_ACCOUNT}/audit_logs"
_USER = {"id": "actor-1", "type": "user", "email": "ops@example.com", "ip": "203.0.113.9"}
_SYSTEM = {"id": "1", "type": "system"}


def _event(
    action: str,
    resource: str,
    *,
    actor: dict[str, Any] | None = None,
    result: bool = True,
    **extra: Any,
) -> dict[str, Any]:
    return {
        "id": "evt-1",
        "when": "2026-01-01T00:00:00Z",
        "interface": "UI",
        "action": {"type": action, "result": result, "info": ""},
        "actor": actor or _USER,
        "resource": {"type": resource, "id": "res-1"},
        "metadata": {"zone_name": "example.com"},
        **extra,
    }


def _rulesets_update(phase: str, before: bool, after: bool) -> dict[str, Any]:
    rule = {"id": "rule-1", "action": "block", "expression": "true", "description": "block scanners"}
    return _event(
        "rulesets_update",
        "rulesets",
        metadata={"id": "rs-1", "kind": "zone", "phase": phase, "zone_name": "example.com"},
        oldValueJson={"modified_rules": [{**rule, "enabled": before}], "rule_ids": ["rule-1"], "version": "1"},
        newValueJson={"modified_rules": [{**rule, "enabled": after}], "rule_ids": ["rule-1"], "version": "2"},
    )


def _dns_delete(name: str, record_type: str, actor: dict[str, Any]) -> dict[str, Any]:
    return _event(
        "delete",
        "dns.record",
        actor=actor,
        oldValueJson={"id": "rec-1", "name": name, "type": record_type, "content": "x", "zone_name": "example.com"},
    )


BYPASS_POLICY = _event("access_create_policy", "access", newValue='{"id": "pol-1", "name": "open", "decision": "bypass"}')
WAF_RULE_DISABLED = _rulesets_update("http_request_firewall_custom", True, False)


def _normalize(raw: dict[str, Any]) -> dict[str, Any]:
    return CloudflareConnector(_ACCOUNT, "t").normalize(raw)


class TestActionIsNamedByResourceAndVerb:
    @pytest.mark.parametrize(
        ("action", "resource", "expected"),
        [
            ("delete", "dns.record", "dns_record.delete"),
            ("delete", "zone", "zone.delete"),
            ("delete", "zone.hold", "zone_hold.delete"),
            ("token_create", "account", "token.create"),
            ("access_create_policy", "access", "access_policy.create"),
            ("access_update_application_policy", "access", "access_application_policy.update"),
            ("access_created_service_token", "access", "access_service_token.create"),
            ("rulesets_update", "rulesets", "rulesets.update"),
            ("change_setting", "zone", "zone.change_setting"),
            # The camelCase spelling is still understood.
            ("dnsRecordDelete", "zone", "dns_record.delete"),
            ("tokenCreate", "user", "token.create"),
            ("ownerChange", "account", "owner.change"),
        ],
    )
    def test_action(self, action: str, resource: str, expected: str) -> None:
        out = _normalize(_event(action, resource))
        assert out["action"] == expected
        assert out["event_type"] == f"cloudflare.{expected}"

    def test_an_event_with_no_action_is_not_given_one(self) -> None:
        out = _normalize({"id": "evt-1", "when": "2026-01-01T00:00:00Z"})
        assert out["action"] is None
        assert out["event_type"] == "cloudflare.audit"


class TestSeverity:
    @pytest.mark.parametrize(
        ("action", "resource"),
        [
            ("delete", "zone"),
            ("delete", "zone.hold"),
            ("token_create", "account"),
            ("access_created_service_token", "access"),
            ("access_delete_policy", "access"),
            ("ownerChange", "account"),
            ("memberRoleUpdate", "account"),
        ],
    )
    def test_material_changes_are_high(self, action: str, resource: str) -> None:
        assert _normalize(_event(action, resource))["severity"] == "high"

    @pytest.mark.parametrize(
        ("action", "resource"),
        [("create", "dns.record"), ("update", "zone.settings"), ("change_setting", "zone"), ("created", "certificate_pack")],
    )
    def test_routine_changes_stay_info(self, action: str, resource: str) -> None:
        assert _normalize(_event(action, resource))["severity"] == "info"

    def test_a_deleted_dns_record_is_high_whoever_deleted_it(self) -> None:
        """`system` is an actor type, not a promise the change was benign."""
        assert _normalize(_dns_delete("www.example.com", "A", _USER))["severity"] == "high"
        assert _normalize(_dns_delete("www.example.com", "A", _SYSTEM))["severity"] == "high"

    def test_certificate_validation_records_being_cleaned_up_is_info(self) -> None:
        """One TXT record is created and deleted per certificate renewal.
        Escalating those buries the deletions that matter."""
        assert _normalize(_dns_delete("_acme-challenge.example.com", "TXT", _SYSTEM))["severity"] == "info"
        assert _normalize(_dns_delete("_acme-challenge.example.com", "CNAME", _USER))["severity"] == "high"

    def test_a_failed_routine_change_is_low(self) -> None:
        assert _normalize(_event("update", "dns.record", result=False))["severity"] == "low"


class TestAccessPolicyDecision:
    def test_bypass_is_surfaced_and_high(self) -> None:
        out = _normalize(BYPASS_POLICY)
        assert (out["action"], out["decision"], out["severity"]) == ("access_policy.create", "bypass", "high")

    def test_turning_an_existing_policy_into_a_bypass_is_high(self) -> None:
        out = _normalize(_event("access_update_policy", "access", newValueJson={"decision": "bypass"}))
        assert (out["decision"], out["severity"]) == ("bypass", "high")

    def test_an_ordinary_policy_is_info(self) -> None:
        out = _normalize(_event("access_create_policy", "access", newValueJson={"decision": "allow"}))
        assert (out["decision"], out["severity"]) == ("allow", "info")

    @pytest.mark.parametrize("value", ["", "not json", "[1]", None, 7])
    def test_an_unreadable_value_is_not_a_decision(self, value: Any) -> None:
        assert _normalize(_event("access_create_policy", "access", newValue=value))["decision"] is None


class TestWafRuleDisabled:
    def test_switching_a_firewall_rule_off(self) -> None:
        out = _normalize(WAF_RULE_DISABLED)
        assert (out["action"], out["severity"]) == ("waf_rule.disable", "high")

    @pytest.mark.parametrize(
        ("phase", "before", "after"),
        [
            ("http_request_firewall_custom", False, True),
            ("http_request_firewall_custom", True, True),
            ("http_request_firewall_custom", False, False),
            # A redirect is not a protection.
            ("http_request_dynamic_redirect", True, False),
        ],
    )
    def test_other_ruleset_edits_are_not_a_disabled_rule(self, phase: str, before: bool, after: bool) -> None:
        out = _normalize(_rulesets_update(phase, before, after))
        assert (out["action"], out["severity"]) == ("rulesets.update", "info")

    def test_deleting_a_firewall_rule(self) -> None:
        raw = _event(
            "rulesets_update",
            "rulesets",
            metadata={"phase": "http_request_firewall_custom"},
            oldValueJson={"deleted_rules": [{"id": "rule-1"}], "rule_ids": ["rule-1"], "version": "1"},
            newValueJson={"rule_ids": [], "version": "2"},
        )
        out = _normalize(raw)
        assert (out["action"], out["severity"]) == ("waf_rule.delete", "high")

    def test_a_managed_rule_being_replaced_is_not_a_deletion(self) -> None:
        raw = _event(
            "rulesets_update",
            "rulesets",
            actor=_SYSTEM,
            metadata={"phase": "http_request_sbfm"},
            oldValueJson={"deleted_rules": [{"id": "rule-1"}], "rule_ids": ["rule-1"], "version": "1"},
            newValueJson={"created_rules": [{"id": "rule-2"}], "rule_ids": ["rule-2"], "version": "2"},
        )
        assert _normalize(raw)["severity"] == "info"


class TestTheEnvelopeTheEngineReplays:
    @pytest.mark.parametrize(
        ("raw", "action", "decision"),
        [(BYPASS_POLICY, "access_policy.create", "bypass"), (WAF_RULE_DISABLED, "waf_rule.disable", None)],
    )
    def test_envelope(self, raw: dict[str, Any], action: str, decision: str | None) -> None:
        vendor_action = raw["action"]["type"]
        resource = raw["resource"]
        assert _normalize(raw) == {
            "source": "cloudflare",
            "external_id": "evt-1",
            "title": f"Cloudflare {action}",
            "description": f"actor=ops@example.com; action={vendor_action}; resource={resource['type']}/res-1",
            "severity": "high",
            "actor": "ops@example.com",
            "actor_email": "ops@example.com",
            "src_ip": "203.0.113.9",
            "action": action,
            "decision": decision,
            "event_type": f"cloudflare.{action}",
            "raw_event": raw,
            "created_at": "2026-01-01T00:00:00Z",
        }


class TestPaging:
    """Poll windows abut, so a row left on an unread page is never requested again."""

    @staticmethod
    def _serve(total: int, page_size: int, *, fail_on: int | None = None):
        rows = [{**_event("update", "dns.record"), "id": f"evt-{n}"} for n in range(total)]

        def handler(request: httpx.Request) -> httpx.Response:
            page = int(request.url.params.get("page", "1"))
            assert int(request.url.params["per_page"]) == page_size
            if page == fail_on:
                return httpx.Response(500, text="bad gateway")
            return httpx.Response(200, json={"result": rows[(page - 1) * page_size : page * page_size]})

        return handler

    @pytest.fixture(autouse=True)
    def _small_pages(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(cloudflare_module, "_PER_PAGE", 10)

    @pytest.mark.asyncio
    @respx.mock
    @pytest.mark.parametrize(("total", "requests"), [(0, 1), (9, 1), (10, 2), (25, 3)])
    async def test_every_page_is_read(self, total: int, requests: int) -> None:
        route = respx.get(_URL).mock(side_effect=self._serve(total, 10))
        events = await CloudflareConnector(_ACCOUNT, "t").fetch_alerts()
        assert [e["external_id"] for e in events] == [f"evt-{n}" for n in range(total)]
        assert route.call_count == requests

    @pytest.mark.asyncio
    @respx.mock
    async def test_a_later_page_failing_keeps_the_earlier_ones(self) -> None:
        respx.get(_URL).mock(side_effect=self._serve(25, 10, fail_on=3))
        assert len(await CloudflareConnector(_ACCOUNT, "t").fetch_alerts()) == 20

    @pytest.mark.asyncio
    @respx.mock
    async def test_a_later_page_losing_the_connection_keeps_the_earlier_ones(self) -> None:
        serve = self._serve(25, 10)

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.params.get("page") == "2":
                raise httpx.ConnectError("reset")
            return serve(request)

        respx.get(_URL).mock(side_effect=handler)
        assert len(await CloudflareConnector(_ACCOUNT, "t").fetch_alerts()) == 10

    @pytest.mark.asyncio
    @respx.mock
    async def test_a_row_pushed_onto_the_next_page_is_not_reported_twice(self) -> None:
        """Newest first: an event arriving mid-read shifts every later page by one."""
        ids = [[f"evt-{n}" for n in range(10)], ["evt-9", "evt-10"]]
        pages = [[{**_event("update", "dns.record"), "id": i} for i in page] for page in ids]
        respx.get(_URL).mock(side_effect=[httpx.Response(200, json={"result": p}) for p in pages])
        events = await CloudflareConnector(_ACCOUNT, "t").fetch_alerts()
        assert [e["external_id"] for e in events] == [f"evt-{n}" for n in range(11)]

    @pytest.mark.asyncio
    @respx.mock
    async def test_reading_is_bounded_and_the_bound_is_announced(self, monkeypatch: pytest.MonkeyPatch) -> None:
        warnings: list[str] = []
        monkeypatch.setattr(cloudflare_module.logger, "warning", lambda event, **_: warnings.append(event))
        route = respx.get(_URL).mock(side_effect=self._serve(10 * (DEFAULT_MAX_PAGES + 5), 10))
        events = await CloudflareConnector(_ACCOUNT, "t").fetch_alerts()
        assert route.call_count == DEFAULT_MAX_PAGES
        assert len(events) == 10 * DEFAULT_MAX_PAGES
        assert warnings == ["cloudflare.page_cap_reached"]
