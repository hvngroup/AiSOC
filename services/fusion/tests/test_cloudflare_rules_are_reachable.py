"""The shipped Cloudflare detections match what the connector emits.

The rules clause on a flat ``action`` (and ``decision``). Cloudflare nests its
own ``action`` as an object, which the engine lifts out of ``raw_event`` as is,
so without a scalar from the connector the matcher compared an object against
a string and none of these rules could fire.

This drives the real engine field resolution, matcher and shipped ruleset over
the envelopes that ``services/connectors/tests/test_cloudflare_audit_vocabulary.py``
pins against the real connector.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from app.services.detection_engine import DetectionEngine


def _envelope(vendor_action: str, resource: str, action: str | None, decision: str | None = None, **extra: Any) -> dict[str, Any]:
    raw = {
        "id": "evt-1",
        "when": "2026-01-01T00:00:00Z",
        "action": {"type": vendor_action, "result": True, "info": ""},
        "actor": {"id": "actor-1", "type": "user", "email": "ops@example.com", "ip": "203.0.113.9"},
        "resource": {"type": resource, "id": "res-1"},
        **extra,
    }
    emitted = {} if action is None else {"action": action, "decision": decision}
    return {
        "source": "cloudflare",
        "external_id": "evt-1",
        "title": f"Cloudflare {action}",
        "severity": "high",
        "actor": "ops@example.com",
        "actor_email": "ops@example.com",
        "src_ip": "203.0.113.9",
        "event_type": f"cloudflare.{action}",
        "raw_event": raw,
        "created_at": "2026-01-01T00:00:00Z",
        **emitted,
    }


def _hits(envelope: dict[str, Any]) -> set[str]:
    message = {"tenant_id": "t-1", "ocsf_event": {"raw_data": json.dumps(envelope)}}
    return {hit.rule_id for hit in DetectionEngine().evaluate(message)}


@pytest.mark.parametrize(
    ("envelope", "rule_id"),
    [
        (_envelope("rulesets_update", "rulesets", "waf_rule.disable"), "det-cloud-182"),
        (_envelope("access_create_policy", "access", "access_policy.create", "bypass"), "det-cloud-183"),
    ],
)
def test_the_rule_fires(envelope: dict[str, Any], rule_id: str) -> None:
    assert rule_id in _hits(envelope)


@pytest.mark.parametrize(
    "envelope",
    [
        _envelope("access_create_policy", "access", "access_policy.create", "allow"),
        _envelope("rulesets_update", "rulesets", "rulesets.update"),
        _envelope("create", "dns.record", "dns_record.create"),
        # Without the connector's scalar only the vendor object is left.
        _envelope("access_create_policy", "access", None),
    ],
)
def test_other_changes_do_not(envelope: dict[str, Any]) -> None:
    assert not {h for h in _hits(envelope) if h in {"det-cloud-181", "det-cloud-182", "det-cloud-183"}}
