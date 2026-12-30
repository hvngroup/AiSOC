"""
Cloudflare audit logs connector.

Pulls the account-level audit log from the Cloudflare API. Auth is the
modern API token model — recommend a token scoped to ``Account: Audit Logs:
Read`` (and optionally ``Account: Account Settings: Read`` if you want
metadata). Account-scoped tokens beat global API keys for blast radius.

Endpoint: ``GET /accounts/{account_id}/audit_logs`` returns user/admin
activity such as zone changes, API token grants, member adds/removes, WAF
rule edits, and so on. Poll windows abut, so every page of a window is read:
a row left on an unread page is never requested again.

What the log does not hold: actions on a *user* rather than on the account,
such as creating a personal API token under My Profile. Those are absent from
the account log whatever the token's permissions.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import structlog

from app.connectors._paging import DEFAULT_MAX_PAGES
from app.connectors.base import BaseConnector, Capability, ConnectorSchema, Field, OAuthHints

logger = structlog.get_logger()

_BASE = "https://api.cloudflare.com/client/v4"
#: The most the endpoint accepts.
_PER_PAGE = 1000
#: How far behind the poll window an audit entry may still be appearing.
#: Cloudflare states no figure, so this is a margin rather than a vendor fact;
#: the overlap it adds costs a re-read, never a second event.
_LATE_ENTRY_ALLOWANCE_S = 1800

#: Spellings of the operation inside ``action.type``, folded to one form.
_VERBS = {
    "add": "add",
    "added": "add",
    "create": "create",
    "created": "create",
    "delete": "delete",
    "deleted": "delete",
    "disable": "disable",
    "disabled": "disable",
    "enable": "enable",
    "enabled": "enable",
    "remove": "remove",
    "removed": "remove",
    "update": "update",
    "updated": "update",
}

#: Ruleset phases that hold protections. The others configure redirects,
#: caching and transforms, where switching a rule off is not a weakening.
_PROTECTIVE_PHASES = frozenset(
    {
        "ddos_l4",
        "ddos_l7",
        "http_ratelimit",
        "http_request_firewall_custom",
        "http_request_firewall_managed",
        "http_request_sbfm",
        "http_response_firewall_managed",
    }
)


def _value(raw: dict[str, Any], side: str) -> dict[str, Any]:
    """The ``new`` or ``old`` object an event carries, or ``{}``.

    Some events put it in ``newValueJson`` as an object, others in
    ``newValue`` as a JSON string.
    """
    for key in (f"{side}ValueJson", f"{side}Value"):
        value = raw.get(key)
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except ValueError:
                continue
        if isinstance(value, dict) and value:
            return value
    return {}


def _rules(value: dict[str, Any], key: str) -> list[dict[str, Any]]:
    rows = value.get(key)
    return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []


def _canonical_action(raw: dict[str, Any]) -> str | None:
    """Name an event ``<thing>.<verb>``, e.g. ``dns_record.delete``.

    ``action.type`` alone does not identify what happened: ``delete`` is
    written for a DNS record, a zone and an R2 bucket alike. Three shapes
    occur: a bare verb with the thing in ``resource.type``, a phrase holding
    both (``access_create_policy``), and a camelCase phrase.
    """
    action_type = str((raw.get("action") or {}).get("type") or "")
    if not action_type:
        return None
    resource = str((raw.get("resource") or {}).get("type") or "").replace(".", "_")

    words = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", action_type).lower().split("_")
    if len(words) > 1 and "_" not in action_type:
        verb: str | None = words[-1]  # camelCase always ends in its verb
    else:
        verb = next((w for w in words if w in _VERBS), None)
    if verb is None:
        name = "_".join(words)
        return f"{resource}.{name}" if resource else name
    words.remove(verb)
    return f"{'_'.join(words) or resource or 'unknown'}.{_VERBS.get(verb, verb)}"


def _weakened_protection(raw: dict[str, Any]) -> str | None:
    """``waf_rule.disable`` or ``waf_rule.delete`` if a ruleset edit did that.

    Both arrive as an ordinary ``rulesets_update``; only the before and after
    rule lists tell them apart from any other edit.
    """
    if (raw.get("metadata") or {}).get("phase") not in _PROTECTIVE_PHASES:
        return None
    old, new = _value(raw, "old"), _value(raw, "new")
    was_on = {rule.get("id") for rule in _rules(old, "modified_rules") if rule.get("enabled") is True}
    if any(rule.get("enabled") is False and rule.get("id") in was_on for rule in _rules(new, "modified_rules")):
        return "waf_rule.disable"
    # A deletion with a creation beside it is a rule being replaced, which
    # Cloudflare does to its own managed rules.
    if _rules(old, "deleted_rules") and not _rules(new, "created_rules"):
        return "waf_rule.delete"
    return None


def _is_certificate_validation_record(raw: dict[str, Any]) -> bool:
    """A TXT record that exists only while a certificate is being issued."""
    record = _value(raw, "old") or _value(raw, "new")
    return record.get("type") == "TXT" and str(record.get("name") or "").startswith("_acme-challenge.")


class CloudflareConnector(BaseConnector):
    """Cloudflare account audit logs."""

    connector_id = "cloudflare"
    connector_name = "Cloudflare"
    # ``saas`` covers admin/config audit; the actual edge product is a
    # network service but our data here is operator activity, not packets.
    connector_category = "saas"

    @classmethod
    def schema(cls) -> ConnectorSchema:
        return ConnectorSchema(
            connector_id=cls.connector_id,
            connector_name=cls.connector_name,
            category=cls.connector_category,
            description=(
                "Cloudflare account audit logs (zone changes, API token "
                "grants, member adds, WAF/firewall edits) via the v4 API. "
                "Requires an API token scoped to Account: Audit Logs: Read."
            ),
            docs_url="/docs/connectors/cloudflare",
            fields=[
                Field(
                    "account_id",
                    "string",
                    "Account ID",
                    placeholder="abc123def456...",
                    help_text=('Found in the Cloudflare dashboard under any zone\'s Overview, lower-right pane ("Account ID").'),
                ),
                Field(
                    "api_token",
                    "secret",
                    "API Token",
                    help_text=("Account-scoped API token with the Audit Logs: Read permission. Avoid using the legacy Global API Key."),
                ),
            ],
            # Cloudflare doesn't have a meaningful OAuth flow for this API;
            # the token model is the recommended path for service-to-service.
            oauth=OAuthHints(
                supported_in_hosted=False,
                authorize_url=None,
                token_url=None,
                scopes=[],
            ),
        )

    @classmethod
    def capabilities(cls) -> tuple[Capability, ...]:
        # Cloudflare account audit logs (admin / config changes).
        return (Capability.PULL_AUDIT,)

    #: Ingest cursor: the ids already ingested, not an event-time watermark. A
    #: late entry is older than ones already read, and a watermark would drop
    #: it as seen.
    dedup_identity_field = ("id",)

    def __init__(self, account_id: str, api_token: str):
        self._account_id = account_id
        self._api_token = api_token

    # --------------------------- auth ---------------------------

    def _headers(self) -> dict[str, str]:
        # Cloudflare's recommended header for API tokens — distinct from
        # the legacy ``X-Auth-Email`` + ``X-Auth-Key`` global-key model.
        return {
            "Authorization": f"Bearer {self._api_token}",
            "Accept": "application/json",
        }

    # ------------------------- contract -------------------------

    async def test_connection(self) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                # ``/user/tokens/verify`` is the canonical token-health
                # endpoint; it returns 200 + ``status: active`` for a good
                # token without needing any account scope.
                resp = await client.get(
                    f"{_BASE}/user/tokens/verify",
                    headers=self._headers(),
                )
                if resp.status_code != 200:
                    return {
                        "success": False,
                        "connector": self.connector_id,
                        "error": f"HTTP {resp.status_code}: {resp.text[:300]}",
                    }
                token_status = resp.json().get("result", {}).get("status")
                if token_status != "active":
                    return {
                        "success": False,
                        "connector": self.connector_id,
                        "error": f"Token status: {token_status}",
                    }

                # Now confirm the token has audit-log access for this account
                # by issuing a 1-record list. 403 here means "token is good
                # but missing the Audit Logs: Read permission" — that's a
                # different and more useful error than a generic auth fail.
                audit_resp = await client.get(
                    f"{_BASE}/accounts/{self._account_id}/audit_logs",
                    headers=self._headers(),
                    params={"per_page": 1},
                )
                if audit_resp.status_code != 200:
                    return {
                        "success": False,
                        "connector": self.connector_id,
                        "error": (f"Token verified but audit_logs failed: HTTP {audit_resp.status_code}: {audit_resp.text[:200]}"),
                    }

            return {
                "success": True,
                "connector": self.connector_id,
                "account_id": self._account_id,
            }
        except Exception as exc:
            return {"success": False, "connector": self.connector_id, "error": str(exc)}

    async def fetch_alerts(self, since_seconds: int = 300) -> list[dict[str, Any]]:
        # Two intervals cover a run the scheduler skipped; the allowance covers
        # entries that appeared after their window was read. The cursor drops
        # what the overlap reads again.
        lookback = self.contiguous_since_seconds(since_seconds) + _LATE_ENTRY_ALLOWANCE_S
        since = (datetime.now(UTC) - timedelta(seconds=lookback)).strftime("%Y-%m-%dT%H:%M:%SZ")
        entries: dict[str, dict[str, Any]] = {}

        async with httpx.AsyncClient(timeout=30.0) as client:
            for page in range(1, DEFAULT_MAX_PAGES + 1):
                try:
                    resp = await client.get(
                        f"{_BASE}/accounts/{self._account_id}/audit_logs",
                        headers=self._headers(),
                        params={"since": since, "per_page": _PER_PAGE, "page": page, "direction": "desc"},
                    )
                except httpx.HTTPError as exc:
                    if page == 1:
                        raise
                    # Keep what was read; the next poll's overlap asks again.
                    logger.warning("cloudflare.next_page_error", page=page, rows=len(entries), error=str(exc))
                    break
                if resp.status_code != 200:
                    logger.warning(
                        "cloudflare.fetch_failed",
                        status=resp.status_code,
                        page=page,
                        rows=len(entries),
                        body=resp.text[:300],
                    )
                    break
                rows = resp.json().get("result") or []
                # Newest first, so an event arriving mid-read pushes a row
                # already seen onto the next page.
                for position, row in enumerate(rows):
                    entries.setdefault(row.get("id") or f"{page}:{position}", row)
                if len(rows) < _PER_PAGE:
                    break
            else:
                logger.warning("cloudflare.page_cap_reached", pages=DEFAULT_MAX_PAGES, rows=len(entries))

        return [self.normalize(e) for e in self.apply_checkpoint(list(entries.values()))]

    # ----------------------- normalize --------------------------

    # Actions with material security impact, as named by ``_canonical_action``.
    # Cloudflare publishes no list of ``action.type`` values, so these follow
    # what the log is seen to contain. Removing anything under Access is
    # handled separately, by prefix.
    _HIGH_RISK_ACTIONS = frozenset(
        {
            # API token / authentication changes
            "token.create",
            "token.delete",
            "token.update",
            "access_service_token.create",
            # account membership
            "member.add",
            "member.remove",
            "member_role.update",
            "owner.change",
            # removing a protection is a classic ATT&CK T1562 pattern
            "firewall.delete",
            "waf_package.delete",
            "waf_rule.delete",
            "waf_rule.disable",
            # zone / DNS deletions
            "zone.delete",
            "zone_hold.delete",
            "dns_record.delete",
        }
    )

    def _is_high_risk(self, raw: dict[str, Any], action: str | None, decision: str | None) -> bool:
        if action is None:
            return False
        if action == "dns_record.delete" and _is_certificate_validation_record(raw):
            return False
        return action in self._HIGH_RISK_ACTIONS or decision == "bypass" or (action.startswith("access_") and action.endswith(".delete"))

    def normalize(self, raw: dict[str, Any]) -> dict[str, Any]:
        vendor_action = raw.get("action") or {}
        action_type = vendor_action.get("type", "")
        actor = raw.get("actor") or {}
        resource = raw.get("resource") or {}

        action = _weakened_protection(raw) or _canonical_action(raw)
        # Only an Access policy has one: allow, deny, bypass or non_identity.
        decision = _value(raw, "new").get("decision") if action and action.startswith("access_") else None

        # Severity heuristic: high-risk actions → high; failed actions
        # (action.result == false) → low; ``info`` for everything else.
        severity = "info"
        if self._is_high_risk(raw, action, decision):
            severity = "high"
        elif vendor_action.get("result") is False:
            severity = "low"

        actor_email = actor.get("email")

        return {
            "source": self.connector_id,
            "external_id": raw.get("id", ""),
            "title": f"Cloudflare {action}" if action else "Cloudflare audit event",
            "description": (
                f"actor={actor_email or actor.get('id', 'unknown')}; "
                f"action={action_type}; "
                f"resource={resource.get('type', '')}/{resource.get('id', '')}"
            ),
            "severity": severity,
            "actor": actor.get("email") or actor.get("id"),
            "actor_email": actor_email,
            "src_ip": raw.get("actor", {}).get("ip"),
            # Scalars the detection rules match on. The vendor's own ``action``
            # is an object, and stays intact under ``raw_event``.
            "action": action,
            "decision": decision,
            "event_type": f"cloudflare.{action}" if action else "cloudflare.audit",
            "raw_event": raw,
            "created_at": raw.get("when"),
        }
