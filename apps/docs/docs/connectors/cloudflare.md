---
sidebar_position: 9
title: Cloudflare Audit Logs
description: Account-scope audit log entries from Cloudflare — admin actions, API token usage, edge config changes — into AiSOC.
---

# Cloudflare Audit Logs

The Cloudflare connector pulls **account-scope audit log entries** from the Cloudflare API — every administrative action taken in the dashboard or via API, including DNS changes, WAF rule edits, page rule modifications, API token creation, and member role changes.

## What you get

Cloudflare identifies a change by a verb and a resource type that only mean something together: `delete` is written for a DNS record, a zone and an R2 bucket alike. The connector joins them into one `action`, which is what detection rules match on.

| Cloudflare writes | `action` |
|---|---|
| `delete` on `dns.record` | `dns_record.delete` |
| `delete` on `zone` | `zone.delete` |
| `token_create` on `account` | `token.create` |
| `access_create_policy` on `access` | `access_policy.create`, with `decision` (`allow`, `deny`, `bypass`, `non_identity`) |
| `rulesets_update` that switches off a rule in a protective phase | `waf_rule.disable` |
| `rulesets_update` that deletes one | `waf_rule.delete` |

Events are normalized with `source: cloudflare` and `event_type: cloudflare.<action>`. The original entry is kept unchanged under `raw_event`.

:::note What the account log does not contain
Creating, editing or revoking a **personal** API token (**My Profile → API Tokens**) is an action on a user, not on the account, and does not appear in the account audit log. Tokens created under **Manage Account → Account API Tokens** do appear. Review personal tokens in the Cloudflare dashboard.
:::

## Prerequisites

- A **Cloudflare account ID**. Find it at the bottom right of any zone overview page.
- A **Cloudflare API token** with at minimum:
  - **Account → Audit Logs → Read**
  - (Optional) **Account → Account Settings → Read** for member resolution
- The token must be created under **My Profile → API Tokens** and restricted to the one account. **Test connection** verifies it against `/user/tokens/verify`, which does not recognise tokens created under **Manage Account → Account API Tokens**. A personal token stops working if its owner leaves the account, so create it from a service user.

We strongly recommend creating a dedicated `aisoc-readonly` token with only the audit-log scope. Do not reuse your global API key.

## Setup walkthrough

### 1. Create the API token

1. **Cloudflare dashboard → My Profile → API Tokens → Create Token**.
2. Use the **Custom token** template.
3. Permissions:
   - **Account** | **Audit Logs** | **Read**
4. Account Resources: **Include → Specific account → &lt;your account&gt;**.
5. (Optional) Set a TTL or IP restriction.
6. **Continue → Create Token**. Copy the token now — you won't see it again.

### 2. Find your account ID

Any zone's **Overview** page shows the account ID in the right-hand sidebar (32-character hex string). Or run:

```bash
curl -H "Authorization: Bearer $TOKEN" https://api.cloudflare.com/client/v4/accounts | jq -r '.result[].id'
```

### 3. Add the connector in AiSOC

1. **Connectors → Add connector → Cloudflare**.
2. `account_id` = the 32-character hex string.
3. `api_token` = the token from step 1 (stored encrypted in the credential vault).
4. **Test connection** → calls `GET /accounts/:id/audit_logs?per_page=1`.
5. **Save**.

## Polling details

- Default interval: **300 seconds**.
- The connector calls `GET /accounts/:id/audit_logs?since=<start>&direction=desc&per_page=1000&page=<n>` until a page comes back short, up to 25 pages (25,000 events) per poll. Reaching that limit is logged as `cloudflare.page_cap_reached`.
- Each poll reaches back two intervals plus 30 minutes, so an entry Cloudflare publishes late, or one from a skipped run, is still read. Events already ingested are recognised by their audit log `id` and not ingested twice.
- If a later page fails, the events already read are kept and the failure is logged.

## Severity heuristics

| Action | Severity |
|---|---|
| `zone.delete`, `zone_hold.delete` | `high` |
| `dns_record.delete` | `high` |
| `dns_record.delete` of an `_acme-challenge` TXT record | `info` |
| `token.create`, `token.update`, `token.delete`, `access_service_token.create` | `high` |
| `member.add`, `member.remove`, `member_role.update`, `owner.change` | `high` |
| `waf_rule.disable`, `waf_rule.delete` | `high` |
| An Access policy whose decision is `bypass` | `high` |
| Removing any Access policy, application or identity provider | `high` |
| Any other action that Cloudflare reports as failed | `low` |
| Everything else | `info` |

`_acme-challenge` TXT records are created and deleted on every certificate renewal. On an account with many zones they outnumber every other deletion, so they are recorded but not escalated.

Cloudflare does not publish a list of audit log action types. This table covers the ones seen in practice; an action it does not name is stored as `info` with its original type in `raw_event`.

## Troubleshooting

**`Authentication error (code: 10000)`** — token lacks the `Audit Logs Read` permission, or its owner has been removed from the account. Recreate it as described above.

**`Resource not found (code: 7003)`** — the account ID is wrong. Confirm against the dashboard sidebar — it is **not** the same as the zone ID.

**Empty results despite recent dashboard changes** — the audit log API only includes a subset of dashboard activity (administrative changes). Read-only browsing does not appear. This is expected and matches Cloudflare's documented behavior.

## Related

- [GitHub Audit + Code Scanning](/docs/connectors/github) — for the source-control side of edge changes (e.g. workers committed to a repo before they were deployed).
- For zone-level WAF and bot events, see the dedicated **Cloudflare Logpush** documentation (separate, paid feature) — out of scope for this connector.

<!-- BEGIN GENERATED FIELD REFERENCE -->

## Configuration reference

{/* Generated by scripts/generate_connector_docs.py from the connector's
    schema(). Edit the schema, not this table. */}

| Field | Label | Type | Required | Default | Notes |
|-------|-------|------|----------|---------|-------|
| `account_id` | Account ID | string | yes | — | Found in the Cloudflare dashboard under any zone's Overview, lower-right pane ("Account ID"). |
| `api_token` | API Token | secret | yes | — | **encrypted at rest** · Account-scoped API token with the Audit Logs: Read permission. Avoid using the legacy Global API Key. |

:::note Credential handling
`api_token` is encrypted at rest by the credential vault before the row is written, and decrypted only at poll time. The value is never logged and never returned by the API. See [credential vault](../operations/credentials.md).
:::

<!-- END GENERATED FIELD REFERENCE -->
