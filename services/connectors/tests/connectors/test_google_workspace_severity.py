"""Workspace severity follows the event names Google documents, matched whole.

The Reports API's ``token`` application writes one ``activity`` event each time
an authorised application calls a Google API for a user, with the method and
the response size as parameters. The connector listed ``activity`` among its
high-risk names and compared by substring, so ordinary application traffic was
``high``, which is the severity the fusion service promotes to an alert.

Names are from https://developers.google.com/workspace/admin/reports/v1/appendix/activity
(the ``token``, ``login``, ``mobile``, ``admin-user-settings``,
``admin-delegated-admin-settings`` and ``admin-security-settings`` pages).
"""

from __future__ import annotations

from typing import Any

import pytest
from app.connectors.google_workspace import GoogleWorkspaceConnector

_SIGN_IN_SCOPES = [
    "openid",
    "https://www.googleapis.com/auth/userinfo.email",
    "https://www.googleapis.com/auth/userinfo.profile",
]


def _severity(application: str, name: str, parameters: list[dict[str, Any]] | None = None) -> str:
    raw = {
        "_aisoc_application": application,
        "id": {"uniqueQualifier": "evt-1", "time": "2026-01-01T00:00:00Z", "applicationName": application},
        "actor": {"email": "user@example.com"},
        "events": [{"name": name, "parameters": parameters or []}],
    }
    # normalize() reads no instance state, so no service-account key is needed.
    connector = GoogleWorkspaceConnector.__new__(GoogleWorkspaceConnector)
    return connector.normalize(raw)["severity"]


def _authorize(scopes: list[str]) -> str:
    return _severity("token", "authorize", [{"name": "scope", "multiValue": scopes}])


class TestApplicationTraffic:
    def test_an_api_call_by_an_authorised_application_is_info(self) -> None:
        parameters = [
            {"name": "api_name", "value": "drive"},
            {"name": "method_name", "value": "drive.files.list"},
            {"name": "num_response_bytes", "intValue": "2048"},
        ]
        assert _severity("token", "activity", parameters) == "info"

    def test_a_sign_in_only_grant_is_info(self) -> None:
        assert _authorize(_SIGN_IN_SCOPES) == "info"

    @pytest.mark.parametrize("scope", ["https://mail.google.com/", "https://www.googleapis.com/auth/drive"])
    def test_a_grant_that_reaches_data_is_high(self, scope: str) -> None:
        assert _authorize([*_SIGN_IN_SCOPES, scope]) == "high"

    def test_a_grant_whose_scopes_are_not_stated_stays_high(self) -> None:
        assert _severity("token", "authorize") == "high"
        assert _authorize([]) == "high"


class TestNamesAreMatchedWhole:
    @pytest.mark.parametrize(
        ("application", "name", "expected"),
        [
            ("mobile", "SUSPICIOUS_ACTIVITY_EVENT", "medium"),
            ("admin", "CHANGE_PASSWORD_ON_NEXT_LOGIN", "info"),
            # A mistyped screen lock, reported by the phone.
            ("mobile", "FAILED_PASSWORD_ATTEMPTS_EVENT", "low"),
        ],
    )
    def test_a_name_containing_a_high_risk_one_is_not_high(self, application: str, name: str, expected: str) -> None:
        assert _severity(application, name) == expected

    @pytest.mark.parametrize(
        ("application", "name"),
        [
            ("admin", "GRANT_ADMIN_PRIVILEGE"),
            ("admin", "REVOKE_ADMIN_PRIVILEGE"),
            ("admin", "GRANT_DELEGATED_ADMIN_PRIVILEGES"),
            ("admin", "ASSIGN_ROLE"),
            ("admin", "UNASSIGN_ROLE"),
            ("admin", "CREATE_ROLE"),
            ("admin", "DELETE_ROLE"),
            ("admin", "TURN_OFF_2_STEP_VERIFICATION"),
            ("admin", "UNENROLL_USER_FROM_STRONG_AUTH"),
            ("admin", "ENFORCE_STRONG_AUTHENTICATION"),
            ("admin", "ALLOW_STRONG_AUTHENTICATION"),
            ("admin", "CHANGE_PASSWORD"),
            ("admin", "SUSPEND_USER"),
            ("admin", "UNSUSPEND_USER"),
            ("mobile", "DEVICE_COMPROMISED_EVENT"),
        ],
    )
    def test_a_documented_high_risk_event_is_high(self, application: str, name: str) -> None:
        assert _severity(application, name) == "high"
