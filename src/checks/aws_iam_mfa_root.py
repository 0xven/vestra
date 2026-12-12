"""PCI DSS 8.4.2 / SOC 2 CC6.1: AWS root account and console IAM users require MFA.

Reads AWS IAM account summary (`iam:GetAccountSummary`), user inventory
(`iam:ListUsers`), and per-user MFA device assignments (`iam:ListMFADevices`).
Fails when the AWS root account does not have MFA enabled, when active root
access keys are present, or when any console-enabled IAM user lacks a
registered MFA device.

Programmatic-only IAM users with no console password activity are reported in
totals for transparency without failing console MFA enforcement.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "8.4.2"
CHECK_MODULE = "aws_iam_mfa_root"
SCOPE = (
    "AWS account root MFA posture, absence of root access keys, and MFA "
    "registration on every console-enabled IAM user"
)
ENDPOINTS = [
    "IAM GetAccountSummary",
    "IAM ListUsers",
    "IAM ListMFADevices",
]


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        data = client.get_iam_mfa_summary()
        if not isinstance(data, dict) or not isinstance(data.get("root_mfa_enabled"), bool):
            raise IntegrationError(
                "AWS IAM MFA summary payload did not include a boolean root_mfa_enabled flag",
                kind="malformed_response",
            )

        raw_users = data.get("users")
        if raw_users is None:
            raw_users = []
        if not isinstance(raw_users, list) or not all(isinstance(u, dict) for u in raw_users):
            raise IntegrationError(
                "AWS IAM MFA summary payload did not return a valid users list",
                kind="malformed_response",
            )

        root_mfa_enabled: bool = data["root_mfa_enabled"]
        root_access_keys_present = int(data.get("root_access_keys_present") or 0)
        account_id = str(data.get("account_id") or getattr(client, "account_id", "") or "aws-account")

        failing_items: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        root_reasons: List[str] = []
        if not root_mfa_enabled:
            root_reasons.append("AWS root account does not have MFA enabled")
        if root_access_keys_present > 0:
            root_reasons.append(
                "AWS root account has %d active access key(s)" % root_access_keys_present
            )

        root_id = "root:%s" % account_id
        if root_reasons:
            root_entry = {
                "id": root_id,
                "name": "AWS Root Account (%s)" % account_id,
                "resource_type": "aws_root_account",
                "status": "failing",
                "root_mfa_enabled": root_mfa_enabled,
                "root_access_keys_present": root_access_keys_present,
                "reason": "; ".join(root_reasons),
            }
            failing_items.append(root_entry)
        else:
            passing_entities.append({
                "id": root_id,
                "name": "AWS Root Account (%s)" % account_id,
                "resource_type": "aws_root_account",
                "status": "passing",
                "root_mfa_enabled": True,
                "root_access_keys_present": 0,
                "reason": "",
            })

        console_users_checked = 0
        console_users_with_mfa = 0
        console_users_missing_mfa = 0
        non_console_users = 0

        for user in raw_users:
            user_name = str(user.get("user_name") or "unknown")
            user_id = str(user.get("user_id") or user_name)
            arn = str(user.get("arn") or "")
            has_console = bool(user.get("console_access", False))
            has_mfa = user.get("mfa_enabled") is True
            mfa_count = int(user.get("mfa_device_count") or (1 if has_mfa else 0))

            if not has_console:
                non_console_users += 1
                continue

            console_users_checked += 1
            if has_mfa:
                console_users_with_mfa += 1
                passing_entities.append({
                    "id": user_id,
                    "name": user_name,
                    "arn": arn,
                    "resource_type": "iam_user",
                    "status": "passing",
                    "console_access": True,
                    "mfa_enabled": True,
                    "mfa_device_count": mfa_count,
                    "reason": "",
                })
            else:
                console_users_missing_mfa += 1
                failing_items.append({
                    "id": user_id,
                    "name": user_name,
                    "arn": arn,
                    "resource_type": "iam_user",
                    "status": "failing",
                    "console_access": True,
                    "mfa_enabled": False,
                    "mfa_device_count": mfa_count,
                    "reason": "Console-enabled IAM user has no registered MFA device",
                })

        all_entities = failing_items + passing_entities
        listed_failing, failing_truncated = capped(failing_items)
        listed_entities, entities_truncated = capped(all_entities)

        evidence = {
            "scope": SCOPE,
            "account_id": account_id,
            "root_mfa_enabled": root_mfa_enabled,
            "root_access_keys_present": root_access_keys_present,
            "users_total": len(raw_users),
            "console_users_checked": console_users_checked,
            "console_users_with_mfa": console_users_with_mfa,
            "console_users_missing_mfa": console_users_missing_mfa,
            "non_console_users_excluded": non_console_users,
            "total": len(all_entities),
            "passing_count": len(passing_entities),
            "failing_count": len(failing_items),
            "failing_items": listed_failing,
            "entities": listed_entities,
            "lists_truncated": failing_truncated or entities_truncated,
            "endpoints": ENDPOINTS,
        }

        if failing_items:
            parts: List[str] = []
            if not root_mfa_enabled:
                parts.append("root account lacks MFA")
            if root_access_keys_present > 0:
                parts.append("root account has active access keys")
            if console_users_missing_mfa > 0:
                parts.append(
                    "%d of %d console IAM user(s) lack MFA"
                    % (console_users_missing_mfa, console_users_checked)
                )
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="AWS IAM MFA posture failed: %s" % "; ".join(parts),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary=(
                "AWS root account has MFA enabled with no root access keys, and all %d "
                "console IAM user(s) have MFA registered" % console_users_checked
            ),
        )
    except Exception as exc:  # Every failure becomes visible evidence; the runner continues.
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "AWS IAM root and user MFA posture could not be checked",
        )
