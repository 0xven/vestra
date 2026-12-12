"""Outbound notification and remediation ticket dispatchers for Vestra.

Loads per-org connector credentials through `src.appstore.connectors` and
invokes the Slack or Jira client without crashing when a connector is
unconfigured or a remote provider returns an error. All errors are redacted so
credentials never leak into responses, logs, or audit metadata.
"""

from typing import Any, Dict, List, Mapping, Optional

from src.appstore import connectors
from src.config import public_base_url, resolve_connector_passphrase
from src.integrations.base import IntegrationError, ProviderNotConfiguredError
from src.integrations.providers.jira import _redact_jira_error, build_jira_client
from src.integrations.providers.slack import _redact_slack_error, build_slack_client

_SEVERITY_LABELS = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "warning": "WARNING",
    "medium": "WARNING",
    "low": "INFO",
    "info": "INFO",
}


def _build_link_url(config: Mapping[str, Any], link_path: str) -> str:
    base = public_base_url(config or {})
    cleaned_path = str(link_path or "/monitoring").strip() or "/monitoring"
    if cleaned_path.startswith("https://") or cleaned_path.startswith("http://"):
        return cleaned_path
    if not cleaned_path.startswith("/"):
        cleaned_path = "/" + cleaned_path
    return "%s%s" % (base.rstrip("/"), cleaned_path)


def dispatch_slack_alert(
    store: Any,
    org_id: str,
    config: Mapping[str, Any],
    *,
    title: str,
    summary: str,
    severity: str = "warning",
    link_path: str = "/monitoring",
    channel_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Post a Vestra-branded compliance drift alert to the org's Slack channel.

    Returns an honest status dict (`{"delivered": False, "reason": ...}`)
    without raising when Slack is unconfigured or delivery fails.
    """
    if store is None or not str(org_id or "").strip():
        return {"delivered": False, "reason": "Slack connector is not configured"}

    cfg = dict(config or {})
    passphrase = resolve_connector_passphrase(cfg)
    settings = connectors.get_credentials_for_check(store, str(org_id), "slack", passphrase)
    if not settings or not str(settings.get("_secret_value") or "").strip():
        return {"delivered": False, "reason": "Slack connector is not configured"}

    target_channel = str(
        channel_id or settings.get("channel_id") or settings.get("default_channel") or ""
    ).strip()
    if not target_channel:
        return {"delivered": False, "reason": "Slack channel_id is not configured"}

    secret = str(settings.get("_secret_value") or "").strip()
    effective_settings = dict(settings)
    effective_settings["channel_id"] = target_channel

    try:
        client = build_slack_client(effective_settings, secret_value=secret)
    except ProviderNotConfiguredError:
        return {"delivered": False, "reason": "Slack connector is not configured"}
    except Exception as exc:
        return {"delivered": False, "reason": _redact_slack_error(str(exc), secret)}

    clean_title = str(title or "Compliance alert").strip()[:150]
    clean_summary = str(summary or "A compliance check requires attention.").strip()[:1000]
    norm_severity = str(severity or "warning").strip().lower()
    severity_badge = _SEVERITY_LABELS.get(norm_severity, norm_severity.upper() or "WARNING")
    full_url = _build_link_url(cfg, link_path)

    fallback_text = "[Vestra %s] %s: %s (%s)" % (severity_badge, clean_title, clean_summary, full_url)
    blocks = [
        {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": ("Vestra %s: %s" % (severity_badge, clean_title))[:150],
            },
        },
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": "%s\n<%s|Open in Vestra>" % (clean_summary, full_url),
            },
        },
        {
            "type": "context",
            "elements": [
                {
                    "type": "mrkdwn",
                    "text": "Vestra continuous compliance alert | Severity: *%s*" % severity_badge,
                },
            ],
        },
    ]

    try:
        response = client.post_message(target_channel, fallback_text, blocks=blocks)
    except IntegrationError as exc:
        return {"delivered": False, "reason": _redact_slack_error(str(exc), secret)}
    except Exception as exc:
        return {"delivered": False, "reason": _redact_slack_error(str(exc), secret)}

    return {
        "delivered": True,
        "channel_id": str(response.get("channel") or target_channel),
        "ts": str(response.get("ts") or ""),
        "severity": norm_severity or "warning",
        "link_url": full_url,
        "is_demo": bool(response.get("is_demo", False)),
    }


def dispatch_jira_ticket(
    store: Any,
    org_id: str,
    config: Mapping[str, Any],
    *,
    summary: str,
    description: str,
    labels: Optional[List[str]] = None,
    issue_type: str = "Task",
) -> Dict[str, Any]:
    """Create a Vestra remediation ticket in the org's configured Jira project.

    Returns an honest status dict (`{"created": False, "reason": ...}`)
    without raising when Jira is unconfigured or creation fails.
    """
    if store is None or not str(org_id or "").strip():
        return {"created": False, "reason": "Jira connector is not configured"}

    cfg = dict(config or {})
    passphrase = resolve_connector_passphrase(cfg)
    settings = connectors.get_credentials_for_check(store, str(org_id), "jira", passphrase)
    if not settings or not str(settings.get("_secret_value") or "").strip():
        return {"created": False, "reason": "Jira connector is not configured"}

    secret = str(settings.get("_secret_value") or "").strip()
    try:
        client = build_jira_client(settings, secret_value=secret)
    except ProviderNotConfiguredError:
        return {"created": False, "reason": "Jira connector is not configured"}
    except Exception as exc:
        return {"created": False, "reason": _redact_jira_error(str(exc), secret)}

    clean_summary = str(summary or "").strip()[:255]
    if not clean_summary:
        return {"created": False, "reason": "Ticket summary must not be empty"}

    clean_description = str(description or "").strip()
    if "vestra" not in clean_description.lower():
        clean_description = (
            "%s\n\nCreated by Vestra continuous compliance." % clean_description
            if clean_description
            else "Created by Vestra continuous compliance."
        )

    final_labels: List[str]
    if labels is None:
        final_labels = ["vestra", "compliance"]
    else:
        final_labels = [str(label).strip() for label in labels if str(label).strip()]

    try:
        issue = client.create_issue(
            summary=clean_summary,
            description=clean_description,
            issue_type=issue_type,
            labels=final_labels,
        )
    except IntegrationError as exc:
        return {"created": False, "reason": _redact_jira_error(str(exc), secret)}
    except Exception as exc:
        return {"created": False, "reason": _redact_jira_error(str(exc), secret)}

    return {
        "created": True,
        "external_key": str(issue["key"]),
        "external_id": str(issue.get("id") or ""),
        "external_url": str(issue["url"]),
        "is_demo": bool(issue.get("is_demo", False)),
    }
