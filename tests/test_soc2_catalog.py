"""Accuracy rules for the shipped catalogs (spec 2026-10-24, rules 2 to 4, D1, D2).

These read the JSON directly rather than through `src.catalog`, so they pin
the file contents independently of how the loader normalizes them.
"""

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

EXPECTED_SOC2_IDS = (
    ["CC1.%d" % n for n in range(1, 6)]
    + ["CC2.%d" % n for n in range(1, 4)]
    + ["CC3.%d" % n for n in range(1, 5)]
    + ["CC4.%d" % n for n in range(1, 3)]
    + ["CC5.%d" % n for n in range(1, 4)]
    + ["CC6.%d" % n for n in range(1, 9)]
    + ["CC7.%d" % n for n in range(1, 6)]
    + ["CC8.1"]
    + ["CC9.1", "CC9.2"]
    + ["A1.1", "A1.2", "A1.3"]
    + ["C1.1", "C1.2"]
    + ["PI1.%d" % n for n in range(1, 6)]
    + ["P1.1", "P2.1", "P3.1", "P3.2", "P4.1", "P4.2", "P4.3", "P5.1", "P5.2"]
    + ["P6.%d" % n for n in range(1, 8)]
    + ["P7.1", "P8.1"]
)

COSO_PRINCIPLES = {
    "CC1.1": 1, "CC1.2": 2, "CC1.3": 3, "CC1.4": 4, "CC1.5": 5,
    "CC2.1": 13, "CC2.2": 14, "CC2.3": 15,
    "CC3.1": 6, "CC3.2": 7, "CC3.3": 8, "CC3.4": 9,
    "CC4.1": 16, "CC4.2": 17,
    "CC5.1": 10, "CC5.2": 11, "CC5.3": 12,
}

# Catalog check modules beyond the original six core checks (all 73 are now registered).
DECLARED_OR_NEW_MODULES = {
    "entra_password_policy",
    "github_org_two_factor",
    "github_dependabot_alerts",
    "github_secret_scanning",
    "cloudflare_waf_managed_rules",
    "cloudflare_always_use_https",
    "intune_device_compliance",
    "aws_iam_mfa_root",
    "aws_s3_public_access",
    "aws_cloudtrail_enabled",
    "aws_rds_encryption",
    "okta_mfa_enforcement",
    "okta_admin_roles",
    "okta_inactive_users",
    "gws_two_step_verification",
    "gws_super_admins",
    "jira_change_tracking",
    "slack_workspace_security",
    "gcp_gcs_public_access",
    "gcp_audit_logging",
    "azure_storage_security",
    "azure_activity_log_alerts",
    "digitalocean_firewalls",
    "digitalocean_database_security",
    "vercel_team_sso_access",
    "vercel_project_deployment_protection",
    "kubernetes_rbac_cluster_admins",
    "kubernetes_pod_security",
    "auth0_mfa_policy",
    "auth0_attack_protection",
    "jumpcloud_user_mfa",
    "jumpcloud_device_encryption",
    "onelogin_mfa_users",
    "onelogin_inactive_users",
    "gitlab_branch_protection",
    "gitlab_group_two_factor",
    "bitbucket_branch_restrictions",
    "bitbucket_workspace_access",
    "circleci_context_restrictions",
    "fastly_tls_configuration",
    "fastly_waf_and_logging",
    "datadog_security_monitoring",
    "datadog_log_indexes",
    "sentry_org_security_controls",
    "snyk_critical_vulnerabilities",
    "snyk_project_coverage",
    "crowdstrike_sensor_coverage",
    "crowdstrike_open_detections",
    "sentinelone_agent_health",
    "wiz_critical_issues",
    "wiz_cloud_account_scanning",
    "kandji_device_encryption",
    "kandji_os_compliance",
    "jamf_filevault_encryption",
    "jamf_endpoint_compliance",
    "bamboohr_workforce_offboarding",
    "rippling_employee_lifecycle",
    "linear_change_tracking",
    "pagerduty_oncall_coverage",
    "pagerduty_incident_response",
    "snowflake_mfa_and_network_policy",
    "snowflake_accountadmin_least_privilege",
    "mongodb_atlas_network_access",
    "mongodb_atlas_cluster_security",
    "stripe_webhook_tls_security",
    "mcp_server_governance",
    "mcp_tool_evidence_check",
}

D2_SOC2 = {
    "CC1.4": ["bamboohr_workforce_offboarding"],
    "CC6.1": [
        "entra_mfa_coverage",
        "entra_password_policy",
        "github_org_two_factor",
        "github_secret_scanning",
        "aws_iam_mfa_root",
        "aws_rds_encryption",
        "okta_mfa_enforcement",
        "gws_two_step_verification",
        "slack_workspace_security",
        "digitalocean_database_security",
        "auth0_mfa_policy",
        "auth0_attack_protection",
        "jumpcloud_user_mfa",
        "onelogin_mfa_users",
        "gitlab_group_two_factor",
        "bitbucket_workspace_access",
        "sentry_org_security_controls",
        "snowflake_mfa_and_network_policy",
        "mcp_server_governance",
    ],
    "CC6.2": [
        "entra_stale_accounts",
        "okta_inactive_users",
        "onelogin_inactive_users",
        "bamboohr_workforce_offboarding",
        "rippling_employee_lifecycle",
    ],
    "CC6.3": [
        "entra_privileged_roles",
        "okta_admin_roles",
        "gws_super_admins",
        "vercel_team_sso_access",
        "kubernetes_rbac_cluster_admins",
        "bitbucket_workspace_access",
        "circleci_context_restrictions",
        "snowflake_accountadmin_least_privilege",
        "mcp_server_governance",
    ],
    "CC6.6": [
        "entra_conditional_access",
        "cloudflare_waf_managed_rules",
        "aws_s3_public_access",
        "gcp_gcs_public_access",
        "azure_storage_security",
        "digitalocean_firewalls",
        "vercel_project_deployment_protection",
        "kubernetes_pod_security",
        "auth0_attack_protection",
        "fastly_waf_and_logging",
        "snowflake_mfa_and_network_policy",
        "mongodb_atlas_network_access",
    ],
    "CC6.7": [
        "cloudflare_tls_minimum",
        "cloudflare_always_use_https",
        "azure_storage_security",
        "fastly_tls_configuration",
        "mongodb_atlas_cluster_security",
        "stripe_webhook_tls_security",
    ],
    "CC6.8": [
        "intune_device_compliance",
        "kubernetes_pod_security",
        "jumpcloud_device_encryption",
        "crowdstrike_sensor_coverage",
        "sentinelone_agent_health",
        "kandji_device_encryption",
        "kandji_os_compliance",
        "jamf_filevault_encryption",
        "jamf_endpoint_compliance",
    ],
    "CC7.1": [
        "github_dependabot_alerts",
        "snyk_critical_vulnerabilities",
        "snyk_project_coverage",
        "wiz_critical_issues",
        "wiz_cloud_account_scanning",
        "mcp_tool_evidence_check",
    ],
    "CC7.2": [
        "aws_cloudtrail_enabled",
        "gcp_audit_logging",
        "azure_activity_log_alerts",
        "fastly_waf_and_logging",
        "datadog_security_monitoring",
        "datadog_log_indexes",
        "wiz_critical_issues",
        "mongodb_atlas_cluster_security",
        "mcp_tool_evidence_check",
    ],
    "CC7.3": ["crowdstrike_open_detections"],
    "CC7.4": ["pagerduty_oncall_coverage", "pagerduty_incident_response"],
    "CC8.1": [
        "github_branch_protection",
        "jira_change_tracking",
        "gitlab_branch_protection",
        "bitbucket_branch_restrictions",
        "circleci_context_restrictions",
        "linear_change_tracking",
    ],
    "A1.2": [
        "digitalocean_database_security",
        "pagerduty_oncall_coverage",
        "mongodb_atlas_cluster_security",
    ],
    "C1.1": ["sentry_org_security_controls"],
}

D2_PCI = {
    "1.3.1": [
        "digitalocean_firewalls",
        "snowflake_mfa_and_network_policy",
        "mongodb_atlas_network_access",
    ],
    "2.2.1": ["kandji_os_compliance", "jamf_endpoint_compliance"],
    "2.2.4": ["kubernetes_pod_security", "mcp_server_governance"],
    "3.4.1": ["sentry_org_security_controls"],
    "3.5.1": [
        "aws_rds_encryption",
        "digitalocean_database_security",
        "jumpcloud_device_encryption",
        "kandji_device_encryption",
        "jamf_filevault_encryption",
        "mongodb_atlas_cluster_security",
    ],
    "4.2.1": [
        "cloudflare_tls_minimum",
        "cloudflare_always_use_https",
        "azure_storage_security",
        "fastly_tls_configuration",
        "mongodb_atlas_cluster_security",
        "stripe_webhook_tls_security",
    ],
    "5.2.1": ["crowdstrike_sensor_coverage", "sentinelone_agent_health"],
    "5.2.2": ["crowdstrike_open_detections"],
    "5.3.1": ["crowdstrike_sensor_coverage"],
    "5.3.2": ["sentinelone_agent_health"],
    "6.2.1": [
        "github_branch_protection",
        "gitlab_branch_protection",
        "bitbucket_branch_restrictions",
    ],
    "6.3.1": ["snyk_critical_vulnerabilities"],
    "6.3.2": ["snyk_project_coverage"],
    "6.3.3": ["kandji_os_compliance"],
    "6.4.2": [
        "cloudflare_waf_managed_rules",
        "vercel_project_deployment_protection",
        "fastly_waf_and_logging",
    ],
    "6.5.1": ["jira_change_tracking", "linear_change_tracking"],
    "7.2.4": [
        "entra_privileged_roles",
        "okta_admin_roles",
        "gws_super_admins",
        "vercel_team_sso_access",
        "kubernetes_rbac_cluster_admins",
        "snowflake_accountadmin_least_privilege",
    ],
    "7.2.5": ["circleci_context_restrictions", "mcp_server_governance"],
    "7.3.1": [
        "aws_s3_public_access",
        "gcp_gcs_public_access",
        "azure_storage_security",
        "mongodb_atlas_network_access",
    ],
    "8.2.5": ["bamboohr_workforce_offboarding", "rippling_employee_lifecycle"],
    "8.2.6": ["entra_stale_accounts", "okta_inactive_users", "onelogin_inactive_users"],
    "8.3.4": ["auth0_attack_protection"],
    "8.3.6": ["entra_password_policy"],
    "8.4.2": [
        "entra_mfa_coverage",
        "aws_iam_mfa_root",
        "okta_mfa_enforcement",
        "gws_two_step_verification",
        "auth0_mfa_policy",
        "jumpcloud_user_mfa",
        "onelogin_mfa_users",
        "snowflake_mfa_and_network_policy",
    ],
    "8.4.3": ["entra_conditional_access", "okta_mfa_enforcement"],
    "10.2.1": [
        "aws_cloudtrail_enabled",
        "gcp_audit_logging",
        "azure_activity_log_alerts",
        "fastly_waf_and_logging",
        "mongodb_atlas_cluster_security",
    ],
    "10.5.1": ["datadog_log_indexes"],
    "10.7.2": ["datadog_security_monitoring"],
    "11.3.1": ["snyk_critical_vulnerabilities", "wiz_critical_issues"],
    "11.5.1": ["crowdstrike_open_detections"],
    "12.5.1": ["wiz_cloud_account_scanning"],
    "12.10.1": ["pagerduty_incident_response"],
    "12.10.3": ["pagerduty_oncall_coverage"],
}

CATEGORY_OF_FAMILY = {
    **{"cc%d" % n: "security" for n in range(1, 10)},
    "a1": "availability",
    "c1": "confidentiality",
    "pi1": "processing_integrity",
    **{"p%d" % n: "privacy" for n in range(1, 9)},
}


def _load(name):
    return json.loads((ROOT / "catalogs" / name).read_text(encoding="utf-8"))


def _controls(catalog):
    return [control for family in catalog["requirement_families"] for control in family["controls"]]


def _registered_modules():
    source = (ROOT / "src" / "runner.py").read_text(encoding="utf-8")
    block = re.search(r"CHECK_REGISTRY\s*=\s*\{([^}]*)\}", source).group(1)
    return set(re.findall(r'"([a-z0-9_]+)"\s*:', block))


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


class Soc2CatalogTests(unittest.TestCase):
    def setUp(self):
        self.catalog = _load("soc2.json")
        self.controls = _controls(self.catalog)

    def test_exactly_the_61_criteria_in_order(self):
        ids = [control["control_id"] for control in self.controls]
        self.assertEqual(len(EXPECTED_SOC2_IDS), 61)
        self.assertEqual(ids, EXPECTED_SOC2_IDS)
        self.assertEqual(len(set(ids)), len(ids))
        self.assertNotIn("CC6.9", ids)

    def test_families_and_categories(self):
        families = self.catalog["requirement_families"]
        self.assertEqual([family["id"] for family in families], list(CATEGORY_OF_FAMILY))
        for family in families:
            self.assertEqual(family["category"], CATEGORY_OF_FAMILY[family["id"]], family["id"])
            for control in family["controls"]:
                self.assertEqual(control["category"], family["category"], control["control_id"])
        self.assertEqual(sum(1 for c in self.controls if c["category"] == "security"), 33)

    def test_meta_categories_require_security_only(self):
        categories = {item["id"]: item for item in self.catalog["_meta"]["categories"]}
        self.assertEqual(
            set(categories),
            {"security", "availability", "processing_integrity", "confidentiality", "privacy"},
        )
        for category_id, item in categories.items():
            self.assertEqual(item["required"], category_id == "security", category_id)
            self.assertTrue(item["title"] and item["description"])

    def test_meta_note_disclaims_aicpa_text(self):
        note = self.catalog["_meta"]["note"]
        self.assertIn("original", note)
        self.assertIn("AICPA", note)
        self.assertIn("copyright", note)

    def test_every_control_has_the_d1_fields(self):
        for control in self.controls:
            cid = control["control_id"]
            for key in ("control_id", "summary", "status", "check_modules", "notes", "category", "points_of_focus"):
                self.assertIn(key, control, cid)
            self.assertNotIn("check_module", control, cid)
            self.assertIn(control["status"], {"automatable", "hybrid", "manual"}, cid)
            self.assertIsInstance(control["check_modules"], list, cid)
            self.assertTrue(control["summary"].strip(), cid)
            pof = control["points_of_focus"]
            self.assertTrue(3 <= len(pof) <= 6, cid)
            self.assertTrue(all(isinstance(p, str) and p.strip() for p in pof), cid)
            self.assertEqual(len(set(pof)), len(pof), cid)

    def test_coso_principles(self):
        for control in self.controls:
            cid = control["control_id"]
            if cid in COSO_PRINCIPLES:
                self.assertEqual(control.get("coso_principle"), COSO_PRINCIPLES[cid], cid)
            else:
                self.assertNotIn("coso_principle", control, cid)
        self.assertEqual(sorted(COSO_PRINCIPLES.values()), list(range(1, 18)))

    def test_check_modules_match_d2(self):
        mapped = {c["control_id"]: c["check_modules"] for c in self.controls if c["check_modules"]}
        self.assertEqual(mapped, D2_SOC2)

    def test_status_is_automatable_only_with_a_check_module(self):
        for control in self.controls:
            if control["status"] == "automatable":
                self.assertTrue(control["check_modules"], control["control_id"])


    def test_controls_with_human_evidence_are_hybrid_not_automatable(self):
        by_id = {control["control_id"]: control for control in self.controls}
        for cid in ("CC1.4", "CC6.1", "CC6.2", "CC6.3", "CC6.6", "CC6.7", "CC7.3", "CC7.4", "CC8.1", "A1.2", "C1.1"):
            self.assertEqual(by_id[cid]["status"], "hybrid", cid)
            self.assertTrue(by_id[cid]["check_modules"], cid)


class PciCatalogTests(unittest.TestCase):
    def setUp(self):
        self.catalog = _load("pci_dss.json")
        self.controls = _controls(self.catalog)

    def test_always_use_https_fail_is_noted_as_conservative(self):
        control = next(c for c in self.controls if c["control_id"] == "4.2.1")
        self.assertIn("conservative", control["notes"])
        self.assertIn("HSTS", control["notes"])

    def test_count_and_unique_ids(self):
        ids = [control["control_id"] for control in self.controls]
        self.assertEqual(len(ids), 128)
        self.assertEqual(len(set(ids)), len(ids))

    def test_check_modules_match_d2(self):
        mapped = {c["control_id"]: c["check_modules"] for c in self.controls if c["check_modules"]}
        self.assertEqual(mapped, D2_PCI)


class BothCatalogsTests(unittest.TestCase):
    def setUp(self):
        self.catalogs = {name: _load(name) for name in ("pci_dss.json", "soc2.json")}

    def test_check_modules_key_only(self):
        for name, catalog in self.catalogs.items():
            for control in _controls(catalog):
                self.assertNotIn("check_module", control, "%s %s" % (name, control["control_id"]))
                self.assertIsInstance(control["check_modules"], list)
                self.assertTrue(all(isinstance(m, str) and m for m in control["check_modules"]))
                self.assertEqual(len(set(control["check_modules"])), len(control["check_modules"]))

    def test_every_check_module_is_registered_or_declared(self):
        known = _registered_modules() | DECLARED_OR_NEW_MODULES
        for name, catalog in self.catalogs.items():
            for control in _controls(catalog):
                for module in control["check_modules"]:
                    self.assertIn(module, known, "%s %s" % (name, control["control_id"]))

    def test_every_registered_module_is_mapped_in_soc2(self):
        mapped = {m for control in _controls(self.catalogs["soc2.json"]) for m in control["check_modules"]}
        self.assertLessEqual(_registered_modules(), mapped)

    def test_pci_maps_registered_modules_only_where_exact(self):
        # These eight modules have no exact PCI DSS requirement and stay unmapped there.
        no_pci = {
            "github_org_two_factor",
            "github_dependabot_alerts",
            "github_secret_scanning",
            "intune_device_compliance",
            "slack_workspace_security",
            "gitlab_group_two_factor",
            "bitbucket_workspace_access",
            "mcp_tool_evidence_check",
        }
        mapped = {m for control in _controls(self.catalogs["pci_dss.json"]) for m in control["check_modules"]}
        self.assertEqual(_registered_modules() - mapped, no_pci)

    def test_no_em_dashes(self):
        for name in ("pci_dss.json", "soc2.json", "index.json"):
            for text in _strings(_load(name)):
                self.assertNotIn("—", text, name)

    def test_index_counts_match(self):
        index = _load("index.json")
        for entry in index["frameworks"]:
            catalog = json.loads((ROOT / entry["path"]).read_text(encoding="utf-8"))
            self.assertEqual(entry["control_count"], len(_controls(catalog)), entry["id"])
            self.assertTrue(entry["description"])


if __name__ == "__main__":
    unittest.main()
