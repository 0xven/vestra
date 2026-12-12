import { describe, expect, it } from "vitest";
import { INTEGRATIONS } from "../src/data/claims";
import { SHOWCASE_CHECKS, showcaseIntegrations } from "../src/data/showcase";

// The dev showcase is fictional and renders only on the local dev server, but it must never
// contradict the real claims it is shown next to.
describe("dev showcase never contradicts claims.ts", () => {
  it("adds no Microsoft Intune integration, because Intune is read through the Microsoft Entra ID connector", () => {
    const names = [...SHOWCASE_CHECKS.map((c) => c.provider), ...showcaseIntegrations(INTEGRATIONS).map((i) => i.name)];
    expect(names.filter((n) => /intune/i.test(n))).toEqual([]);
  });

  it("duplicates no live connector provider in showcase checks", () => {
    const liveNames = new Set(INTEGRATIONS.filter((i) => i.tier === "live").map((i) => i.name));
    const overlap = [...new Set(SHOWCASE_CHECKS.map((c) => c.provider).filter((p) => liveNames.has(p)))];
    expect(overlap).toEqual([]);
  });

  it("repeats no setting that a live check already reads", () => {
    // always_use_https and min_tls_version: cloudflare_always_use_https, cloudflare_tls_minimum.
    // managed ruleset: cloudflare_waf_managed_rules. two_factor_requirement: github_org_two_factor.
    // vulnerability alerts: github_dependabot_alerts. device compliance state: intune_device_compliance.
    // CloudTrail multi-region: aws_cloudtrail_enabled. StorageEncrypted / RDS storage encryption: aws_rds_encryption.
    // IAM console users MFA: aws_iam_mfa_root. Change issue approval workflow: jira_change_tracking.
    const readByLiveChecks = /always_use_https|min_tls_version|managed ruleset|two_factor_requirement|vulnerability.alerts|dependabot|device compliance state|cloudtrail.*multi-region|storageencrypted|rds.*encrypted at rest|iam console users have mfa|change issues use an approval workflow/i;
    const repeats = SHOWCASE_CHECKS.filter((c) => readByLiveChecks.test(`${c.title} ${c.reads} ${c.failsWhen}`)).map((c) => c.id);
    expect(repeats).toEqual([]);

    // slack_workspace_security covers Slack workspace 2FA/auth posture.
    const slackAuthRepeats = SHOWCASE_CHECKS.filter(
      (c) => c.provider === "Slack" && /two-factor|2fa|\bsso\b|saml/i.test(`${c.id} ${c.title} ${c.reads}`),
    ).map((c) => c.id);
    expect(slackAuthRepeats).toEqual([]);
  });
});
