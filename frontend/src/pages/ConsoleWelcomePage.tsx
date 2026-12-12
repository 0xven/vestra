import { useState } from "react";
import { ArrowRight, FileCheck2, Layers, Radio } from "lucide-react";
import { Link } from "react-router";
import { Tabs, tabButtonId, tabPanelId } from "../components/ui";
import { PRODUCT_NAME } from "../lib/brand";

const MARK_PATH =
  "M4 5H10.4L16 19.8L21.6 5H28L18.4 27H13.6L4 5ZM16 21.8L20.8 11.4H24.2L17.4 25.4L16 21.8Z";

const steps = [
  {
    id: "collect",
    label: "Collect",
    icon: Radio,
    path: "checks / aws_s3_public_access",
    title: "Verify infrastructure once",
    detail:
      "Read-only connectors evaluate automated checks across live cloud, identity, code, and security providers on demand or on schedule, writing append-only SHA-256 snapshots across mapped Common Controls.",
    field: "Check reading",
    value: "aws_s3_public_access · 13 / 14 buckets passing",
    scope: "PCI DSS 7.3.1 · SOC 2 CC6.6",
  },
  {
    id: "investigate",
    label: "Investigate",
    icon: Layers,
    path: "POST /api/v1/mcp · list_failing_tests",
    title: "Inspect failing entities and query via MCP",
    detail:
      "Trace failing resources with remediation steps, dispatch Slack alerts or Jira tickets, or query scoped compliance posture inside your IDE over MCP 2025-03-26.",
    field: "Failing entity",
    value: "s3://acme-exports-staging (BlockPublicPolicy=false)",
    scope: "Scope: read_only · trigger: scheduled",
  },
  {
    id: "review",
    label: "Review",
    icon: FileCheck2,
    path: "audits / vestra-audit-package.zip",
    title: "Export deterministic Audit ZIP packages",
    detail:
      "Freeze prepared manifests at submission for scoped external reviewers and download a deterministic Audit Package ZIP verified offline with MANIFEST.json and SHA256SUMS.txt.",
    field: "Archive integrity",
    value: "MANIFEST.json · SHA256SUMS.txt · non-demo only",
    scope: "PCI DSS v4.0.1 · SOC 2",
  },
] as const;

export function ConsoleWelcomePage() {
  const [active, setActive] = useState<string>("collect");
  const step = steps.find((item) => item.id === active) ?? steps[0];
  const Icon = step.icon;

  return (
    <main className="welcome-console">
      <header className="welcome-console__header">
        <div className="welcome-console__brand">
          <svg
            className="welcome-console__mark"
            viewBox="0 0 32 32"
            width="26"
            height="26"
            aria-hidden="true"
          >
            <path d={MARK_PATH} fill="currentColor" />
          </svg>
          <strong>{PRODUCT_NAME}</strong>
        </div>
        <Link to="/login" className="welcome-console__signin">
          Sign in <ArrowRight size={16} aria-hidden="true" />
        </Link>
      </header>

      <div className="welcome-console__spread">
        <section className="welcome-console__intro">
          <p className="welcome-console__eyebrow">PROOF-GATED COMPLIANCE WORKSPACE</p>
          <h1>Verify once. Prove every control.</h1>
          <p className="welcome-console__lead">
            {PRODUCT_NAME} gates every control status on current, non-demo proof. Connect live
            read-only providers to run automated checks, deduplicate PCI DSS v4.0.1, SOC 2, and
            mapped frameworks with Common Controls, export SHA-256 verified Audit ZIP packages, and
            query scoped posture over MCP 2025-03-26.
          </p>
          <div className="welcome-console__actions">
            <Link to="/login" className="welcome-console__cta">
              Sign in <ArrowRight size={17} aria-hidden="true" />
            </Link>
            <nav className="welcome-console__jumps" aria-label="Walkthrough steps">
              {steps.map((item) => (
                <a
                  key={item.id}
                  href={`#${tabPanelId("walkthrough", item.id)}`}
                  className={active === item.id ? "is-current" : undefined}
                  onClick={() => setActive(item.id)}
                >
                  {item.label}
                </a>
              ))}
            </nav>
          </div>
        </section>

        <section
          className="welcome-console__example"
          aria-label="Illustrative walkthrough"
        >
          <div className="welcome-console__chrome">
            <span className="welcome-console__path">{step.path}</span>
            <span className="welcome-console__sample">Illustrative sample</span>
          </div>
          <div className="welcome-console__body">
            <h2>Proof-gated workspace flow</h2>
            <Tabs
              items={steps.map(({ id, label }) => ({ id, label }))}
              active={active}
              onChange={setActive}
              idPrefix="walkthrough"
            />
            <div
              className="welcome-console__panel"
              role="tabpanel"
              id={tabPanelId("walkthrough", step.id)}
              aria-labelledby={tabButtonId("walkthrough", step.id)}
            >
              <div className="welcome-console__step-head">
                <span className="welcome-console__icon" aria-hidden="true">
                  <Icon size={18} />
                </span>
                <h3>{step.title}</h3>
              </div>
              <p>{step.detail}</p>
              <dl>
                <div>
                  <dt>{step.field}</dt>
                  <dd>{step.value}</dd>
                </div>
                <div>
                  <dt>Mapped scope</dt>
                  <dd>{step.scope}</dd>
                </div>
              </dl>
            </div>
          </div>
          <p className="welcome-console__provenance">
            Provenance: Illustrative sample · Not audit evidence
          </p>
        </section>
      </div>

      <footer className="welcome-console__bar" aria-label="Workspace capabilities">
        <span>Live read-only connectors</span>
        <span className="welcome-console__sep" aria-hidden="true">·</span>
        <span>Automated checks</span>
        <span className="welcome-console__sep" aria-hidden="true">·</span>
        <span>Append-only evidence</span>
        <span className="welcome-console__sep" aria-hidden="true">·</span>
        <span>MCP 2025-03-26</span>
      </footer>
    </main>
  );
}
