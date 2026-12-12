import { usePermissions } from "../lib/permissions";
import { useMemo, useState } from "react";
import { Link } from "react-router";
import { useQuery } from "@tanstack/react-query";
import {
  BookOpen, ChevronRight, ExternalLink, FileCheck2, Files, GraduationCap, Info, KeyRound, Library,
  ListChecks, MessageCircleQuestion, PlugZap, Search, ShieldCheck,
} from "lucide-react";
import {
  Badge, Button, Card, EmptyState, Page, PageHeader, SearchField,
  SkeletonText, Status,
} from "../components/ui";
import {
  complianceQueryKeys, fetchComplianceDashboard, fetchIntegrationFramework,
} from "../lib/complianceApi";
import type { IntegrationProvider, StandardMeta } from "../lib/complianceApi";
import { demoSurfaces } from "../lib/edition";
import { PRODUCT_NAME } from "../lib/brand";
import {
  appQueryKeys, complianceQueryKeysV2, fetchAnswers, fetchDocuments, fetchFrameworks,
  fetchPolicies, trustQueryKeys,
} from "../lib/appApi";
import { soc2Articles } from "../knowledgeArticles";
import type { GuideLink } from "../knowledgeArticles";
import "../styles/pages/soc2-library.css";

/**
 * The knowledge base.
 *
 * There is no language model behind this page and no chat. It is a plain index
 * over records that already exist: the published standard the catalog declares,
 * the program's own controls, policies, evidence documents, and the approved
 * answer library, plus written articles: SOC 2 guides (src/knowledgeArticles.ts)
 * and a small set of reference articles about how Vestra itself works.
 * Every other result links to the record it came from, so an
 * answer here can always be traced back to something that is true in the
 * database rather than to generated text.
 */

type EntryKind = "progress" | "standard" | "guide" | "control" | "policy" | "document" | "answer" | "connector" | "reference";

interface Entry {
  id: string;
  kind: EntryKind;
  title: string;
  body: string;
  meta: string;
  to?: string | undefined;
  href?: string | undefined;
  /** Full text of a written guide, one paragraph per entry. `body` is then its card summary. */
  paragraphs?: string[] | undefined;
  /** Where in the app a guide's topic is worked on. */
  links?: GuideLink[] | undefined;
  tone?: "neutral" | "green" | "amber" | "red" | "blue" | "purple" | undefined;
  badge?: string | undefined;
}

const KIND_LABEL: Record<EntryKind, string> = {
  progress: "Progress",
  standard: "Standard",
  guide: "Guides",
  control: "Controls",
  policy: "Policies",
  document: "Documents",
  answer: "Questions and answers",
  connector: "Connectors",
  reference: `How ${PRODUCT_NAME} works`,
};

const KIND_ORDER: EntryKind[] = ["progress", "standard", "guide", "control", "policy", "document", "answer", "connector", "reference"];

/** How many results one group renders when its own filter is selected. */
const RESULT_LIMIT = 200;

const KIND_ICON: Record<EntryKind, typeof BookOpen> = {
  progress: ListChecks,
  standard: Library,
  guide: GraduationCap,
  control: ShieldCheck,
  policy: FileCheck2,
  document: Files,
  answer: MessageCircleQuestion,
  connector: PlugZap,
  reference: BookOpen,
};

/**
 * Written reference articles.
 *
 * These describe how this workspace behaves, which no record can state on its
 * own. Each one is deliberately about a rule the product enforces, so it stays
 * true as long as the rule does.
 */
const REFERENCE_ARTICLES: Array<{ id: string; title: string; body: string; meta: string; to?: string }> = [
  {
    id: "ref-proof",
    title: "What counts as proof that a control is implemented",
    meta: "Controls",
    body: "A control can only be marked implemented when something backs it: an evidence document, a mapped policy, or a registered check that is currently passing. A check module that is declared in the catalog but not registered in the runner is an intention, not proof, and the server refuses the change rather than accepting the claim. A run recorded with a demo trigger is labeled as one, and its result is not audit evidence.",
    to: "/controls",
  },
  {
    id: "ref-derived",
    title: "Why the numbers on these pages change on their own",
    meta: "Program",
    body: "Current values are derived when a page is read and are not stored. Framework readiness comes from control state, a vulnerability remediation window comes from its severity, a risk score comes from likelihood times impact, questionnaire progress counts approved answers only, and answer staleness comes from the review date. The one stored copy is the readiness history behind the Dashboard trend: a dated record per framework per day, written after a check run and by the daily snapshot command, and read only for that chart.",
    to: "/frameworks",
  },
  {
    id: "ref-evidence",
    title: "How evidence is stored and why it cannot be edited",
    meta: "Evidence",
    body: "Automated check results are written as append only evidence snapshots, each carrying a SHA-256 hash of its JSON payload. The server's database role cannot update or delete them, and they sit in their own tables, apart from the application records that people edit. A failed collection attempt is preserved as visible evidence rather than dropped, so a check that could not reach its vendor never looks like a pass.",
    to: "/monitoring",
  },
  // Describes the local demo surfaces, so a build without them has nothing to say here (lib/edition.ts).
  ...(demoSurfaces ? [{
    id: "ref-demo",
    title: "Which parts of this workspace are demonstration data",
    meta: "Truth boundary",
    body: "Sample records are tagged and badged in the interface. Roadmap, reports, the AI inventory, assets, privacy processing activities, and saved integrations are stored records behind the API, not browser state. The Tests catalog and the Monitoring product event stream are the local demo surfaces in this build: their rows are sample data shipped with the interface. A demo check run is recorded with a demo trigger and labeled as one on Monitoring and in the Dashboard trend, and it never makes a connector count as collecting evidence. A demo result never counts as proof: it cannot make a control ready, satisfy the implemented gate, or make a connector count as collecting evidence. Never present sample records or demo results as audit evidence.",
    to: "/monitoring",
  }] : []),
  {
    id: "ref-answers",
    title: "How suggested questionnaire answers are produced",
    meta: "Customer trust",
    body: "Answer suggestion is stemmed term overlap against approved library answers. It is not a language model, nothing is auto-filled, and the score and the words that matched are both shown so a reviewer can judge the suggestion. An answer cannot be approved without a record that backs it, and rewording an approved answer withdraws the approval.",
    to: "/answer-library",
  },
  {
    id: "ref-credentials",
    title: "Where connector credentials live",
    meta: "Connectors",
    body: "An admin enters each connector's credentials under Administration, Connectors, and they are stored per organization. The secret is encrypted with a key the server reads from an environment variable named in its configuration. A secret is write only: the API returns a hint of its last four characters, never the value, and it is never written to evidence or kept in browser storage. A provider with no credentials for the organization does not stop a run: each affected check records visible failure evidence saying its provider is not connected.",
    to: "/integrations",
  },
  {
    id: "ref-audit",
    title: "Who changed what, and where that is recorded",
    meta: "Administration",
    body: "Every mutation goes through one audited write path and records the acting person, the entity, and the time in an append only audit trail. Policy approval enforces segregation of duties, a risk owner may not approve their own treatment, and offboarding is blocked while a person still owns records.",
    to: "/admin/audit-log",
  },
];

export function KnowledgePage() {
  const [query, setQuery] = useState("");
  const [kind, setKind] = useState<EntryKind | "all">("all");

  // Each source is read only when the role may read it, so a narrower role
  // searches fewer sources instead of failing the page (KLR-080).
  const { can } = usePermissions();
  const dashboard = useQuery({
    queryKey: complianceQueryKeys.dashboard,
    queryFn: ({ signal }) => fetchComplianceDashboard({ signal }),
    enabled: can("evidence:read"),
  });
  const connectors = useQuery({
    queryKey: complianceQueryKeys.integrations,
    queryFn: ({ signal }) => fetchIntegrationFramework({ signal }),
    enabled: can("integrations:read"),
  });
  const frameworks = useQuery({ queryKey: complianceQueryKeysV2.frameworks, queryFn: fetchFrameworks, enabled: can("frameworks:read") });
  const policies = useQuery({ queryKey: appQueryKeys.policies, queryFn: () => fetchPolicies(), enabled: can("policies:read") });
  const documents = useQuery({ queryKey: complianceQueryKeysV2.documents, queryFn: () => fetchDocuments(), enabled: can("documents:read") });
  const answers = useQuery({ queryKey: trustQueryKeys.answers, queryFn: () => fetchAnswers(), enabled: can("answers:read") });

  const standard = dashboard.data?.meta;

  const entries = useMemo<Entry[]>(() => {
    const items: Entry[] = [];

    for (const framework of frameworks.data?.frameworks ?? []) {
      items.push({
        id: `progress-${framework.id}`,
        kind: "progress",
        title: `${framework.name} ${framework.version} readiness`,
        body: `${framework.control_ready} of ${framework.control_applicable} applicable controls are ready, ${framework.readiness_percent} percent. ${framework.monitored_controls} are currently passing a registered check, ${framework.failing_controls} are failing one, and ${framework.unowned_controls} have no owner assigned.`,
        meta: framework.status.replace(/_/g, " "),
        to: "/frameworks",
        tone: framework.readiness_percent >= 80 ? "green" : framework.readiness_percent >= 40 ? "amber" : "red",
        badge: `${framework.readiness_percent}%`,
      });
    }

    if (dashboard.data) {
      const metrics = dashboard.data.metrics;
      items.push({
        id: "progress-monitoring",
        kind: "progress",
        title: "Automated monitoring coverage",
        body: `${metrics.monitored_controls} of ${metrics.total_controls} cataloged controls have a registered check behind them, and ${metrics.automated_capable} are marked as automatable. ${metrics.attention_controls} need attention and ${metrics.manual_controls} are manual by nature. ${dashboard.data.evidence_count} evidence snapshots are stored.`,
        meta: `${metrics.automated_coverage_percent} percent coverage`,
        // The Tests catalog is a local demo (lib/edition.ts); without it, coverage is read on Monitoring.
        to: demoSurfaces ? "/tests" : "/monitoring",
      });
    }

    if (standard) {
      items.push({
        id: "standard-version",
        kind: "standard",
        title: `${standard.framework} ${standard.version} is the version ${PRODUCT_NAME} models`,
        body: [
          standard.framework_full_name ? `${standard.framework_full_name}, published by ${standard.publisher ?? "the standards body"}.` : "",
          standard.version_published ? `Version ${standard.version} was published on ${standard.version_published}.` : "",
          (standard.retired_versions ?? []).map((item) => `Version ${item.version} was retired on ${item.retired_on}.`).join(" "),
          standard.future_dated_requirements_effective_on
            ? `Requirements that were best practices until ${standard.future_dated_requirements_effective_on} are effective from that date and are flagged in the catalog.`
            : "",
        ].filter(Boolean).join(" "),
        meta: "Version and dates",
        href: standard.source_url,
      });
      if (standard.note) {
        items.push({
          id: "standard-note",
          kind: "standard",
          title: `How the requirement text in ${PRODUCT_NAME} relates to the published standard`,
          body: standard.note,
          meta: "Sourcing",
          href: standard.source_url,
        });
      }
      if (standard.scope_note) {
        items.push({
          id: "standard-scope",
          kind: "standard",
          title: "What this catalog does and does not model",
          body: standard.scope_note,
          meta: "Scope",
        });
      }
      for (const announcement of standard.announcements ?? []) {
        items.push({
          id: `standard-news-${announcement.date}-${announcement.title}`,
          kind: "standard",
          title: announcement.title,
          body: announcement.detail,
          meta: announcement.date,
          href: announcement.url,
          badge: "Announcement",
        });
      }
    }

    for (const control of dashboard.data?.controls ?? []) {
      const flags = [
        control.future_dated ? `Effective from ${standard?.future_dated_requirements_effective_on ?? "its future dated effective date"}.` : "",
        control.new_in_v4 ? "New in version 4." : "",
        control.check_module ? `Declared check module: ${control.check_module}.` : "No automated check.",
      ].filter(Boolean).join(" ");
      items.push({
        id: `control-${control.control_id}`,
        kind: "control",
        title: `${control.control_id} ${control.summary}`,
        body: `${flags} ${control.notes}`.trim(),
        meta: control.status,
        to: "/controls",
        badge: control.future_dated ? "Future dated" : control.new_in_v4 ? "New in v4" : undefined,
        tone: control.status === "automatable" ? "green" : control.status === "hybrid" ? "amber" : "neutral",
      });
    }

    for (const policy of policies.data?.policies ?? []) {
      items.push({
        id: `policy-${policy.id}`,
        kind: "policy",
        title: policy.title,
        body: `${policy.summary} Owner ${policy.owner_name}. ${policy.assignment_acknowledged} of ${policy.assignment_total} assignments acknowledged.`,
        meta: `${policy.status} v${policy.version}`,
        to: "/policies",
        badge: policy.status === "published" ? "Published" : undefined,
      });
    }

    for (const document of documents.data?.documents ?? []) {
      items.push({
        id: `document-${document.id}`,
        kind: "document",
        title: document.title,
        body: `${document.description} ${document.content}`.trim(),
        meta: `${document.category} · ${document.effective_status}`,
        to: "/documents",
        tone: document.effective_status === "expired" ? "red" : document.is_expiring ? "amber" : "neutral",
      });
    }

    for (const answer of answers.data?.answers ?? []) {
      items.push({
        id: `answer-${answer.id}`,
        kind: "answer",
        title: answer.question,
        body: answer.answer,
        meta: `${answer.category} · ${answer.library_state.replace(/_/g, " ")}`,
        to: "/answer-library",
        tone: answer.library_state === "approved" ? "green" : "amber",
        badge: answer.library_state === "approved" ? "Approved" : undefined,
      });
    }

    for (const article of soc2Articles) {
      items.push({
        id: article.id, kind: "guide", title: article.title, body: article.summary, meta: article.topic,
        paragraphs: article.body, links: article.links,
      });
    }

    for (const article of REFERENCE_ARTICLES) {
      items.push({ id: article.id, kind: "reference", title: article.title, body: article.body, meta: article.meta, to: article.to });
    }

    return items;
  }, [answers.data, dashboard.data, documents.data, frameworks.data, policies.data, standard]);

  const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const matches = useMemo(() => entries.filter((entry) => {
    if (kind !== "all" && entry.kind !== kind) return false;
    if (!terms.length) return true;
    const haystack = `${entry.title} ${entry.body} ${entry.meta} ${(entry.paragraphs ?? []).join(" ")}`.toLowerCase();
    return terms.every((term) => haystack.includes(term));
  }), [entries, kind, terms.join(" ")]);

  const counts = useMemo(() => {
    const tally = new Map<EntryKind, number>();
    for (const entry of entries) tally.set(entry.kind, (tally.get(entry.kind) ?? 0) + 1);
    // Connectors are shown as one reference card rather than as search results,
    // so their count comes straight from the API instead of from `entries`.
    if (connectors.data) tally.set("connector", connectors.data.providers.length);
    return tally;
  }, [connectors.data, entries]);

  // A disabled query stays pending forever; only a query that is actually fetching counts as loading.
  const loading = [dashboard, frameworks, policies, documents, answers].some(query => query.isPending && query.fetchStatus !== "idle");
  // Connectors are one reference card, not a list of results, so it appears on
  // its own filter or on an unsearched index rather than under every query.
  const showConnectors = kind === "connector" || (kind === "all" && !terms.length);
  const grouped = KIND_ORDER
    .map((group) => ({ group, items: matches.filter((entry) => entry.kind === group) }))
    .filter((section) => section.items.length > 0);

  return <Page className="kb-page">
    <PageHeader
      title="Knowledge base"
      description="Search the program, the standard behind it, its policies, evidence, and approved answers, plus written SOC 2 guides. Each result links to the record or page it comes from."
      actions={<Link to="/questionnaires" className="button button--md"><MessageCircleQuestion size={16}/> Answer a questionnaire</Link>}
    >
      <p className="kb-note">
        <Info size={15} aria-hidden="true"/>
        <span>No language model answers here. This page searches records that already exist in this workspace, so anything it shows can be traced to a control, a document, a policy, an approved answer, or the published standard. The guides and how it works articles are written text that explains the standard and the rules this product enforces.</span>
      </p>
    </PageHeader>

    <Card className="kb-search">
      <SearchField value={query} onChange={setQuery} placeholder="Ask a question or search for anything" className="kb-search-field"/>
      <div className="kb-filters" role="group" aria-label="Filter by source">
        <KbChip active={kind === "all"} onClick={() => setKind("all")} label="Everything" count={entries.length || undefined}/>
        {KIND_ORDER.filter((group) => counts.get(group)).map((group) => (
          <KbChip key={group} active={kind === group} onClick={() => setKind(group)} label={KIND_LABEL[group]} count={counts.get(group)}/>
        ))}
      </div>
      {!loading && <p className="kb-count" aria-live="polite">
        {terms.length || kind !== "all"
          ? `${matches.length} ${matches.length === 1 ? "result" : "results"}${kind !== "all" ? ` in ${KIND_LABEL[kind].toLowerCase()}` : ""}${terms.length ? ` for "${query.trim()}"` : ""}`
          : `${entries.length} records indexed`}
      </p>}
    </Card>

    {loading && !entries.length ? <Card className="kb-loading"><SkeletonText lines={5}/></Card> : null}

    {!loading && !matches.length && !showConnectors ? <Card className="kb-empty"><EmptyState
      icon={<Search size={25}/>}
      title="Nothing here answers that yet"
      copy="Try fewer words, or add the answer to the library so the next person finds it. An approved library answer needs a record that backs it."
      action={<Button onClick={() => { setQuery(""); setKind("all"); }}>Clear the search</Button>}
    /></Card> : null}

    {grouped.map((section) => {
      const Icon = KIND_ICON[section.group];
      // On the unfiltered index each group is a preview; picking its filter
      // opens the whole group. The higher cap is only a render guard, and when
      // it bites the page says so rather than quietly showing a subset.
      const limit = kind === "all" ? 6 : RESULT_LIMIT;
      const shown = section.items.slice(0, limit);
      return <section className="kb-section" key={section.group}>
        <header className="kb-section-heading"><span className="kb-section-icon"><Icon size={16}/></span><h2>{KIND_LABEL[section.group]}</h2><span className="kb-section-count">{section.items.length}</span></header>
        <div className="kb-results">
          {shown.map((entry) => <KnowledgeResult entry={entry} key={entry.id}/>)}
        </div>
        {kind === "all" && section.items.length > limit ? (
          <button className="inline-link kb-show-all" onClick={() => setKind(section.group)}>
            Show all {section.items.length} in {KIND_LABEL[section.group].toLowerCase()} <ChevronRight size={14}/>
          </button>
        ) : null}
        {kind !== "all" && section.items.length > limit ? (
          <p className="kb-truncated">Showing the first {limit} of {section.items.length}. Narrow the search to see the rest.</p>
        ) : null}
      </section>;
    })}

    {showConnectors && <ConnectorReference
      providers={connectors.data?.providers}
      isPending={connectors.isPending}
      isError={connectors.isError}
      isRetrying={connectors.isFetching}
      onRetry={() => connectors.refetch()}
    />}
  </Page>;
}

/** A filter chip: a toggle, so it states its pressed state rather than implying a dropdown. */
function KbChip({ active, onClick, label, count }: { active: boolean; onClick: () => void; label: string; count?: number | undefined }) {
  return <button type="button" className={`kb-chip${active ? " is-active" : ""}`} aria-pressed={active} onClick={onClick}>
    {label}{count !== undefined && <span className="kb-chip__count">{count}</span>}
  </button>;
}

/**
 * A written guide: a summary card that opens to the full article in place. The
 * toggle is a real button with `aria-expanded`, so it works from the keyboard
 * and announces its state. The article text is searched even while it is closed.
 */
function GuideArticle({ entry }: { entry: Entry }) {
  const [open, setOpen] = useState(false);
  const bodyId = `${entry.id}-body`;
  return <article className={`kb-result kb-guide${open ? " is-open" : ""}`}>
    <span className="kb-result-meta">{entry.meta}</span>
    <h3>{entry.title}</h3>
    <p>{entry.body}</p>
    <button type="button" className="inline-link kb-guide__toggle" aria-expanded={open} aria-controls={bodyId} onClick={() => setOpen(current => !current)}>
      {open ? "Hide the article" : "Read the article"}<ChevronRight size={14} aria-hidden="true"/>
    </button>
    {open && <div id={bodyId} className="kb-guide__body">
      {(entry.paragraphs ?? []).map((paragraph, index) => <p key={index}>{paragraph}</p>)}
      {entry.links && entry.links.length > 0 && <ul className="kb-guide__links" aria-label={`Where this is worked on in ${PRODUCT_NAME}`}>
        {entry.links.map(link => <li key={link.to}><Link to={link.to}>{link.label}</Link></li>)}
      </ul>}
    </div>}
  </article>;
}

function KnowledgeResult({ entry }: { entry: Entry }) {
  if (entry.paragraphs) return <GuideArticle entry={entry}/>;
  const body = <>
    <span className="kb-result-meta">{entry.meta}{entry.badge ? <Badge tone={entry.tone ?? "neutral"}>{entry.badge}</Badge> : null}</span>
    <strong>{entry.title}</strong>
    <p>{entry.body.length > 320 ? `${entry.body.slice(0, 320).trimEnd()}…` : entry.body}</p>
  </>;

  if (entry.href) {
    return <a className="kb-result" href={entry.href} target="_blank" rel="noreferrer noopener">
      {body}
      <span className="kb-result-go">Open the source <ExternalLink size={13}/></span>
    </a>;
  }
  if (entry.to) {
    return <Link className="kb-result" to={entry.to}>
      {body}
      <span className="kb-result-go">Open the record <ChevronRight size={14}/></span>
    </Link>;
  }
  return <div className="kb-result">{body}</div>;
}

const CONNECTOR_STATE_COPY: Record<IntegrationProvider["state"], { status: "draft" | "review" | "ready" | "failing" | "connected"; label: string }> = {
  declared_only: { status: "draft", label: "No check yet" },
  registered: { status: "review", label: "No credential set" },
  configured: { status: "ready", label: "Credential set, not yet run" },
  check_failed: { status: "failing", label: "Last attempt failed" },
  verified: { status: "connected", label: "Verified live" },
};

/**
 * The server side connector framework, read from the API.
 *
 * This used to sit on the Integrations page, above the catalog people actually
 * came there to browse. It is reference material about how collection works,
 * so it belongs here. `state` reflects what actually happened, not just whether
 * a check module is registered: only `verified` means a real call to the vendor
 * produced evidence.
 */
function ConnectorReference({ providers, isPending, isError, isRetrying, onRetry }: {
  providers: IntegrationProvider[] | undefined;
  isPending: boolean;
  isError: boolean;
  isRetrying: boolean;
  onRetry: () => void;
}) {
  if (isError) {
    return <Card className="connector-framework is-offline">
      <header><h2>Connector framework</h2><Status state="attention">API offline</Status></header>
      <p>The server could not report its registered connectors. Nothing else on this page depends on it.</p>
      <Button size="sm" onClick={onRetry} loading={isRetrying}>Retry</Button>
    </Card>;
  }

  if (isPending || !providers) {
    return <Card className="connector-framework"><header><h2>Connector framework</h2></header><SkeletonText lines={3}/></Card>;
  }

  const verified = providers.filter((provider) => provider.state === "verified");

  return <Card className="connector-framework">
    <header>
      <div>
        <h2>Connector framework</h2>
        <p>Server side connectors and the checks they power. A registered check does not mean credentials are configured in this workspace, and a configured credential does not mean the vendor call has actually succeeded. Credentials are stored per organization, encrypted on the server, and never returned to this browser.</p>
      </div>
      <Badge tone="green">{verified.length} of {providers.length} verified live</Badge>
    </header>
    <div className="connector-grid">
      {providers.map((provider) => {
        const copy = CONNECTOR_STATE_COPY[provider.state];
        return <article key={provider.id} className={`connector-card is-${provider.state}`}>
          <header>
            <strong>{provider.name}</strong>
            <Status state={copy.status}>{copy.label}</Status>
          </header>
          <small>{provider.vendor}</small>
          <dl>
            <div><dt><KeyRound size={13}/> Auth</dt><dd>{provider.auth.replace(/_/g, " ")}</dd></div>
            <div><dt><ShieldCheck size={13}/> Scopes</dt><dd>{provider.required_scopes.join(", ")}</dd></div>
            <div><dt><ListChecks size={13}/> Checks</dt><dd>{provider.registered_check_modules.length > 0 ? provider.registered_check_modules.join(", ") : "none registered"}</dd></div>
          </dl>
          <a href={provider.docs_url} target="_blank" rel="noreferrer noopener">
            Vendor API docs <ExternalLink size={13}/>
          </a>
        </article>;
      })}
    </div>
    <footer className="connector-framework__footer">
      <Link to="/integrations" className="inline-link">Browse the integration catalog <ChevronRight size={14}/></Link>
    </footer>
  </Card>;
}
