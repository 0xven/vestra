import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { z } from "zod";
import {
  ArrowLeft, ArrowRight, Building2, Check, CheckCircle2, CircleAlert, Download, FileCheck2, FileText,
  Layers, PenLine, Save, ShieldCheck, TriangleAlert, Wand2,
} from "lucide-react";
import {
  criteriaGroups, criterionPath, policyTemplateCategories, policyTemplates, policyVariables,
  renderPolicyText, templateVariables, tokenizePolicyText,
} from "../policyTemplates";
import type { PolicyTemplate, PolicyVariableId } from "../policyTemplates";
import { PRODUCT_NAME } from "../lib/brand";
import {
  adminQueryKeys, AppApiError, appQueryKeys, createPolicy, fetchSession, request, updateOrgSettings,
} from "../lib/appApi";
import { actorCan } from "../lib/permissions";
import {
  Badge, Button, Card, CopyButton, EmptyState, KpiTile, MultiSelectFilter, Page, PageHeader,
  Progress, SearchField, SegmentedControl, Status, useToast,
} from "../components/ui";
import "../styles/pages/soc2-library.css";

const policyProfileSchema = z.object({
  company_name: z.string().max(200).optional(),
  legal_entity: z.string().max(200).optional(),
  owner_name: z.string().max(200).optional(),
  owner_title: z.string().max(200).optional(),
  security_email: z.string().max(200).optional(),
  jurisdiction: z.string().max(200).optional(),
  review_cadence: z.string().max(200).optional(),
  effective_date: z.string().max(200).optional(),
});

const orgPolicySettingsEnvelope = z.object({
  org_settings: z.object({
    company_name: z.string().max(200).optional(),
    legal_entity: z.string().max(200).optional(),
    primary_domain: z.string().max(200).optional(),
    support_email: z.string().max(200).optional(),
    timezone: z.string().max(80).optional(),
    policy_profile: policyProfileSchema.optional(),
  }),
});

type VariableValues = Partial<Record<PolicyVariableId, string>>;

interface GeneratedPolicy {
  id: string;
  name: string;
  templateId: string;
  text: string;
  gaps: number;
  persistence: "pending" | "created" | "failed";
  policySlug: string | null;
  failureReason: string | null;
}

const steps = [
  { id: "profile", label: "Company profile", hint: "Fill once, applies to all" },
  { id: "select", label: "Choose policies", hint: "Pick from the library" },
  { id: "review", label: "Review and generate", hint: "Check before publishing" },
];

const initialValues: VariableValues = Object.fromEntries(
  policyVariables.filter(variable => variable.defaultValue).map(variable => [variable.id, variable.defaultValue]),
);

/** Groups the company profile into three short sections so the form scans quickly. */
const PROFILE_GROUPS: Array<{ id: string; title: string; hint: string; fields: PolicyVariableId[] }> = [
  { id: "organization", title: "Organization", hint: "Who the policies govern", fields: ["companyName", "legalEntity", "jurisdiction"] },
  { id: "ownership", title: "Ownership", hint: "Who approves and answers questions", fields: ["securityOfficer", "securityOfficerTitle", "contactEmail"] },
  { id: "terms", title: "Policy terms", hint: "When policies apply and are reviewed", fields: ["effectiveDate", "reviewCadence"] },
];

const REVIEW_CADENCE_MONTHS: Record<string, number> = { "Annually": 12, "Semi-annually": 6, "Quarterly": 3 };
const VALID_REVIEW_CADENCES = new Set(Object.keys(REVIEW_CADENCE_MONTHS));

export function PolicyBuilderPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [step, setStep] = useState(0);
  const [values, setValues] = useState<VariableValues>(initialValues);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [query, setQuery] = useState("");
  const [categories, setCategories] = useState<string[]>([]);
  const [previewId, setPreviewId] = useState<string | null>(null);
  const [generated, setGenerated] = useState<GeneratedPolicy[]>([]);
  const [isGenerating, setIsGenerating] = useState(false);
  const [direction, setDirection] = useState<"forward" | "back">("forward");
  const [touched, setTouched] = useState<Partial<Record<PolicyVariableId, boolean>>>({});
  const stepHeadingRef = useRef<HTMLHeadingElement>(null);
  const hasNavigated = useRef(false);
  const hydratedFromOrg = useRef(false);
  const editedFields = useRef<Set<PolicyVariableId>>(new Set());

  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const mayManageOrgSettings = actorCan(session.data, "org_settings:manage");
  const orgSettings = useQuery({
    queryKey: [...adminQueryKeys.orgSettings, "policy-profile"],
    queryFn: () => request("/admin/org-settings", "GET", orgPolicySettingsEnvelope),
    enabled: mayManageOrgSettings,
    retry: false,
  });

  useEffect(() => {
    const settings = orgSettings.data?.org_settings;
    if (!settings || hydratedFromOrg.current) return;
    hydratedFromOrg.current = true;
    const profile = settings.policy_profile ?? {};
    const incoming: VariableValues = {};
    const applyIfEmpty = (id: PolicyVariableId, candidate?: string) => {
      const cleaned = candidate?.trim();
      if (cleaned && !editedFields.current.has(id)) incoming[id] = cleaned;
    };
    applyIfEmpty("companyName", profile.company_name || settings.company_name);
    applyIfEmpty("legalEntity", profile.legal_entity || settings.legal_entity);
    applyIfEmpty("securityOfficer", profile.owner_name);
    applyIfEmpty("securityOfficerTitle", profile.owner_title);
    applyIfEmpty("contactEmail", profile.security_email || settings.support_email);
    applyIfEmpty("jurisdiction", profile.jurisdiction);
    const cadence = profile.review_cadence?.trim();
    if (cadence && VALID_REVIEW_CADENCES.has(cadence) && !editedFields.current.has("reviewCadence")) {
      incoming.reviewCadence = cadence;
    }
    applyIfEmpty("effectiveDate", profile.effective_date);
    if (Object.keys(incoming).length > 0) {
      setValues(current => ({ ...current, ...incoming }));
    }
  }, [orgSettings.data]);

  const saveDefaults = useMutation({
    mutationFn: () => {
      const policyProfile = {
        company_name: (values.companyName ?? "").trim(),
        legal_entity: (values.legalEntity ?? "").trim(),
        owner_name: (values.securityOfficer ?? "").trim(),
        owner_title: (values.securityOfficerTitle ?? "").trim(),
        security_email: (values.contactEmail ?? "").trim(),
        jurisdiction: (values.jurisdiction ?? "").trim(),
        review_cadence: (values.reviewCadence ?? "").trim(),
        effective_date: (values.effectiveDate ?? "").trim(),
      };
      const patch: Record<string, unknown> = { policy_profile: policyProfile };
      if (policyProfile.company_name) patch.company_name = policyProfile.company_name;
      if (policyProfile.legal_entity) patch.legal_entity = policyProfile.legal_entity;
      return updateOrgSettings(patch);
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: adminQueryKeys.orgSettings });
      toast.push({
        title: "Company defaults saved",
        body: "Saved to organization settings so future policy sets start prefilled.",
        tone: "success",
      });
    },
    onError: error => {
      toast.push({
        title: "Could not save company defaults",
        body: error instanceof AppApiError ? error.message : "The change was refused.",
        tone: "error",
      });
    },
  });

  /** Moves between steps, remembering the direction so the panel slides the right way. */
  const goTo = (next: number) => {
    hasNavigated.current = true;
    setDirection(next > step ? "forward" : "back");
    setStep(next);
  };

  // Keyboard and screen reader users land on the new step's heading, not on a
  // button that just disappeared.
  useEffect(() => {
    if (hasNavigated.current) stepHeadingRef.current?.focus({ preventScroll: true });
  }, [step]);

  const groupedIds = new Set(PROFILE_GROUPS.flatMap(group => group.fields));
  const profileGroups = PROFILE_GROUPS.map((group, index) => ({
    ...group,
    variables: [
      ...group.fields.map(id => policyVariables.find(variable => variable.id === id)).filter((variable): variable is typeof policyVariables[number] => Boolean(variable)),
      ...(index === PROFILE_GROUPS.length - 1 ? policyVariables.filter(variable => !groupedIds.has(variable.id)) : []),
    ],
  }));

  const setValue = (id: PolicyVariableId, value: string) => {
    editedFields.current.add(id);
    setValues(current => ({ ...current, [id]: value }));
  };

  const requiredVariables = policyVariables.filter(variable => variable.required);
  const filledRequired = requiredVariables.filter(variable => (values[variable.id] ?? "").trim().length > 0);
  const profileComplete = Math.round((filledRequired.length / requiredVariables.length) * 100);

  const visibleTemplates = useMemo(() => policyTemplates.filter(template => {
    if (categories.length > 0 && !categories.includes(template.category)) return false;
    const haystack = `${template.name} ${template.summary} ${template.frameworks.join(" ")} ${template.criteria.soc2.join(" ")} ${template.criteria.pci.join(" ")}`;
    return haystack.toLowerCase().includes(query.trim().toLowerCase());
  }), [categories, query]);

  const selected = useMemo(() => policyTemplates.filter(template => selectedIds.includes(template.id)), [selectedIds]);

  const gapsFor = (template: PolicyTemplate) =>
    templateVariables(template).filter(id => !(values[id] ?? "").trim()).length;

  const totalGaps = selected.reduce((sum, template) => sum + gapsFor(template), 0);

  const preview = useMemo(
    () => selected.find(template => template.id === previewId) ?? selected[0] ?? null,
    [previewId, selected],
  );

  const toggle = (id: string) =>
    setSelectedIds(current => current.includes(id) ? current.filter(item => item !== id) : [...current, id]);

  const generate = async () => {
    if (selected.length === 0) return;
    setIsGenerating(true);
    try {
      const cadenceMonths = REVIEW_CADENCE_MONTHS[values.reviewCadence ?? ""] ?? 12;
      const documents: GeneratedPolicy[] = selected.map((template, index) => ({
        id: `${template.id}-${generated.length + index + 1}`,
        name: template.name,
        templateId: template.id,
        text: renderPolicyText(template, values),
        gaps: gapsFor(template),
        persistence: "pending",
        policySlug: null,
        failureReason: null,
      }));
      setGenerated(documents);

      const createOne = async (document: GeneratedPolicy) => {
        const template = policyTemplates.find(candidate => candidate.id === document.templateId)!;
        try {
          const { policy } = await createPolicy({
            title: template.name,
            controls: [...template.criteria.pci, ...template.criteria.soc2],
            body: document.text,
            summary: template.summary,
            review_cadence_months: cadenceMonths,
          });
          setGenerated(current => current.map(row =>
            row.id === document.id ? { ...row, persistence: "created", policySlug: policy.slug, failureReason: null } : row
          ));
          return { ok: true as const, document };
        } catch (error) {
          const failureReason = error instanceof AppApiError ? error.message : "Could not save";
          setGenerated(current => current.map(row =>
            row.id === document.id ? { ...row, persistence: "failed", failureReason } : row
          ));
          return { ok: false as const, document };
        }
      };

      const results = await Promise.allSettled(documents.map(createOne));
      const succeeded = results.filter(result => result.status === "fulfilled" && result.value.ok).length;
      const failed = documents.length - succeeded;

      toast.push({
        title: failed === 0
          ? `${succeeded} ${succeeded === 1 ? "policy" : "policies"} saved as ${succeeded === 1 ? "a draft" : "drafts"} for ${values.companyName || "your company"}`
          : `${succeeded} saved, ${failed} failed - see below to retry`,
        body: totalGaps > 0
          ? `${totalGaps} variable slot(s) are still unfilled and are marked in the output.`
          : "Every variable was filled. Route these to the approver before publishing.",
        tone: failed > 0 ? "error" : totalGaps > 0 ? "warning" : "success",
      });
    } finally {
      setIsGenerating(false);
    }
  };

  const retry = async (document: GeneratedPolicy) => {
    setGenerated(current => current.map(row => row.id === document.id ? { ...row, persistence: "pending", failureReason: null } : row));
    const template = policyTemplates.find(candidate => candidate.id === document.templateId)!;
    try {
      const { policy } = await createPolicy({
        title: template.name,
        controls: [...template.criteria.pci, ...template.criteria.soc2],
        body: document.text,
        summary: template.summary,
        review_cadence_months: REVIEW_CADENCE_MONTHS[values.reviewCadence ?? ""] ?? 12,
      });
      setGenerated(current => current.map(row =>
        row.id === document.id ? { ...row, persistence: "created", policySlug: policy.slug, failureReason: null } : row
      ));
      toast.push({ title: `${document.name} saved as a draft`, tone: "success" });
    } catch (error) {
      const failureReason = error instanceof AppApiError ? error.message : "Could not save";
      setGenerated(current => current.map(row => row.id === document.id ? { ...row, persistence: "failed", failureReason } : row));
      toast.push({ title: `Could not save ${document.name}`, tone: "error" });
    }
  };

  const download = (record: GeneratedPolicy) => {
    try {
      const blob = new Blob([record.text], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `${record.templateId}.txt`;
      anchor.click();
      URL.revokeObjectURL(url);
    } catch {
      toast.push({ title: "Download is not available here", body: "Copy the policy text instead.", tone: "error" });
    }
  };

  const stepState = (index: number) => index < step ? "done" : index === step ? "current" : "todo";
  const canReach = (index: number) => index < step;
  const selectedGaps = selected.filter(template => gapsFor(template) > 0).length;

  return <Page className="policy-builder-page compliance-surface">
    <PageHeader
      eyebrow="Policies"
      title="Policy builder"
      description="Start from a prebuilt template, enter your company profile once, and generate an approval ready policy set."
      actions={<Link to="/policies" className="button button--default button--md"><FileCheck2 size={16}/> Policy library</Link>}
    />

    <div className="kpi-grid compliance-kpis">
      <KpiTile feature label="Company profile" value={`${profileComplete}%`} icon={<Building2 size={15}/>} hint={`${filledRequired.length} of ${requiredVariables.length} fields`} tone={profileComplete === 100 ? "green" : "amber"}/>
      <KpiTile label="Templates available" value={policyTemplates.length} icon={<Layers size={15}/>} hint={`Original ${PRODUCT_NAME} prose`} tone="purple"/>
      <KpiTile label="Selected" value={selected.length} icon={<FileText size={15}/>} hint={selected.length === 0 ? "Nothing selected yet" : "Ready to generate"} tone="blue"/>
      <KpiTile label="Unfilled slots" value={totalGaps} icon={<TriangleAlert size={15}/>} hint={totalGaps === 0 ? "No gaps in the selection" : "Marked in the output"} tone={totalGaps > 0 ? "red" : "green"}/>
    </div>

    <Card className="builder-shell">
      <nav className="builder-stepper" aria-label="Policy builder progress">
        <div className="builder-stepper__track" aria-hidden="true">
          <i style={{ transform: `scaleX(${step / (steps.length - 1)})` }}/>
        </div>
        <ol>
          {steps.map((item, index) => {
            const state = stepState(index);
            const content = <>
              <span className="builder-stepper__marker">{state === "done" ? <Check size={14} strokeWidth={2.6}/> : index + 1}</span>
              <span className="builder-stepper__copy"><strong>{item.label}</strong><small>{item.hint}</small></span>
            </>;
            return <li key={item.id} className={`builder-stepper__step is-${state}`} aria-current={state === "current" ? "step" : undefined}>
              {canReach(index)
                ? <button type="button" className="builder-stepper__target" onClick={() => goTo(index)}>{content}</button>
                : <span className="builder-stepper__target">{content}</span>}
            </li>;
          })}
        </ol>
        <span className="builder-stepper__count">Step {step + 1} of {steps.length}</span>
      </nav>

      <div className="builder-stage">
        {step === 0 && <section key="profile" className={`builder-step is-${direction}`} aria-labelledby="builder-step-title">
          <header className="builder-step__head">
            <div>
              <h2 id="builder-step-title" ref={stepHeadingRef} tabIndex={-1}>Company profile</h2>
              <p>These values are substituted into every template you generate. Enter them once.</p>
            </div>
            <div className="builder-progress">
              <Progress value={profileComplete} tone={profileComplete === 100 ? "green" : "purple"} label="Company profile completeness"/>
              <strong>{profileComplete}%</strong>
            </div>
          </header>

          <div className="profile-groups">
            {profileGroups.map(group => {
              const filled = group.variables.filter(variable => (values[variable.id] ?? "").trim()).length;
              return <fieldset key={group.id} className="profile-group">
                <legend className="profile-group__head">
                  <strong>{group.title}</strong>
                  <small>{group.hint}</small>
                </legend>
                <span className={`profile-group__count${filled === group.variables.length ? " is-complete" : ""}`}>
                  {filled === group.variables.length ? <Check size={12} strokeWidth={2.6}/> : null}{filled}/{group.variables.length}
                </span>
                <div className="variable-grid">
                  {group.variables.map(variable => {
                    const value = values[variable.id] ?? "";
                    const empty = variable.required && !value.trim();
                    const flagged = empty && Boolean(touched[variable.id]);
                    const hintId = `builder-hint-${variable.id}`;
                    return <label key={variable.id} className={`variable-field${empty ? " is-empty" : ""}${flagged ? " is-flagged" : ""}`}>
                      <span className="variable-field__label">
                        {variable.label}
                        {variable.required && <em>Required</em>}
                      </span>
                      {variable.options
                        ? <select value={value} aria-describedby={hintId} onChange={event => setValue(variable.id, event.target.value)}>
                          {variable.options.map(option => <option key={option} value={option}>{option}</option>)}
                        </select>
                        : <input value={value} placeholder={variable.placeholder} aria-describedby={hintId}
                          onBlur={() => setTouched(current => ({ ...current, [variable.id]: true }))}
                          onChange={event => setValue(variable.id, event.target.value)}/>}
                      <small id={hintId} className="variable-field__hint">
                        {flagged ? <><CircleAlert size={12}/> Left blank, this shows as a marked gap in every policy.</> : variable.hint}
                      </small>
                    </label>;
                  })}
                </div>
              </fieldset>;
            })}
          </div>

          <footer className="builder-actions">
            <span className={`builder-hint${profileComplete === 100 ? " is-complete" : ""}`}>
              {profileComplete === 100
                ? <><CheckCircle2 size={15}/> Profile complete</>
                : <><CircleAlert size={15}/> Unfilled fields appear as marked gaps in the generated policy</>}
            </span>
            <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
              {mayManageOrgSettings ? (
                <Button disabled={saveDefaults.isPending} loading={saveDefaults.isPending} onClick={() => saveDefaults.mutate()}>
                  <Save size={15}/> Save company defaults
                </Button>
              ) : session.data ? (
                <span className="quiet-inline" style={{ fontSize: "var(--text-xs)" }}>
                  Admins can save workspace-wide defaults in Organization settings.
                </span>
              ) : null}
              <Button variant="primary" onClick={() => goTo(1)}>Choose policies <ArrowRight size={15}/></Button>
            </div>
          </footer>
        </section>}

        {step === 1 && <section key="select" className={`builder-step is-${direction}`} aria-labelledby="builder-step-title">
          <header className="builder-step__head">
            <div>
              <h2 id="builder-step-title" ref={stepHeadingRef} tabIndex={-1}>Choose policies</h2>
              <p>Each template covers a distinct control area. Pick the set your framework requires.</p>
            </div>
            <SegmentedControl
              label="Selection"
              value={selectedIds.length === policyTemplates.length ? "all" : "some"}
              onChange={next => setSelectedIds(next === "all" ? policyTemplates.map(template => template.id) : [])}
              options={[{ id: "some", label: "Clear all" }, { id: "all", label: "Select all" }]}
            />
          </header>

          <div className="table-toolbar floating-toolbar">
            <SearchField value={query} onChange={setQuery} placeholder="Search templates"/>
            <MultiSelectFilter label="Category" options={policyTemplateCategories} selected={categories} onChange={setCategories}/>
            <span className="toolbar-spacer"/>
            <span className="builder-count" aria-live="polite">{selected.length} of {policyTemplates.length} selected</span>
          </div>

          {visibleTemplates.length === 0
            ? <EmptyState icon={<FileText size={26}/>} title="No templates match" copy="Clear the search or category filter to see the full library." action={<Button onClick={() => { setQuery(""); setCategories([]); }}>Reset filters</Button>}/>
            : <div className="template-grid">
              {visibleTemplates.map((template, index) => {
                const checked = selectedIds.includes(template.id);
                const gaps = gapsFor(template);
                // The criteria links sit beside the selection button, not inside it: a link
                // nested in a button is invalid and cannot be reached by keyboard.
                return <div key={template.id} className={`template-item${checked ? " is-selected" : ""}`}
                  style={{ "--card-index": index } as React.CSSProperties}>
                  <button type="button" className={`template-card${checked ? " is-selected" : ""}`}
                    onClick={() => toggle(template.id)} aria-pressed={checked}>
                    <span className="template-card__check" aria-hidden="true"><Check size={13} strokeWidth={3}/></span>
                    <span className="template-card__body">
                      <span className="template-card__top">
                        <Badge tone="purple">{template.category}</Badge>
                        {gaps > 0 ? <Badge tone="amber">{gaps} gap{gaps === 1 ? "" : "s"}</Badge> : <Badge tone="green">Ready</Badge>}
                      </span>
                      <strong>{template.name}</strong>
                      <small>{template.summary}</small>
                      <span className="template-card__meta">
                        <span>{template.sections.length} sections</span>
                        {template.frameworks.map(framework => <Badge key={framework}>{framework}</Badge>)}
                      </span>
                    </span>
                  </button>
                  <CriteriaLinks template={template}/>
                </div>;
              })}
            </div>}

          <footer className="builder-actions is-sticky">
            <Button onClick={() => goTo(0)}><ArrowLeft size={15}/> Back</Button>
            <span className="builder-actions__summary">
              {selected.length === 0
                ? "Select at least one template to continue"
                : `${selected.length} selected${selectedGaps > 0 ? `, ${selectedGaps} with unfilled slots` : ""}`}
            </span>
            <Button variant="primary" disabled={selected.length === 0} onClick={() => goTo(2)}>
              Review selection <ArrowRight size={15}/>
            </Button>
          </footer>
        </section>}

        {step === 2 && <section key="review" className={`builder-step is-${direction}`} aria-labelledby="builder-step-title">
          <header className="builder-step__head">
            <div>
              <h2 id="builder-step-title" ref={stepHeadingRef} tabIndex={-1}>Review and generate</h2>
              <p>Unfilled variables are highlighted in the preview so nothing ships with a placeholder.</p>
            </div>
            {totalGaps > 0
              ? <Status state="review">{totalGaps} unfilled slot{totalGaps === 1 ? "" : "s"}</Status>
              : <Status state="passing">All variables filled</Status>}
          </header>

          <div className="review-layout">
            <aside className="review-list" aria-label="Selected templates">
              {selected.map(template => {
                const gaps = gapsFor(template);
                const active = preview?.id === template.id;
                return <button
                  key={template.id}
                  type="button"
                  className={`review-list__item${active ? " is-active" : ""}`}
                  aria-pressed={active}
                  onClick={() => setPreviewId(template.id)}
                >
                  <span><strong>{template.name}</strong><small>{template.sections.length} sections</small></span>
                  {gaps > 0 ? <Badge tone="amber">{gaps}</Badge> : <CheckCircle2 size={15}/>}
                </button>;
              })}
            </aside>

            <div className="policy-preview-well">
              <article className="policy-preview" key={preview?.id ?? "none"}>
                {preview
                  ? <>
                    <header>
                      <span className="policy-preview__eyebrow">{values.companyName?.trim() || "Your company"} · Draft</span>
                      <h3>{preview.name}</h3>
                      <div className="policy-preview__meta">
                        {preview.frameworks.map(framework => <Badge key={framework} tone="purple">{framework}</Badge>)}
                      </div>
                      <CriteriaLinks template={preview} hint="Suggested mappings. Confirm them with your auditor."/>
                    </header>
                    {preview.sections.map(section => <section key={section.heading}>
                      <h4><PolicyText text={section.heading} values={values}/></h4>
                      {section.body.map((paragraph, index) => <p key={index}><PolicyText text={paragraph} values={values}/></p>)}
                    </section>)}
                  </>
                  : <EmptyState icon={<FileText size={26}/>} title="Nothing selected" copy="Go back and choose at least one template."/>}
              </article>
            </div>
          </div>

          <footer className="builder-actions is-sticky">
            <Button onClick={() => goTo(1)} disabled={isGenerating}><ArrowLeft size={15}/> Back</Button>
            <span className="builder-actions__summary">
              {`${selected.length} ${selected.length === 1 ? "policy" : "policies"} will be saved as drafts`}
            </span>
            <Button variant="primary" onClick={generate} disabled={selected.length === 0} loading={isGenerating}>
              <Wand2 size={15}/> Generate policies
            </Button>
          </footer>
        </section>}
      </div>
    </Card>

    {generated.length > 0 && <Card className="generated-card">
      <header className="card-heading">
        <div><h2>Generated policies</h2><p>Route these to {values.securityOfficer || "the accountable owner"} for approval before publishing.</p></div>
        <Badge tone="green">{generated.length} document{generated.length === 1 ? "" : "s"}</Badge>
      </header>
      <div className="generated-list">
        {generated.map(record => <div className={`generated-row is-${record.persistence}`} key={record.id}>
          <span className="generated-row__icon"><FileText size={17}/></span>
          <span className="generated-row__copy">
            {record.policySlug
              ? <Link to="/policies"><strong>{record.name}</strong></Link>
              : <strong>{record.name}</strong>}
            <small>{record.text.split("\n").length} lines · {record.gaps === 0 ? "no unfilled slots" : `${record.gaps} unfilled slot(s) marked in the text`}</small>
            <CriteriaLinks template={policyTemplates.find(candidate => candidate.id === record.templateId)}/>
          </span>
          <span className="generated-row__status">
            {record.gaps > 0 ? <Badge tone="amber">Needs input</Badge> : <Badge tone="green">Complete</Badge>}
            {record.persistence === "pending" && <Status state="review">Saving…</Status>}
            {record.persistence === "created" && <Status state="draft">Saved as draft</Status>}
            {record.persistence === "failed" && <span className="generated-row__failure">
              <Status state="failing">Could not save</Status>
              {record.failureReason && <small>{record.failureReason}</small>}
            </span>}
          </span>
          <span className="generated-row__actions">
            {record.persistence === "failed" && <Button size="sm" onClick={() => retry(record)}>Retry</Button>}
            <CopyButton value={record.text} label="Copy text"/>
            <Button size="sm" onClick={() => download(record)}><Download size={15}/> Download</Button>
          </span>
        </div>)}
      </div>
      <div className="generated-note">
        <ShieldCheck size={17}/>
        <span>
          <strong>These are real draft policies</strong>
          <small>Have counsel and {values.securityOfficer || "the accountable owner"} review the wording against {values.jurisdiction || "your governing jurisdiction"} before routing for approval and publishing.</small>
          <small>The criteria above are suggestions to confirm with your auditor. Review the mappings on the <Link to="/controls">Controls page</Link> before relying on a policy as evidence.</small>
        </span>
      </div>
    </Card>}
  </Page>;
}

/**
 * The criteria a template addresses, each code linking to its control. Navigation
 * only: it reads the template's static mapping and writes nothing.
 */
function CriteriaLinks({ template, hint }: { template: PolicyTemplate | undefined; hint?: string }) {
  const groups = template ? criteriaGroups(template) : [];
  if (groups.length === 0) return null;
  return <div className="criteria-links">
    {groups.map(group => <p key={group.frameworkId} className="criteria-links__row">
      <span className="criteria-links__label">Addresses {group.label}:</span>
      {group.codes.map(code => <Link key={code} to={criterionPath(group.frameworkId, code)}>{code}</Link>)}
    </p>)}
    {hint && <small className="criteria-links__hint">{hint}</small>}
  </div>;
}

/** Renders body text with unfilled variables shown as visible gaps. */
function PolicyText({ text, values }: { text: string; values: VariableValues }) {
  return <>{tokenizePolicyText(text).map((part, index) => {
    if (part.kind === "text") return <span key={index}>{part.value}</span>;
    const value = (values[part.id] ?? "").trim();
    if (value) return <span key={index} className="policy-filled">{value}</span>;
    const label = policyVariables.find(variable => variable.id === part.id)?.label ?? part.id;
    return <mark key={index} className="policy-gap"><PenLine size={13}/>{label} not set</mark>;
  })}</>;
}
