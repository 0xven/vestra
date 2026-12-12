import { cloneElement, useEffect, useId, useState } from "react";
import type { ComponentProps, ReactElement } from "react";
import clsx from "clsx";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CircleAlert, Download, Plus, Trash2 } from "lucide-react";
import { z } from "zod";
import { actorCan } from "../lib/permissions";
import { AppApiError, appQueryKeys, fetchSession, fetchVendors, riskQueryKeys } from "../lib/appApi";
import {
  addCsoc, approveSection, createCuec, createSubserviceOrg, createSystemChange, cuecAction, deleteSystemChange,
  fetchCuecs, fetchSubserviceOrgs, fetchSystemChanges, fetchSystemDescription, MAX_SECTION_CONTENT, METHOD_LABELS,
  removeCsoc, saveSection, SECTION_STATUS_LABELS, subserviceAction, SUBSERVICE_METHODS, submitSection,
  systemDescriptionExportUrl, systemDescriptionQueryKeys, updateCuec, updateSubserviceOrg, updateSystemChange,
} from "../lib/systemDescriptionApi";
import type {
  AssuranceReport, CriterionOption, Cuec, DescriptionSection, SubserviceOrg, SystemChange, SystemDescription,
} from "../lib/systemDescriptionApi";
import {
  Badge, Button, Card, EmptyState, Modal, Page, PageHeader, SkeletonText, Tabs, tabButtonId, tabPanelId, useToast,
} from "../components/ui";

/* Form schemas: the same limits the server enforces, so a field says so before a round trip. */
const criteriaSchema = z.array(z.string().max(20)).max(80);
const cuecForm = z.object({
  description: z.string().trim().min(1, "Describe the control").max(2000, "Keep it under 2,000 characters"),
  criteria: criteriaSchema,
});
const csocForm = cuecForm;
const subserviceForm = z.object({
  vendor_id: z.string().min(1, "Choose a vendor"),
  services_provided: z.string().trim().min(1, "Describe the services provided").max(2000, "Keep it under 2,000 characters"),
  method: z.enum(SUBSERVICE_METHODS),
  monitoring_approach: z.string().max(2000, "Keep it under 2,000 characters"),
  criteria: criteriaSchema,
});
const changeForm = z.object({
  changed_on: z.string().regex(/^\d{4}-\d{2}-\d{2}$/, "Use a date like 2026-03-01"),
  title: z.string().trim().min(1, "Give the change a title").max(200, "Keep it under 200 characters"),
  description: z.string().max(4000, "Keep it under 4,000 characters"),
  criteria: criteriaSchema,
});

const STATUS_TONE = { draft: "neutral", in_review: "amber", approved: "green" } as const;
const REPORT_TONE = { current: "green", expiring: "amber", expired: "red", none: "neutral" } as const;
const REPORT_LABEL = { current: "Report current", expiring: "Report expiring", expired: "Report expired", none: "No report on file" } as const;

/** Sections whose text is backed by a register on another tab. */
const REGISTER_TAB: Record<string, { tab: string; label: string }> = {
  DC6: { tab: "cuecs", label: "Open the user controls register" },
  DC7: { tab: "subservices", label: "Open the subservice organizations register" },
  DC9: { tab: "changes", label: "Open the significant changes log" },
};

function Field({ label, hint, error, span, children }: {
  label: string; hint?: string; error?: string | undefined; span?: boolean;
  children: ReactElement<{ id?: string; "aria-describedby"?: string; "aria-invalid"?: boolean }>;
}) {
  const id = useId();
  const described = [hint ? `${id}-hint` : "", error ? `${id}-error` : ""].filter(Boolean).join(" ");
  return <div className={clsx("tr-field", span && "span-2")}>
    <label htmlFor={id}>{label}</label>
    {cloneElement(children, { id, ...(described ? { "aria-describedby": described } : {}), ...(error ? { "aria-invalid": true } : {}) })}
    {hint && <small id={`${id}-hint`}>{hint}</small>}
    {error && <p className="tr-field-error" id={`${id}-error`} role="alert">{error}</p>}
  </div>;
}

/** The criteria a record applies to, as a keyboard-friendly checkbox group. */
function CriteriaPicker({ options, value, onChange }: {
  options: CriterionOption[]; value: string[]; onChange: (next: string[]) => void;
}) {
  const toggle = (id: string) => onChange(value.includes(id) ? value.filter(item => item !== id) : [...value, id]);
  return <fieldset className="sd-criteria span-2">
    <legend>Criteria this applies to</legend>
    <div className="sd-criteria__list">
      {options.map(option => <label key={option.id} className="sd-criteria__item">
        <input type="checkbox" checked={value.includes(option.id)} onChange={() => toggle(option.id)}/>
        <span><strong>{option.id}</strong> {option.title}</span>
      </label>)}
    </div>
  </fieldset>;
}

function CriteriaBadges({ criteria }: { criteria: string[] }) {
  if (!criteria.length) return <span className="sd-muted">No criteria linked</span>;
  return <span className="sd-badges">{criteria.map(id => <Badge key={id}>{id}</Badge>)}</span>;
}

function firstIssue(result: { success: boolean; error?: z.ZodError }): Record<string, string> {
  const issues: Record<string, string> = {};
  for (const issue of result.error?.issues ?? []) issues[String(issue.path[0] ?? "form")] ??= issue.message;
  return issues;
}

function longDate(value: string) {
  const [year, month, day] = value.split("-").map(Number);
  return new Date(year ?? 0, (month ?? 1) - 1, day ?? 1).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

const WRITE_REASON = "Your role cannot edit the system description";

/** A button that says why it is unavailable: a reason disables it, sets its title, and
 *  is described to assistive technology through aria-describedby. */
function GatedButton({ reason, visibleReasonId, disabled, ...props }: ComponentProps<typeof Button> & {
  reason?: string | undefined; visibleReasonId?: string | undefined;
}) {
  const hiddenId = useId();
  const id = visibleReasonId ?? hiddenId;
  const blocked = Boolean(reason);
  return <>
    <Button {...props} disabled={disabled || blocked} title={blocked ? reason : props.title}
      aria-describedby={blocked ? id : props["aria-describedby"]}/>
    {blocked && !visibleReasonId && <span id={id} className="sd-visually-hidden">{reason}</span>}
  </>;
}
const reasonOf = (permission: { allowed: boolean; reason: string }) => permission.allowed ? undefined : (permission.reason || WRITE_REASON);

/* ------------------------------------------------------------------ sections */

function SectionCard({ section, description, can, onGoTo, onRefresh, onFailed }: {
  section: DescriptionSection; description: SystemDescription; can: boolean;
  onGoTo: (tab: string) => void; onRefresh: () => void; onFailed: (error: unknown) => void;
}) {
  const toast = useToast();
  const [text, setText] = useState(section.content);
  useEffect(() => setText(section.content), [section.content]);
  const textId = useId();
  const dirty = text !== section.content;
  const tooLong = text.length > MAX_SECTION_CONTENT;
  const done = (title: string) => (result: unknown) => { void result; onRefresh(); toast.push({ title, tone: "success" }); };

  const save = useMutation({ mutationFn: () => saveSection(section.id, text), onSuccess: done(`${section.id} saved as a draft`), onError: onFailed });
  const submit = useMutation({ mutationFn: () => submitSection(section.id), onSuccess: done(`${section.id} submitted for review`), onError: onFailed });
  const approve = useMutation({ mutationFn: () => approveSection(section.id), onSuccess: done(`${section.id} approved`), onError: onFailed });

  const register = REGISTER_TAB[section.id];
  const showApproveWhy = !section.can.approve.allowed && section.status === "in_review";
  const canEdit = section.can.edit.allowed && can;
  const submitReason = dirty ? "Save your changes before submitting" : section.can.submit.reason;
  const approveReason = dirty ? "Save your changes before approving" : section.can.approve.reason;
  return <Card className="sd-section" id={`section-${section.id}`}>
    <header className="sd-section__head">
      <div>
        <span className="sd-section__num">{section.id}</span>
        <h2>{section.title}</h2>
      </div>
      <span className="sd-section__badges">
        {section.origin === "sample" && <Badge tone="purple">Sample</Badge>}
        <Badge tone={STATUS_TONE[section.status]}>{SECTION_STATUS_LABELS[section.status]}</Badge>
      </span>
    </header>

    <label htmlFor={textId} className="sd-visually-hidden">{section.id} text</label>
    <textarea id={textId} className="sd-section__text" rows={6} value={text} disabled={!canEdit}
      onChange={event => setText(event.target.value)}
      placeholder={canEdit ? "Write this section in your own words." : "Nothing written yet."}
      aria-describedby={tooLong ? `${textId}-err` : undefined} aria-invalid={tooLong || undefined}/>
    {tooLong && <p className="tr-field-error" id={`${textId}-err`} role="alert">
      Keep the section under {MAX_SECTION_CONTENT.toLocaleString()} characters ({text.length.toLocaleString()} now)
    </p>}

    {section.id === "DC4" && <p className="sd-derived">
      {description.dc4.incidents.length
        ? `${description.dc4.incidents.length} significant incident${description.dc4.incidents.length === 1 ? "" : "s"} from the incident register appear in the export.`
        : "No incidents are supplied by the incident register yet. Describe any incident that caused a significant failure to meet commitments here."}
    </p>}
    {section.id === "DC5" && <p className="sd-derived">
      Derived from the controls register: {description.dc5.criteria_total} criteria modeled, {description.dc5.applicable} in scope, {description.dc5.not_applicable} marked not applicable.
    </p>}
    {section.id === "DC8" && <div className="sd-derived">
      <p>Derived from the controls register and the program scope. It cannot be edited here.</p>
      {description.dc8.criteria.length === 0
        ? <p className="sd-muted">No criteria are marked not applicable.</p>
        : <ul>{description.dc8.criteria.map(item => <li key={item.id}><strong>{item.id}</strong> {item.reason}</li>)}</ul>}
    </div>}
    {register && <p className="sd-derived">
      This section is backed by a register. Changing the register returns the section to draft. {" "}
      <button type="button" className="sd-link" onClick={() => onGoTo(register.tab)}>{register.label}</button>
    </p>}

    <footer className="sd-section__foot">
      <span className="sd-section__meta">
        {section.last_edited_by_name ? `Last edited by ${section.last_edited_by_name}` : "Not edited yet"}
        {section.approved_by_name ? `, approved by ${section.approved_by_name}` : ""}
      </span>
      <span className="sd-section__actions">
        <GatedButton size="sm" reason={!canEdit ? WRITE_REASON : tooLong ? "The section is too long to save" : !dirty ? "There are no changes to save" : undefined}
          loading={save.isPending} onClick={() => save.mutate()}>Save draft</GatedButton>
        <GatedButton size="sm" reason={!section.can.submit.allowed || dirty ? submitReason : undefined} loading={submit.isPending}
          onClick={() => submit.mutate()}>Submit for review</GatedButton>
        <GatedButton size="sm" variant="primary" reason={!section.can.approve.allowed || dirty ? approveReason : undefined} loading={approve.isPending}
          visibleReasonId={showApproveWhy && !dirty ? `${textId}-why` : undefined}
          onClick={() => approve.mutate()}>Approve</GatedButton>
      </span>
      {showApproveWhy && <small className="sd-section__why" id={`${textId}-why`}>{section.can.approve.reason}</small>}
    </footer>
  </Card>;
}

/* ---------------------------------------------------------------------- CUECs */

function CuecTab({ options, canWrite, onChanged, onFailed }: {
  options: CriterionOption[]; canWrite: boolean; onChanged: () => void; onFailed: (error: unknown) => void;
}) {
  const toast = useToast();
  const query = useQuery({ queryKey: systemDescriptionQueryKeys.cuecs, queryFn: fetchCuecs });
  const [editing, setEditing] = useState<Cuec | "new" | null>(null);
  const [description, setDescription] = useState("");
  const [criteria, setCriteria] = useState<string[]>([]);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const open = (target: Cuec | "new") => {
    setEditing(target); setErrors({});
    setDescription(target === "new" ? "" : target.description);
    setCriteria(target === "new" ? [] : target.criteria);
  };
  const saved = useMutation({
    mutationFn: () => editing === "new" || editing === null
      ? createCuec({ description, criteria }) : updateCuec(editing.id, { description, criteria }),
    onSuccess: () => { setEditing(null); onChanged(); toast.push({ title: "Control saved, DC6 returned to draft", tone: "success" }); },
    onError: onFailed,
  });
  const archive = useMutation({
    mutationFn: (input: { id: string; action: "archive" | "restore" }) => cuecAction(input.id, input.action),
    onSuccess: () => onChanged(), onError: onFailed,
  });
  const submitForm = () => {
    const result = cuecForm.safeParse({ description, criteria });
    if (!result.success) return setErrors(firstIssue(result));
    setErrors({}); saved.mutate();
  };
  const rows = query.data?.cuecs ?? [];
  return <section aria-label="Complementary user entity controls">
    <div className="sd-toolbar">
      <p>Controls your customers are expected to operate. They feed section DC6.</p>
      <GatedButton variant="primary" reason={canWrite ? undefined : WRITE_REASON} onClick={() => open("new")}><Plus size={16}/> Add control</GatedButton>
    </div>
    {query.isLoading && <SkeletonText lines={4}/>}
    {!query.isLoading && rows.length === 0 && <EmptyState icon={<CircleAlert size={20}/>} title="No user controls yet" copy="Record what your customers must do for the system to meet its commitments."/>}
    {rows.length > 0 && <Card className="table-card"><table className="sd-table" aria-label="Complementary user entity controls">
      <thead><tr><th scope="col">Code</th><th scope="col">Control</th><th scope="col">Criteria</th><th scope="col">Actions</th></tr></thead>
      <tbody>{rows.map(item => <tr key={item.id} className={clsx(item.status === "archived" && "is-archived")}>
        <td>{item.code}{item.origin === "sample" && <> <Badge tone="purple">Sample</Badge></>}{item.status === "archived" && <> <Badge>Archived</Badge></>}</td>
        <td>{item.description}</td>
        <td><CriteriaBadges criteria={item.criteria}/></td>
        <td className="sd-actions">
          <GatedButton size="sm" reason={reasonOf(item.can.edit)} onClick={() => open(item)} aria-label={`Edit ${item.code}`}>Edit</GatedButton>
          {item.status === "active"
            ? <GatedButton size="sm" reason={reasonOf(item.can.archive)} onClick={() => archive.mutate({ id: item.id, action: "archive" })} aria-label={`Archive ${item.code}`}>Archive</GatedButton>
            : <GatedButton size="sm" reason={reasonOf(item.can.restore)} onClick={() => archive.mutate({ id: item.id, action: "restore" })} aria-label={`Restore ${item.code}`}>Restore</GatedButton>}
        </td>
      </tr>)}</tbody>
    </table></Card>}
    <Modal open={editing !== null} onClose={() => setEditing(null)}
      title={editing === "new" ? "Add a user control" : "Edit user control"}
      description="Written as what the customer must do. Saving returns DC6 to draft."
      footer={<><Button onClick={() => setEditing(null)}>Cancel</Button><Button variant="primary" loading={saved.isPending} onClick={submitForm}>Save control</Button></>}>
      <div className="form-grid tr-form">
        <Field span label="Control" error={errors.description} hint="One sentence. Required.">
          <textarea rows={3} value={description} onChange={event => setDescription(event.target.value)}/>
        </Field>
        <CriteriaPicker options={options} value={criteria} onChange={setCriteria}/>
      </div>
    </Modal>
  </section>;
}

/* ---------------------------------------------------------- subservice orgs */

function ReportBadge({ report }: { report: AssuranceReport }) {
  const suffix = report.valid_until ? ` until ${longDate(report.valid_until)}` : "";
  return <Badge tone={REPORT_TONE[report.state]}>{REPORT_LABEL[report.state]}{report.state === "none" ? "" : suffix}</Badge>;
}

function SubserviceTab({ options, canWrite, onChanged, onFailed }: {
  options: CriterionOption[]; canWrite: boolean; onChanged: () => void; onFailed: (error: unknown) => void;
}) {
  const toast = useToast();
  const query = useQuery({ queryKey: systemDescriptionQueryKeys.subservices, queryFn: fetchSubserviceOrgs });
  const vendors = useQuery({ queryKey: riskQueryKeys.vendors, queryFn: () => fetchVendors() });
  const [editing, setEditing] = useState<SubserviceOrg | "new" | null>(null);
  const [form, setForm] = useState({ vendor_id: "", services_provided: "", method: "carve_out" as "carve_out" | "inclusive", monitoring_approach: "", criteria: [] as string[] });
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [csocFor, setCsocFor] = useState<SubserviceOrg | null>(null);
  const [confirmCsoc, setConfirmCsoc] = useState<{ org: SubserviceOrg; csoc: SubserviceOrg["csocs"][number] } | null>(null);
  const [csocText, setCsocText] = useState("");
  const [csocCriteria, setCsocCriteria] = useState<string[]>([]);
  const [csocErrors, setCsocErrors] = useState<Record<string, string>>({});

  const open = (target: SubserviceOrg | "new") => {
    setEditing(target); setErrors({});
    setForm(target === "new"
      ? { vendor_id: "", services_provided: "", method: "carve_out", monitoring_approach: "", criteria: [] }
      : { vendor_id: target.vendor_id, services_provided: target.services_provided, method: target.method, monitoring_approach: target.monitoring_approach, criteria: target.criteria });
  };
  const done = () => { onChanged(); void query.refetch(); };
  const saved = useMutation({
    mutationFn: () => {
      if (editing === "new" || editing === null) return createSubserviceOrg(form);
      const { vendor_id: _vendor, ...patch } = form;
      return updateSubserviceOrg(editing.id, patch);
    },
    onSuccess: () => { setEditing(null); done(); toast.push({ title: "Subservice organization saved, DC7 returned to draft", tone: "success" }); },
    onError: onFailed,
  });
  const archive = useMutation({
    mutationFn: (input: { id: string; action: "archive" | "restore" }) => subserviceAction(input.id, input.action),
    onSuccess: done, onError: onFailed,
  });
  const csocAdd = useMutation({
    mutationFn: () => addCsoc(csocFor!.id, { description: csocText, criteria: csocCriteria }),
    onSuccess: () => { setCsocFor(null); done(); toast.push({ title: "Control added, DC7 returned to draft", tone: "success" }); },
    onError: onFailed,
  });
  const csocRemove = useMutation({
    mutationFn: (input: { id: string; csoc: string }) => removeCsoc(input.id, input.csoc), onSuccess: done, onError: onFailed,
  });

  const submitForm = () => {
    const result = subserviceForm.safeParse(form);
    if (!result.success) return setErrors(firstIssue(result));
    setErrors({}); saved.mutate();
  };
  const submitCsoc = () => {
    const result = csocForm.safeParse({ description: csocText, criteria: csocCriteria });
    if (!result.success) return setCsocErrors(firstIssue(result));
    setCsocErrors({}); csocAdd.mutate();
  };

  const rows = query.data?.subservice_orgs ?? [];
  const taken = new Set(rows.map(item => item.vendor_id));
  const choices = (vendors.data?.vendors ?? []).filter(vendor => editing !== "new" || !taken.has(vendor.id));
  return <section aria-label="Subservice organizations">
    <div className="sd-toolbar">
      <p>Vendors whose services the system relies on. They feed section DC7.</p>
      <GatedButton variant="primary" reason={canWrite ? undefined : WRITE_REASON} onClick={() => open("new")}><Plus size={16}/> Add subservice organization</GatedButton>
    </div>
    {query.isLoading && <SkeletonText lines={4}/>}
    {!query.isLoading && rows.length === 0 && <EmptyState icon={<CircleAlert size={20}/>} title="No subservice organizations yet" copy="Link a vendor and say whether the report carves it out or includes it."/>}
    <div className="sd-stack">{rows.map(item => <Card key={item.id} className={clsx("sd-sub", item.status === "archived" && "is-archived")}>
      <header className="sd-sub__head">
        <div>
          <h3>{item.vendor_name}</h3>
          <span className="sd-badges">
            <Badge tone="blue">{METHOD_LABELS[item.method]}</Badge>
            <ReportBadge report={item.report}/>
            {item.origin === "sample" && <Badge tone="purple">Sample</Badge>}
            {item.status === "archived" && <Badge>Archived</Badge>}
          </span>
        </div>
        <span className="sd-actions">
          <GatedButton size="sm" reason={reasonOf(item.can.edit)} onClick={() => open(item)} aria-label={`Edit ${item.vendor_name}`}>Edit</GatedButton>
          {item.status === "active"
            ? <GatedButton size="sm" reason={reasonOf(item.can.archive)} onClick={() => archive.mutate({ id: item.id, action: "archive" })} aria-label={`Archive ${item.vendor_name}`}>Archive</GatedButton>
            : <GatedButton size="sm" reason={reasonOf(item.can.restore)} onClick={() => archive.mutate({ id: item.id, action: "restore" })} aria-label={`Restore ${item.vendor_name}`}>Restore</GatedButton>}
        </span>
      </header>
      <p>{item.services_provided}</p>
      <p className="sd-muted">Monitoring: {item.monitoring_approach.trim() || "Not recorded"}</p>
      <CriteriaBadges criteria={item.criteria}/>
      {item.concerns.length > 0 && <ul className="sd-concerns" aria-label={`Concerns for ${item.vendor_name}`}>{item.concerns.map(text => <li key={text}>{text}</li>)}</ul>}
      <div className="sd-csocs">
        <h4>Complementary subservice organization controls</h4>
        {item.csocs.length === 0 && <p className="sd-muted">None recorded.</p>}
        <ul>{item.csocs.map(csoc => <li key={csoc.id}>
          <span>{csoc.description} <CriteriaBadges criteria={csoc.criteria}/></span>
          <GatedButton size="sm" variant="ghost" reason={reasonOf(item.can.edit)} aria-label={`Remove control: ${csoc.description.slice(0, 40)}`}
            onClick={() => setConfirmCsoc({ org: item, csoc })}><Trash2 size={14}/></GatedButton>
        </li>)}</ul>
        <GatedButton size="sm" reason={reasonOf(item.can.add_csoc)} onClick={() => { setCsocFor(item); setCsocText(""); setCsocCriteria([]); setCsocErrors({}); }}>
          <Plus size={14}/> Add control
        </GatedButton>
      </div>
    </Card>)}</div>

    <Modal open={editing !== null} onClose={() => setEditing(null)}
      title={editing === "new" ? "Add a subservice organization" : "Edit subservice organization"}
      description="Carve-out leaves the provider's controls out of the description. Inclusive describes them as part of the system."
      footer={<><Button onClick={() => setEditing(null)}>Cancel</Button><Button variant="primary" loading={saved.isPending} onClick={submitForm}>Save</Button></>}>
      <div className="form-grid tr-form">
        <Field span label="Vendor" error={errors.vendor_id} hint="From the vendor register.">
          <select value={form.vendor_id} disabled={editing !== "new"} onChange={event => setForm({ ...form, vendor_id: event.target.value })}>
            <option value="">Choose a vendor</option>
            {choices.map(vendor => <option key={vendor.id} value={vendor.id}>{vendor.name}</option>)}
          </select>
        </Field>
        <Field span label="Services provided" error={errors.services_provided} hint="What the vendor does for the system. Required.">
          <textarea rows={3} value={form.services_provided} onChange={event => setForm({ ...form, services_provided: event.target.value })}/>
        </Field>
        <Field label="Method">
          <select value={form.method} onChange={event => setForm({ ...form, method: event.target.value as "carve_out" | "inclusive" })}>
            {SUBSERVICE_METHODS.map(value => <option key={value} value={value}>{METHOD_LABELS[value]}</option>)}
          </select>
        </Field>
        <Field span label="Monitoring approach" error={errors.monitoring_approach} hint="How you review this vendor.">
          <textarea rows={2} value={form.monitoring_approach} onChange={event => setForm({ ...form, monitoring_approach: event.target.value })}/>
        </Field>
        <CriteriaPicker options={options} value={form.criteria} onChange={criteria => setForm({ ...form, criteria })}/>
      </div>
    </Modal>

    <Modal open={confirmCsoc !== null} onClose={() => setConfirmCsoc(null)}
      title="Remove this control?"
      description={confirmCsoc ? `${confirmCsoc.org.vendor_name}: ${confirmCsoc.csoc.description.slice(0, 120)}. Section DC7 returns to draft.` : undefined}
      footer={<><Button onClick={() => setConfirmCsoc(null)}>Cancel</Button>
        <Button variant="danger" loading={csocRemove.isPending} onClick={() => {
          if (confirmCsoc) csocRemove.mutate({ id: confirmCsoc.org.id, csoc: confirmCsoc.csoc.id }, { onSettled: () => setConfirmCsoc(null) });
        }}>Remove control</Button></>}>
      <p>The record of the change stays in the audit trail.</p>
    </Modal>
    <Modal open={csocFor !== null} onClose={() => setCsocFor(null)}
      title={`Add a control for ${csocFor?.vendor_name ?? "this vendor"}`}
      description="A control you assume the provider operates."
      footer={<><Button onClick={() => setCsocFor(null)}>Cancel</Button><Button variant="primary" loading={csocAdd.isPending} onClick={submitCsoc}>Add control</Button></>}>
      <div className="form-grid tr-form">
        <Field span label="Control" error={csocErrors.description} hint="Required.">
          <textarea rows={3} value={csocText} onChange={event => setCsocText(event.target.value)}/>
        </Field>
        <CriteriaPicker options={options} value={csocCriteria} onChange={setCsocCriteria}/>
      </div>
    </Modal>
  </section>;
}

/* ------------------------------------------------------------------- changes */

function ChangesTab({ options, canWrite, onChanged, onFailed }: {
  options: CriterionOption[]; canWrite: boolean; onChanged: () => void; onFailed: (error: unknown) => void;
}) {
  const toast = useToast();
  const query = useQuery({ queryKey: systemDescriptionQueryKeys.changes, queryFn: fetchSystemChanges });
  const [editing, setEditing] = useState<SystemChange | "new" | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<SystemChange | null>(null);
  const [form, setForm] = useState({ changed_on: "", title: "", description: "", criteria: [] as string[] });
  const [errors, setErrors] = useState<Record<string, string>>({});
  const open = (target: SystemChange | "new") => {
    setEditing(target); setErrors({});
    setForm(target === "new" ? { changed_on: "", title: "", description: "", criteria: [] }
      : { changed_on: target.changed_on, title: target.title, description: target.description, criteria: target.criteria });
  };
  const saved = useMutation({
    mutationFn: () => editing === "new" || editing === null ? createSystemChange(form) : updateSystemChange(editing.id, form),
    onSuccess: () => { setEditing(null); onChanged(); toast.push({ title: "Change saved, DC9 returned to draft", tone: "success" }); },
    onError: onFailed,
  });
  const remove = useMutation({ mutationFn: (id: string) => deleteSystemChange(id), onSuccess: () => onChanged(), onError: onFailed });
  const submitForm = () => {
    const result = changeForm.safeParse(form);
    if (!result.success) return setErrors(firstIssue(result));
    setErrors({}); saved.mutate();
  };
  const rows = [...(query.data?.changes ?? [])].sort((a, b) => b.changed_on.localeCompare(a.changed_on));
  return <section aria-label="Significant changes">
    <div className="sd-toolbar">
      <p>Changes to the system or its controls during the period. They feed section DC9.</p>
      <GatedButton variant="primary" reason={canWrite ? undefined : WRITE_REASON} onClick={() => open("new")}><Plus size={16}/> Log a change</GatedButton>
    </div>
    {query.isLoading && <SkeletonText lines={4}/>}
    {!query.isLoading && rows.length === 0 && <EmptyState icon={<CircleAlert size={20}/>} title="No changes logged" copy="Log migrations, tooling swaps, and control changes with the date they took effect."/>}
    {rows.length > 0 && <Card className="table-card"><table className="sd-table" aria-label="Significant changes">
      <thead><tr><th scope="col">Date</th><th scope="col">Change</th><th scope="col">Criteria</th><th scope="col">Actions</th></tr></thead>
      <tbody>{rows.map(item => <tr key={item.id}>
        <td>{longDate(item.changed_on)}</td>
        <td><strong>{item.title}</strong>{item.origin === "sample" && <> <Badge tone="purple">Sample</Badge></>}<br/><span className="sd-muted">{item.description}</span></td>
        <td><CriteriaBadges criteria={item.criteria}/></td>
        <td className="sd-actions">
          <GatedButton size="sm" reason={reasonOf(item.can.edit)} onClick={() => open(item)} aria-label={`Edit ${item.title}`}>Edit</GatedButton>
          <GatedButton size="sm" reason={reasonOf(item.can.delete)} onClick={() => setConfirmDelete(item)} aria-label={`Delete ${item.title}`}>Delete</GatedButton>
        </td>
      </tr>)}</tbody>
    </table></Card>}
    <Modal open={confirmDelete !== null} onClose={() => setConfirmDelete(null)}
      title="Delete this change?"
      description={confirmDelete ? `${confirmDelete.title}. Section DC9 returns to draft.` : undefined}
      footer={<><Button onClick={() => setConfirmDelete(null)}>Cancel</Button>
        <Button variant="danger" loading={remove.isPending} onClick={() => {
          if (confirmDelete) remove.mutate(confirmDelete.id, { onSettled: () => setConfirmDelete(null) });
        }}>Delete change</Button></>}>
      <p>The change leaves the description and is archived. The record stays in the audit trail.</p>
    </Modal>
    <Modal open={editing !== null} onClose={() => setEditing(null)}
      title={editing === "new" ? "Log a significant change" : "Edit change"}
      description="Saving returns DC9 to draft."
      footer={<><Button onClick={() => setEditing(null)}>Cancel</Button><Button variant="primary" loading={saved.isPending} onClick={submitForm}>Save change</Button></>}>
      <div className="form-grid tr-form">
        <Field label="Date" error={errors.changed_on} hint="The day it took effect.">
          <input type="date" value={form.changed_on} onChange={event => setForm({ ...form, changed_on: event.target.value })}/>
        </Field>
        <Field span label="Title" error={errors.title} hint="Required.">
          <input value={form.title} onChange={event => setForm({ ...form, title: event.target.value })}/>
        </Field>
        <Field span label="Details" error={errors.description}>
          <textarea rows={3} value={form.description} onChange={event => setForm({ ...form, description: event.target.value })}/>
        </Field>
        <CriteriaPicker options={options} value={form.criteria} onChange={criteria => setForm({ ...form, criteria })}/>
      </div>
    </Modal>
  </section>;
}

/* ---------------------------------------------------------------------- page */

export function SystemDescriptionPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [tab, setTab] = useState("sections");
  const tabsId = useId();
  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const description = useQuery({ queryKey: systemDescriptionQueryKeys.description, queryFn: fetchSystemDescription });
  const canWrite = actorCan(session.data, "soc2:write");
  const refresh = () => void queryClient.invalidateQueries({ queryKey: ["app", "soc2"] });
  const failed = (error: unknown) => toast.push({
    title: "Action refused", body: error instanceof AppApiError ? error.message : "The action could not be completed", tone: "error",
  });
  const data = description.data;
  const approved = data?.sections.filter(section => section.status === "approved").length ?? 0;

  return <Page className="system-description-page tr-page">
    <PageHeader
      eyebrow="SOC 2"
      title="System description"
      description="Management's account of the system, in nine sections. Sections move from draft to review to approved, and the person who last edited a section cannot approve it."
      actions={<a className="button button--default button--md" href={systemDescriptionExportUrl} download>
        <Download size={16}/> Export Markdown
      </a>}
    />
    {description.isError && <Card className="policy-error">
      <CircleAlert size={18}/>
      <span><strong>Could not load the system description</strong><small>{description.error instanceof AppApiError ? description.error.message : "The API did not respond."}</small></span>
      <Button size="sm" loading={description.isFetching} onClick={() => description.refetch()}>Retry</Button>
    </Card>}
    {data && <p className="sd-summary" role="status">{approved} of 9 sections approved. This is a working draft for management, not an auditor's report.</p>}

    <Tabs idPrefix={tabsId} active={tab} onChange={setTab} items={[
      { id: "sections", label: "Sections", count: 9 },
      { id: "cuecs", label: "User controls" },
      { id: "subservices", label: "Subservice organizations" },
      { id: "changes", label: "Significant changes" },
    ]}/>

    <div className="sd-panel" role="tabpanel" id={tabPanelId(tabsId, tab)} aria-labelledby={tabButtonId(tabsId, tab)}>
      {tab === "sections" && (description.isLoading ? <SkeletonText lines={6}/> : data && <div className="sd-stack">
        {data.sections.map(section => <SectionCard key={section.id} section={section} description={data} can={canWrite}
          onGoTo={setTab} onRefresh={refresh} onFailed={failed}/>)}
      </div>)}
      {tab === "cuecs" && <CuecTab options={data?.criteria_options ?? []} canWrite={canWrite} onChanged={refresh} onFailed={failed}/>}
      {tab === "subservices" && <SubserviceTab options={data?.criteria_options ?? []} canWrite={canWrite} onChanged={refresh} onFailed={failed}/>}
      {tab === "changes" && <ChangesTab options={data?.criteria_options ?? []} canWrite={canWrite} onChanged={refresh} onFailed={failed}/>}
    </div>
  </Page>;
}
