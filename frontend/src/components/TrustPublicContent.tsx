import { useEffect, useId, useMemo, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { CheckCircle2, CircleAlert, FileCheck2, Files, Lock, Mail, ShieldCheck } from "lucide-react";
import { AppApiError } from "../lib/appApi";
import type { PublicTrustItem } from "../lib/appApi";
import {
  fetchPublicNda,
  submitPublicAccessRequest,
  trustAccessQueryKeys,
} from "../lib/trustAccessApi";
import type { PublicAccessRequestResult } from "../lib/trustAccessApi";
import { Badge, Button, Card, Modal, Ring, SkeletonText } from "./ui";

/**
 * What a customer sees of the Trust Center, rendered from the public
 * projection only. Shared by the signed-in preview on `/trust-center` and the
 * unauthenticated page at `/trust/:slug`, so the preview cannot drift from
 * what is actually served. Both inputs are already free of withheld items.
 */
export interface TrustPublicCopy {
  headline: string;
  intro: string;
  contact_email: string;
  request_access_note: string;
  frameworks: readonly PublicTrustItem[];
  documents: readonly (PublicTrustItem & { id?: string; ref_id?: string })[];
  answers: readonly PublicTrustItem[];
  subprocessors: readonly PublicTrustItem[];
}

export function hasPublishedItems(page: TrustPublicCopy): boolean {
  return page.frameworks.length + page.documents.length + page.answers.length + page.subprocessors.length > 0;
}

export function TrustHero({ brand, page, linkContact = false }: {
  brand: string;
  page: Pick<TrustPublicCopy, "headline" | "intro" | "contact_email">;
  /** The public page offers the address as a mail link; the preview only shows it. */
  linkContact?: boolean;
}) {
  return <header className="trust-hero">
    <div>
      <span className="trust-hero__brand"><ShieldCheck size={16} aria-hidden="true"/> {brand}</span>
      <h1>{page.headline}</h1>
      <p>{page.intro}</p>
      {page.contact_email && (linkContact
        ? <a className="trust-hero__contact" href={`mailto:${page.contact_email}`}>
          <Mail size={14} aria-hidden="true"/> {page.contact_email}
        </a>
        : <span className="trust-hero__contact"><Mail size={14} aria-hidden="true"/> {page.contact_email}</span>)}
    </div>
    <div className="trust-art" aria-hidden="true"><ShieldCheck size={56}/></div>
  </header>;
}

interface SelectableDocument {
  id: string;
  title: string;
  subtitle: string;
}

function DocumentAccessRequestModal({
  open,
  onClose,
  slug,
  documents,
}: {
  open: boolean;
  onClose: () => void;
  slug: string;
  documents: readonly (PublicTrustItem & { id?: string; ref_id?: string })[];
}) {
  const formId = useId();
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [company, setCompany] = useState("");
  const [reason, setReason] = useState("");
  const [selectedDocs, setSelectedDocs] = useState<string[]>([]);
  const [ndaAccepted, setNdaAccepted] = useState(false);
  const [formError, setFormError] = useState("");
  const [submitted, setSubmitted] = useState<PublicAccessRequestResult | null>(null);

  const ndaQuery = useQuery({
    queryKey: trustAccessQueryKeys.publicNda(slug),
    queryFn: () => fetchPublicNda(slug),
    enabled: open && slug !== "",
    retry: false,
  });

  const nda = ndaQuery.data?.nda ?? null;

  const selectableDocs = useMemo<SelectableDocument[]>(() => {
    if (nda?.documents && nda.documents.length > 0) {
      return nda.documents.map(doc => ({
        id: doc.id,
        title: doc.title,
        subtitle: doc.category ?? "",
      }));
    }
    return documents.map(item => ({
      id: item.id ?? item.ref_id ?? item.title,
      title: item.title,
      subtitle: item.subtitle,
    }));
  }, [nda?.documents, documents]);

  useEffect(() => {
    if (!open) return;
    setSelectedDocs(selectableDocs.map(doc => doc.id));
  }, [open, selectableDocs]);

  const handleClose = () => {
    setFormError("");
    if (submitted) {
      setName("");
      setEmail("");
      setCompany("");
      setReason("");
      setNdaAccepted(false);
      setSubmitted(null);
    }
    onClose();
  };

  const toggleDoc = (id: string) => {
    setFormError("");
    setSelectedDocs(current =>
      current.includes(id) ? current.filter(item => item !== id) : [...current, id]);
  };

  const submitMutation = useMutation({
    mutationFn: () =>
      submitPublicAccessRequest(slug, {
        requester_name: name.trim(),
        requester_email: email.trim(),
        company: company.trim(),
        reason: reason.trim(),
        requested_document_ids: selectedDocs,
        nda_accepted: nda?.require_nda ? ndaAccepted : true,
      }),
    onSuccess: result => {
      setFormError("");
      setSubmitted(result);
    },
    onError: error => {
      setFormError(error instanceof AppApiError ? error.message : "Could not submit your access request.");
    },
  });

  const canSubmit = Boolean(
    nda
    && name.trim()
    && email.trim()
    && company.trim()
    && selectedDocs.length > 0
    && (!nda.require_nda || ndaAccepted),
  );

  const handleSubmit = (event: React.FormEvent) => {
    event.preventDefault();
    if (!canSubmit || submitMutation.isPending) return;
    setFormError("");
    submitMutation.mutate();
  };

  return <Modal
    open={open}
    onClose={handleClose}
    title="Request access to documents"
    description="Complete your details and review the confidentiality terms to request access to private security documentation."
    footer={submitted
      ? <Button variant="primary" type="button" onClick={handleClose}>Done</Button>
      : <>
        <Button type="button" onClick={handleClose}>Cancel</Button>
        <Button
          variant="primary"
          type="submit"
          form={formId}
          disabled={!canSubmit || ndaQuery.isLoading || ndaQuery.isError}
          loading={submitMutation.isPending}
        >
          Submit access request
        </Button>
      </>}
  >
    {submitted
      ? <div
        role="status"
        style={{
          display: "grid",
          gap: 12,
          padding: "16px 18px",
          border: "1px solid color-mix(in srgb, var(--green) 35%, var(--line))",
          borderRadius: "var(--radius-md)",
          background: "var(--green-soft)",
          color: "var(--ink)",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <CheckCircle2 size={20} style={{ color: "var(--green-ink)", flex: "none" }} aria-hidden="true"/>
          <strong style={{ fontSize: "var(--text-md)" }}>Access request submitted</strong>
        </div>
        <p style={{ margin: 0, fontSize: "var(--text-sm)", lineHeight: 1.55, color: "var(--ink-2)" }}>
          Your request is pending review by the security team. Once approved, you will receive an expiring link to download the approved documents.
        </p>
        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap", fontSize: "var(--text-xs)" }}>
          <span style={{ color: "var(--muted)" }}>Request ID:</span>
          <code style={{
            padding: "2px 8px",
            borderRadius: "var(--radius-sm)",
            background: "var(--surface)",
            border: "1px solid var(--line)",
            fontWeight: 600,
          }}>{submitted.request_id}</code>
          <Badge tone="amber">Pending review</Badge>
        </div>
      </div>
      : <form id={formId} className="form-grid tr-form" onSubmit={handleSubmit}>
        <div className="tr-field">
          <label htmlFor={`${formId}-name`}>Name</label>
          <input
            id={`${formId}-name`}
            type="text"
            required
            maxLength={200}
            autoComplete="name"
            placeholder="Alex Rivera"
            value={name}
            onChange={event => { setName(event.target.value); setFormError(""); }}
          />
        </div>
        <div className="tr-field">
          <label htmlFor={`${formId}-email`}>Work email</label>
          <input
            id={`${formId}-email`}
            type="email"
            required
            maxLength={254}
            autoComplete="email"
            placeholder="alex@company.com"
            value={email}
            onChange={event => { setEmail(event.target.value); setFormError(""); }}
          />
        </div>
        <div className="tr-field span-2">
          <label htmlFor={`${formId}-company`}>Company</label>
          <input
            id={`${formId}-company`}
            type="text"
            required
            maxLength={200}
            autoComplete="organization"
            placeholder="Acme Financial"
            value={company}
            onChange={event => { setCompany(event.target.value); setFormError(""); }}
          />
        </div>
        <div className="tr-field span-2">
          <label htmlFor={`${formId}-reason`}>Reason (optional)</label>
          <textarea
            id={`${formId}-reason`}
            rows={2}
            maxLength={2000}
            placeholder="Annual vendor security review"
            value={reason}
            onChange={event => setReason(event.target.value)}
          />
        </div>

        <fieldset className="tr-field span-2" style={{ border: 0, margin: 0, padding: 0 }}>
          <legend style={{ color: "var(--ink)", fontSize: "var(--text-sm)", fontWeight: 620, marginBottom: 6 }}>
            Documents to request
          </legend>
          <div style={{ display: "grid", gap: 6 }}>
            {selectableDocs.map(doc => {
              const checked = selectedDocs.includes(doc.id);
              return <label
                key={doc.id}
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: 10,
                  padding: "9px 12px",
                  border: "1px solid var(--line)",
                  borderRadius: "var(--radius-md)",
                  background: checked ? "var(--surface)" : "var(--subtle)",
                  cursor: "pointer",
                  fontSize: "var(--text-sm)",
                }}
              >
                <input
                  type="checkbox"
                  checked={checked}
                  onChange={() => toggleDoc(doc.id)}
                  style={{ width: "auto", margin: 0 }}
                />
                <span style={{ flex: 1, minWidth: 0 }}>
                  <strong style={{ display: "block", fontWeight: 600, color: "var(--ink)" }}>{doc.title}</strong>
                  {doc.subtitle && <small style={{ color: "var(--muted)", fontSize: "var(--text-xs)" }}>{doc.subtitle}</small>}
                </span>
              </label>;
            })}
          </div>
          {selectedDocs.length === 0 && <small style={{ color: "var(--red-ink)" }}>
            Select at least one document to continue.
          </small>}
        </fieldset>

        <div className="tr-field span-2">
          {ndaQuery.isLoading && <SkeletonText lines={4}/>}
          {ndaQuery.isError && <div
            role="alert"
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 10,
              padding: "10px 12px",
              borderRadius: "var(--radius-md)",
              background: "var(--red-soft)",
              color: "var(--red-ink)",
              fontSize: "var(--text-sm)",
            }}
          >
            <span>{ndaQuery.error instanceof AppApiError ? ndaQuery.error.message : "Could not load confidentiality terms."}</span>
            <Button size="sm" type="button" onClick={() => ndaQuery.refetch()}>Retry</Button>
          </div>}
          {nda && <div style={{ display: "grid", gap: 8 }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
              <strong style={{ fontSize: "var(--text-sm)", color: "var(--ink)" }}>{nda.title}</strong>
              <Badge tone="neutral">{nda.version > 0 ? `Version ${nda.version}` : "Standard terms"}</Badge>
            </div>
            <div
              tabIndex={0}
              aria-label="Non-disclosure agreement text"
              style={{
                maxHeight: 190,
                overflowY: "auto",
                padding: "12px 14px",
                border: "1px solid var(--line)",
                borderRadius: "var(--radius-md)",
                background: "var(--subtle)",
                color: "var(--ink-2)",
                fontSize: "var(--text-xs)",
                lineHeight: 1.6,
                whiteSpace: "pre-wrap",
              }}
            >
              {nda.body}
            </div>
            {nda.require_nda
              ? <label className="checkbox-field" style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <input
                  type="checkbox"
                  checked={ndaAccepted}
                  onChange={event => { setNdaAccepted(event.target.checked); setFormError(""); }}
                  style={{ width: "auto", margin: 0 }}
                />
                <span>I accept the non-disclosure terms</span>
              </label>
              : <small style={{ color: "var(--muted)" }}>
                Non-disclosure acceptance is not required to submit a request for this Trust Center.
              </small>}
          </div>}
        </div>

        {formError && <p
          role="alert"
          className="tr-address__problem"
          style={{ gridColumn: "1 / -1" }}
        >
          <CircleAlert size={15} aria-hidden="true"/>
          <span>{formError}</span>
        </p>}
      </form>}
  </Modal>;
}

export function TrustSections({
  page,
  slug,
  interactive = false,
}: {
  page: TrustPublicCopy;
  slug?: string;
  interactive?: boolean;
}) {
  const [requestOpen, setRequestOpen] = useState(false);
  const canRequestDocuments = Boolean(interactive && slug && page.documents.length > 0);

  return <div className="trust-content">
    {page.frameworks.length > 0 && <section className="trust-programs">
      <h2>Compliance programs</h2>
      <div className="trust-programs__grid">
        {page.frameworks.map((item, index) => <Card key={`${item.title}-${index}`} className="trust-program">
          <Ring value={item.readiness_percent ?? 0} size={64} label="ready"
            tone={(item.readiness_percent ?? 0) >= 80 ? "green" : "purple"}/>
          <span>
            <strong>{item.title} {item.subtitle}</strong>
            <small>{item.detail}</small>
          </span>
        </Card>)}
      </div>
      <p className="quiet-line">
        Readiness counts controls proven by a document, policy, or passing automated check. It is
        computed from the control register, not entered by hand.
      </p>
    </section>}

    {page.documents.length > 0 && <section className="trust-resources">
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, flexWrap: "wrap", marginBottom: 12 }}>
        <h2 style={{ margin: 0 }}>Documents available on request</h2>
        {canRequestDocuments && <Button
          variant="primary"
          size="sm"
          type="button"
          onClick={() => setRequestOpen(true)}
        >
          <Lock size={14} aria-hidden="true"/> Request access to documents
        </Button>}
      </div>
      <div className="tr-rows">
        {page.documents.map((item, index) => <div className="simple-row" key={`${item.title}-${index}`}>
          <Files size={17} aria-hidden="true"/>
          <span><strong>{item.title}</strong><small>{item.subtitle}</small></span>
          <Badge tone="green">Current</Badge>
        </div>)}
      </div>
      {page.request_access_note && <p className="quiet-line">{page.request_access_note}</p>}
      {canRequestDocuments && slug && <DocumentAccessRequestModal
        open={requestOpen}
        onClose={() => setRequestOpen(false)}
        slug={slug}
        documents={page.documents}
      />}
    </section>}

    {page.answers.length > 0 && <section className="trust-questions">
      <h2>Common questions</h2>
      {page.answers.map((item, index) => <Card key={`${item.title}-${index}`} className="trust-faq">
        <strong>{item.title}</strong>
        <p>{item.detail}</p>
      </Card>)}
    </section>}

    {page.subprocessors.length > 0 && <section className="trust-subprocessors">
      <h2>Subprocessors</h2>
      <div className="tr-rows">
        {page.subprocessors.map((item, index) => <div className="simple-row" key={`${item.title}-${index}`}>
          <FileCheck2 size={17} aria-hidden="true"/>
          <span><strong>{item.title}</strong><small>{item.subtitle}</small></span>
          <Badge>{item.detail}</Badge>
        </div>)}
      </div>
    </section>}
  </div>;
}
