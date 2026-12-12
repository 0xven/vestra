import { actorCan } from "../../lib/permissions";
import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Building2, Save } from "lucide-react";
import { adminQueryKeys, AppApiError, appQueryKeys, fetchOrgSettings, fetchSession, updateOrgSettings } from "../../lib/appApi";
import type { OrgSettings } from "../../lib/appApi";
import { PRODUCT_NAME } from "../../lib/brand";
import { Badge, Button, Card, Page, PageHeader, SkeletonText, useToast } from "../../components/ui";
import { AdminRefusal } from "./AdminRefusal";

const FIELDS: Array<{ key: "company_name" | "legal_entity" | "primary_domain" | "support_email" | "timezone"; label: string; placeholder: string; wide?: boolean }> = [
  { key: "company_name", label: "Company name", placeholder: `e.g. ${PRODUCT_NAME} Inc.` },
  { key: "legal_entity", label: "Legal entity", placeholder: `e.g. ${PRODUCT_NAME} Incorporated` },
  { key: "primary_domain", label: "Primary domain", placeholder: `e.g. ${PRODUCT_NAME.toLowerCase()}.example` },
  { key: "support_email", label: "Support email", placeholder: `e.g. security@${PRODUCT_NAME.toLowerCase()}.example` },
  { key: "timezone", label: "Timezone", placeholder: "e.g. America/New_York", wide: true },
];

type EditableOrgSettings = Pick<
  OrgSettings,
  "observation_review_window" | "collection_cadence" | "company_name" | "legal_entity" | "primary_domain" | "support_email" | "timezone"
>;

function pickEditable(settings: OrgSettings): EditableOrgSettings {
  return {
    observation_review_window: settings.observation_review_window,
    collection_cadence: settings.collection_cadence,
    company_name: settings.company_name,
    legal_entity: settings.legal_entity,
    primary_domain: settings.primary_domain,
    support_email: settings.support_email,
    timezone: settings.timezone,
  };
}

export function AdminOrgPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const isAdmin = actorCan(session.data, "org_settings:manage");
  const settings = useQuery({ queryKey: adminQueryKeys.orgSettings, queryFn: fetchOrgSettings });
  const [draft, setDraft] = useState<EditableOrgSettings | null>(null);

  useEffect(() => {
    if (settings.data && !draft) setDraft(pickEditable(settings.data.org_settings));
  }, [settings.data, draft]);

  const save = useMutation({
    mutationFn: () => updateOrgSettings(draft ?? {}),
    onSuccess: result => {
      void queryClient.invalidateQueries({ queryKey: adminQueryKeys.orgSettings });
      setDraft(pickEditable(result.org_settings));
      toast.push({ title: "Organization profile saved", tone: "success" });
    },
    onError: error => toast.push({
      title: "Could not save",
      body: error instanceof AppApiError ? error.message : "The change was refused",
      tone: "error",
    }),
  });

  const dirty = Boolean(draft && settings.data && (draft.observation_review_window !== settings.data.org_settings.observation_review_window || draft.collection_cadence !== settings.data.org_settings.collection_cadence || FIELDS.some(field => (draft[field.key] ?? "") !== (settings.data.org_settings[field.key] ?? ""))));

  if (!session.isPending && !isAdmin) {
    return <AdminRefusal title="Organization"/>;
  }

  return <Page className="admin-page ws-page">
    <PageHeader
      eyebrow="Administration"
      title="Organization"
      description="The company profile used across the product, including the policy builder."
      actions={<Button variant="primary" disabled={!draft} loading={save.isPending} onClick={() => save.mutate()}>
        <Save size={16}/> Save
      </Button>}
    />
    {settings.isError && <Card className="policy-error ws-error" role="alert">
      <span><strong>Could not load the organization profile</strong><small>{settings.error instanceof AppApiError ? settings.error.message : "The API did not respond."}</small></span>
      <Button size="sm" onClick={() => settings.refetch()}>Retry</Button>
    </Card>}
    <Card className="admin-org-card">
      <header className="admin-card-head">
        <span className="admin-card-head__icon" aria-hidden="true"><Building2 size={18}/></span>
        <div><h3>Company profile</h3><p>Shown to nobody outside the workspace unless it feeds a published surface such as the policy builder.</p></div>
        {dirty && <Badge tone="amber">Unsaved changes</Badge>}
      </header>
      {settings.isPending || !draft
        ? <SkeletonText lines={5}/>
        : <div className="form-grid ws-form">
            <label>Evidence collection
              <select
                value={draft.collection_cadence ?? "manual"}
                onChange={e => setDraft({ ...draft, collection_cadence: e.target.value as EditableOrgSettings["collection_cadence"] })}
              >
                <option value="manual">On demand</option>
                <option value="daily">Daily for configured connectors</option>
              </select>
            </label>
            <label>Review window after a failing observation
              <select
                value={draft.observation_review_window ?? "none"}
                onChange={e => setDraft({ ...draft, observation_review_window: e.target.value as EditableOrgSettings["observation_review_window"] })}
              >
                <option value="none">Immediate attention</option><option value="24h">24 hours</option><option value="72h">72 hours</option>
              </select>
              <small>Monitoring labels the response window. Readiness always uses the recorded check result.</small>
            </label>
            {FIELDS.map(field => <label key={field.key} className={field.wide ? "span-2" : undefined}>{field.label}
              <input value={draft[field.key] ?? ""} placeholder={field.placeholder}
                onChange={event => setDraft({ ...draft, [field.key]: event.target.value })}/>
            </label>)}
          </div>}
    </Card>
  </Page>;
}
