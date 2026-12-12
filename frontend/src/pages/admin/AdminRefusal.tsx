import { ShieldAlert } from "lucide-react";
import { Card, Page, PageHeader } from "../../components/ui";

/** What a non-admin sees on an Administration route they reached directly. */
export function AdminRefusal({ title }: { title: string }) {
  return <Page className="admin-page ws-page">
    <PageHeader eyebrow="Administration" title={title} description=""/>
    <Card className="policy-error admin-refusal" role="alert">
      <span className="admin-refusal__icon" aria-hidden="true"><ShieldAlert size={18}/></span>
      <span>
        <strong>Your role cannot view Administration.</strong>
        <small>Only workspace admins can open these settings. Ask an admin if you need a change made here.</small>
      </span>
    </Card>
  </Page>;
}
