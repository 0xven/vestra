import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Page, PageHeader, Card, Badge } from "../components/ui";
import { appQueryKeys, fetchSession } from "../lib/appApi";
import { actorCan } from "../lib/permissions";
import { kinds, statuses, privacyApi, type RightsRequest } from "../lib/privacyApi";
import { PrivacyNav } from "../components/PrivacyNav";
import { PrivacyForm } from "../components/PrivacyForm";
import "../styles/pages/privacy-operations.css";

const label = (value: string) => value.replaceAll("_", " ");
function choices(values: readonly string[]) {
  return values.map((value) => (
    <option key={value} value={value}>
      {label(value)}
    </option>
  ));
}

function RequestDetails({
  row,
  manage,
  refresh,
}: {
  row: RightsRequest;
  manage: boolean;
  refresh: () => Promise<void>;
}) {
  const [target, setTarget] = useState("");
  return (
    <Card>
      <h2>{row.reference}</h2>
      <p>{row.summary || "No summary provided."}</p>
      <p>
        Principal reference <code>{row.principal_ref}</code>
      </p>
      <p>{row.due_basis}</p>
      {row.proof_note && <p>Proof: {row.proof_note}</p>}
      {row.rejection_reason && <p>Reason: {row.rejection_reason}</p>}
      {manage && row.allowed_next.length > 0 && (
        <PrivacyForm
          submit="Update status"
          action={async (data) => {
            const note = String(data.get("note") ?? "");
            await privacyApi.change(row.id, {
              status: target,
              ...(target === "fulfilled"
                ? { proof_note: note }
                : target === "rejected"
                  ? { rejection_reason: note }
                  : {}),
            });
            setTarget("");
            await refresh();
          }}
        >
          <label>
            Next status
            <select required value={target} onChange={(e) => setTarget(e.target.value)}>
              <option value="">Select next status</option>
              {choices(row.allowed_next)}
            </select>
          </label>
          {(target === "fulfilled" || target === "rejected") && (
            <label>
              {target === "fulfilled" ? "Proof note" : "Rejection reason"}
              <textarea name="note" required maxLength={4000} />
            </label>
          )}
        </PrivacyForm>
      )}
    </Card>
  );
}

export function PrivacyRightsPage() {
  const client = useQueryClient();
  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const manage = actorCan(session.data, "privacy_rights:manage");
  const [status, setStatus] = useState("");
  const [kind, setKind] = useState("");
  const [overdue, setOverdue] = useState(false);
  const [selected, setSelected] = useState<number>();
  const params = new URLSearchParams();
  if (status) params.set("status", status);
  if (kind) params.set("kind", kind);
  if (overdue) params.set("overdue", "true");
  const filter = params.toString();
  const inbox = useQuery({ queryKey: ["privacy-rights", filter], queryFn: () => privacyApi.inbox(filter) });
  const policy = useQuery({ queryKey: ["privacy-response-window"], queryFn: privacyApi.settings });
  const refresh = () => client.invalidateQueries({ queryKey: ["privacy-rights"] });
  const row = inbox.data?.requests.find((r) => r.id === selected);
  return (
    <Page className="privacy-operations">
      <PageHeader
        title="Privacy rights requests"
        description="Track requests from intake through verification and closure."
      />
      <PrivacyNav />
      <div className="privacy-workspace">
        <div className="privacy-column">
          <Card className="privacy-inbox">
            <header className="privacy-card-head">
              <h2>Request inbox</h2>
              {inbox.data && (
                <div className="privacy-counts">
                  <Badge tone="blue">{inbox.data.summary.open} open</Badge>
                  <Badge tone={inbox.data.summary.overdue ? "amber" : "neutral"}>
                    {inbox.data.summary.overdue} overdue
                  </Badge>
                </div>
              )}
            </header>
            <div className="privacy-filters">
              <label>
                Status
                <select value={status} onChange={(e) => setStatus(e.target.value)}>
                  <option value="">All statuses</option>
                  {choices(statuses)}
                </select>
              </label>
              <label>
                Kind
                <select value={kind} onChange={(e) => setKind(e.target.value)}>
                  <option value="">All kinds</option>
                  {choices(kinds)}
                </select>
              </label>
              <label>
                <input type="checkbox" checked={overdue} onChange={(e) => setOverdue(e.target.checked)} /> Overdue
                only
              </label>
            </div>
            {inbox.isPending && <p role="status">Loading requests…</p>}
            {inbox.isError && <p role="alert">{inbox.error.message}</p>}
            {inbox.data &&
              (inbox.data.requests.length ? (
                <div className="privacy-table">
                  <table aria-label="Rights request inbox">
                    <thead>
                      <tr>
                        {["Reference", "Kind", "Status", "Owner", "Policy deadline"].map((h) => (
                          <th key={h}>{h}</th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {inbox.data.requests.map((r) => (
                        <tr key={r.id} className={selected === r.id ? "is-selected" : undefined}>
                          <td data-label="Reference">
                            <button aria-pressed={selected === r.id} onClick={() => setSelected(r.id)}>
                              {r.reference}
                            </button>
                          </td>
                          <td data-label="Kind">{r.kind}</td>
                          <td data-label="Status">
                            <Badge
                              tone={
                                r.status === "fulfilled" ? "green" : r.status === "rejected" ? "neutral" : "blue"
                              }
                            >
                              {label(r.status)}
                            </Badge>
                          </td>
                          <td data-label="Owner">{r.owner_name || "Unassigned"}</td>
                          <td data-label="Policy deadline">
                            {new Date(r.due_at).toLocaleDateString()}{" "}
                            {r.days_until_due !== null &&
                              (r.is_overdue ? "(overdue)" : `(${r.days_until_due} days left)`)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="privacy-empty">
                  <p>{filter ? "No requests match these filters." : "No requests yet."}</p>
                  {filter && (
                    <button
                      type="button"
                      onClick={() => {
                        setStatus("");
                        setKind("");
                        setOverdue(false);
                      }}
                    >
                      Clear filters
                    </button>
                  )}
                </div>
              ))}
          </Card>
          {row && <RequestDetails key={row.id} row={row} manage={manage} refresh={refresh} />}
        </div>
        <div className="privacy-column privacy-tools">
          {manage && (
            <Card>
              <h2>Log a request</h2>
              <PrivacyForm
                submit="Create request"
                action={async (data) => {
                  const received = data.get("received_at");
                  const result = await privacyApi.create({
                    ...(received ? { received_at: new Date(String(received)).toISOString() } : {}),
                    kind: String(data.get("kind")),
                    subject_id: String(data.get("subject_id")),
                    summary: String(data.get("summary")),
                  });
                  setKind("");
                  setStatus("");
                  setOverdue(false);
                  setSelected(result.request.id);
                  await refresh();
                }}
              >
                <label>
                  Request kind<select name="kind">{choices(kinds)}</select>
                </label>
                <label>
                  Subject identifier
                  <input name="subject_id" maxLength={256} required autoComplete="off" />
                </label>
                <label>
                  Received at (optional, local time)
                  <input name="received_at" type="datetime-local" />
                </label>
                <label>
                  Summary
                  <textarea name="summary" maxLength={4000} />
                </label>
              </PrivacyForm>
            </Card>
          )}
          <Card>
            <h2>Response window</h2>
            {policy.isError && <p role="alert">{policy.error.message}</p>}
            {policy.data && (
              <>
                <p>
                  {policy.data.settings.rights_response_days} days. {policy.data.settings.basis}.
                </p>
                {manage && (
                  <PrivacyForm
                    submit="Save window"
                    action={async (data) => {
                      const result = await privacyApi.saveWindow(Number(data.get("days")));
                      client.setQueryData(["privacy-response-window"], result);
                    }}
                  >
                    <label>
                      Response days
                      <input
                        name="days"
                        type="number"
                        min={1}
                        max={365}
                        required
                        defaultValue={policy.data.settings.rights_response_days}
                      />
                    </label>
                  </PrivacyForm>
                )}
              </>
            )}
          </Card>
        </div>
      </div>
    </Page>
  );
}
