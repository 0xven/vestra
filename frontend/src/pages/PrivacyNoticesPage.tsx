import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Button, Card, Page, PageHeader } from "../components/ui";
import { FileText } from "lucide-react";
import { PrivacyNav } from "../components/PrivacyNav";
import { PrivacyForm } from "../components/PrivacyForm";
import { appQueryKeys, fetchSession } from "../lib/appApi";
import { actorCan } from "../lib/permissions";
import { noticeApi } from "../lib/privacyApi";
import "../styles/pages/privacy-operations.css";

export function PrivacyNoticesPage() {
  const client = useQueryClient();
  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const manage = actorCan(session.data, "privacy_rights:manage");
  const [selected, select] = useState<number>();
  const [ref, setRef] = useState("");
  const notices = useQuery({ queryKey: ["privacy-notices"], queryFn: noticeApi.list });
  const detail = useQuery({
    queryKey: ["privacy-notices", selected],
    queryFn: () => noticeApi.detail(selected!),
    enabled: selected !== undefined,
  });
  const result = useQuery({
    queryKey: ["privacy-consent", ref],
    queryFn: () => noticeApi.lookup(ref),
    enabled: Boolean(ref),
  });
  const record = detail.data?.notice;
  const refresh = () => client.invalidateQueries({ queryKey: ["privacy-notices"] });
  return (
    <Page className="privacy-operations">
      <PageHeader
        title="Privacy notices and consent"
        description="Publish notice versions and review the consent recorded against them."
      />
      <PrivacyNav />
      <div className="privacy-workspace">
        <div className="privacy-column">
          <Card>
            <h2>Notice library</h2>
            {notices.isPending && <p role="status">Loading notices…</p>}
            {notices.isError && <p role="alert">{notices.error.message}</p>}
            {notices.data?.notices.length === 0 && <p>No notices created.</p>}
            <ul className="privacy-library">
              {notices.data?.notices.map((n) => (
                <li key={n.id}>
                  <button aria-pressed={selected === n.id} onClick={() => select(n.id)}>
                    <FileText size={20} aria-hidden="true" />
                    <strong>{n.title}</strong>
                    <small>
                      {n.version_count} {n.version_count === 1 ? "version" : "versions"}
                    </small>
                  </button>
                </li>
              ))}
            </ul>
            {manage && (
              <details>
                <summary>Create notice</summary>
                <PrivacyForm
                  submit="Create notice"
                  action={async (data) => {
                    const saved = await noticeApi.create(
                      String(data.get("title")),
                      String(data.get("description")),
                    );
                    select(saved.notice.id);
                    await refresh();
                  }}
                >
                  <label>
                    Notice title
                    <input name="title" maxLength={200} required />
                  </label>
                  <label>
                    Description
                    <textarea name="description" maxLength={2000} />
                  </label>
                </PrivacyForm>
              </details>
            )}
          </Card>
          {detail.isError && <p role="alert">{detail.error.message}</p>}
          {record && (
            <Card key={record.id}>
              <h2>{record.title}</h2>
              <p>{record.description}</p>
              {record.versions.map((v) => (
                <details key={v.version}>
                  <summary>
                    Version {v.version} · {v.language_code}
                  </summary>
                  <p>
                    {v.created_by_name || v.created_by} · {new Date(v.created_at).toLocaleString()}
                  </p>
                  <p>
                    SHA-256 <code>{v.body_sha256}</code>
                  </p>
                  <p className="notice-text">{v.body}</p>
                </details>
              ))}
              {manage && (
                <details>
                  <summary>New version</summary>
                  <PrivacyForm
                    submit="Publish version"
                    action={async (data) => {
                      await noticeApi.publish(record.id, String(data.get("language")), String(data.get("body")));
                      await refresh();
                    }}
                  >
                    <label>
                      Language code
                      <input name="language" defaultValue="en" required />
                    </label>
                    <label>
                      Notice text
                      <textarea name="body" required maxLength={100000} />
                    </label>
                  </PrivacyForm>
                </details>
              )}
              {manage && record.versions.length > 0 && (
                <details>
                  <summary>Record consent event</summary>
                  <PrivacyForm
                    submit="Record event"
                    action={async (data) => {
                      const saved = await noticeApi.record({
                        notice_id: record.id,
                        notice_version: Number(data.get("version")),
                        subject_id: String(data.get("subject_id")),
                        kind: String(data.get("kind")),
                        purpose: String(data.get("purpose")),
                        consent_manager_id: String(data.get("manager")),
                      });
                      client.setQueryData(["privacy-consent", saved.consent.principal_ref], saved);
                      setRef(saved.consent.principal_ref);
                    }}
                  >
                    <label>
                      Notice version
                      <select name="version">
                        {record.versions.map((v) => (
                          <option value={v.version} key={v.version}>
                            {v.version} · {v.language_code}
                          </option>
                        ))}
                      </select>
                    </label>
                    <label>
                      Subject identifier
                      <input name="subject_id" maxLength={256} required autoComplete="off" />
                    </label>
                    <label>
                      Consent event
                      <select name="kind">
                        <option>granted</option>
                        <option>withdrawn</option>
                      </select>
                    </label>
                    <label>
                      Purpose
                      <input name="purpose" maxLength={500} />
                    </label>
                    <label>
                      Consent manager ID (optional)
                      <input name="manager" maxLength={200} />
                    </label>
                  </PrivacyForm>
                </details>
              )}
            </Card>
          )}
        </div>
        <div className="privacy-column privacy-tools">
          <Card>
            <h2>Consent lookup</h2>
            <form
              onSubmit={(e) => {
                e.preventDefault();
                const next = String(new FormData(e.currentTarget).get("ref")).toLowerCase();
                if (next === ref) void result.refetch();
                else setRef(next);
              }}
            >
              <label>
                Principal reference
                <input name="ref" required pattern="[a-fA-F0-9]{64}" maxLength={64} autoComplete="off" />
              </label>
              <Button type="submit">Look up consent</Button>
            </form>
            {result.isFetching && <p role="status">Looking up consent…</p>}
            {result.isError && <p role="alert">{result.error.message}</p>}
            {result.data && (
              <>
                <p>
                  Principal <code>{result.data.consent.principal_ref}</code>
                </p>
                <h3>Current consent</h3>
                {!result.data.consent.notices.length && <p>No consent events recorded.</p>}
                <ul>
                  {result.data.consent.notices.map((n) => (
                    <li key={n.notice_id}>
                      {n.notice_title} · version {n.notice_version} · {n.state} · {n.purpose}
                    </li>
                  ))}
                </ul>
                <h3>Event history</h3>
                <ol className="privacy-history">
                  {result.data.consent.history.map((e) => (
                    <li key={e.id}>
                      {new Date(e.recorded_at).toLocaleString()} ·{" "}
                      {notices.data?.notices.find((n) => n.id === e.notice_id)?.title ?? e.notice_id} · version{" "}
                      {e.notice_version} · {e.kind} · {e.purpose}
                    </li>
                  ))}
                </ol>
              </>
            )}
          </Card>
        </div>
      </div>
    </Page>
  );
}
