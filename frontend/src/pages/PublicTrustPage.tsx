import { useEffect } from "react";
import { useParams, useSearchParams } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { CircleAlert, Clock, Download, FileCheck2, Globe2, KeyRound, ShieldCheck } from "lucide-react";
import { AppApiError, fetchPublicTrustPage, trustQueryKeys } from "../lib/appApi";
import { PRODUCT_NAME } from "../lib/brand";
import {
  redeemTrustShareToken,
  trustAccessQueryKeys,
  trustShareFileDownloadUrl,
} from "../lib/trustAccessApi";
import { Badge, Button, Card, EmptyState, Skeleton, SkeletonText } from "../components/ui";
import { hasPublishedItems, TrustHero, TrustSections } from "../components/TrustPublicContent";

function longDate(value: string | null) {
  if (!value) return null;
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime())
    ? null
    : parsed.toLocaleDateString(undefined, { year: "numeric", month: "long", day: "numeric" });
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

/**
 * The Trust Center a customer opens at `/trust/:slug`, with no account.
 *
 * Rendered outside the console shell for everyone, signed in or not, so an
 * admin who opens the link sees exactly what a customer sees. It reads one
 * unauthenticated route by default, plus optional share-token redemption when
 * `?share=<token>` is supplied. The server answers every miss (unknown address,
 * unpublished page, malformed address) with the same 404, and this page shows
 * the same not-found state for all of them.
 */
export function PublicTrustPage() {
  const { slug = "" } = useParams();
  const [searchParams] = useSearchParams();
  const shareToken = (searchParams.get("share") ?? "").trim();

  const page = useQuery({
    queryKey: trustQueryKeys.publicTrust(slug),
    queryFn: () => fetchPublicTrustPage(slug),
    enabled: slug !== "",
    retry: (failures, error) => !(error instanceof AppApiError && error.status === 404) && failures < 2,
  });
  const missing = slug === "" || (page.error instanceof AppApiError && page.error.status === 404);
  // A refetch that fails keeps the last data in the cache; never show it beside an error.
  const published = missing || page.isError ? null : page.data?.page ?? null;
  const company = published?.company_name.trim() ?? "";

  const shareQuery = useQuery({
    queryKey: trustAccessQueryKeys.shareRedemption(slug, shareToken),
    queryFn: () => redeemTrustShareToken(slug, shareToken),
    enabled: Boolean(slug && shareToken && published),
    retry: false,
  });

  useEffect(() => {
    const previous = document.title;
    document.title = company ? `${company} Trust Center` : "Trust Center";
    return () => { document.title = previous; };
  }, [company]);

  const share = shareQuery.data ?? null;

  return <div className="public-trust trust-page tr-page">
    <main className="public-trust__main" aria-busy={page.isLoading || undefined}>
      {published && shareToken && (
        shareQuery.isLoading
          ? <Card style={{ padding: "20px 24px", borderRadius: "var(--radius-xl)", boxShadow: "var(--shadow-xs)" }} role="status" aria-label="Verifying document share link">
            <SkeletonText lines={3}/>
          </Card>
          : shareQuery.isError
            ? <Card
              role="alert"
              style={{
                display: "flex",
                alignItems: "flex-start",
                gap: 14,
                padding: "18px 22px",
                borderRadius: "var(--radius-xl)",
                borderColor: "color-mix(in srgb, var(--red) 35%, var(--line))",
                background: "var(--red-soft)",
              }}
            >
              <CircleAlert size={20} style={{ color: "var(--red-ink)", flex: "none", marginTop: 2 }} aria-hidden="true"/>
              <div style={{ display: "grid", gap: 4 }}>
                <strong style={{ color: "var(--red-ink)", fontSize: "var(--text-base)" }}>
                  Document share link unavailable
                </strong>
                <p style={{ margin: 0, color: "var(--ink-2)", fontSize: "var(--text-sm)", lineHeight: 1.55 }}>
                  {shareQuery.error instanceof AppApiError
                    ? shareQuery.error.message
                    : "This share link is invalid, expired, or has been revoked."}
                </p>
                <small style={{ color: "var(--muted)", fontSize: "var(--text-xs)" }}>
                  You can submit a new document access request below or contact the security team for an updated link.
                </small>
              </div>
            </Card>
            : share && <Card
              aria-label="Approved Document Access"
              style={{
                display: "grid",
                gap: 16,
                padding: "22px 24px",
                borderRadius: "var(--radius-xl)",
                boxShadow: "var(--shadow-mid)",
                borderColor: "color-mix(in srgb, var(--accent) 32%, var(--line))",
              }}
            >
              <div style={{ display: "flex", alignItems: "flex-start", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
                <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                  <span
                    aria-hidden="true"
                    style={{
                      display: "inline-grid",
                      placeItems: "center",
                      width: 34,
                      height: 34,
                      borderRadius: "var(--radius-md)",
                      background: "var(--accent-soft)",
                      color: "var(--accent-dark)",
                      flex: "none",
                    }}
                  >
                    <KeyRound size={17}/>
                  </span>
                  <div>
                    <h2 style={{ margin: 0, fontSize: "var(--text-lg)", fontWeight: 700, letterSpacing: "-0.02em" }}>
                      Approved Document Access
                    </h2>
                    <small style={{ color: "var(--muted)", fontSize: "var(--text-xs)" }}>
                      SHA-256 verified downloads issued for {share.company_name || company || "this Trust Center"}
                    </small>
                  </div>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                  <Badge tone="neutral">
                    <Clock size={12} aria-hidden="true"/> Expires {longDate(share.expires_at) ?? share.expires_at}
                  </Badge>
                  <Badge tone={share.remaining_downloads > 0 ? "green" : "amber"}>
                    {share.remaining_downloads} of {share.max_downloads} downloads remaining
                  </Badge>
                </div>
              </div>

              {share.documents.length === 0
                ? <p className="quiet-line" style={{ margin: 0 }}>
                  None of the documents approved on this link are currently published on the Trust Center.
                </p>
                : <div style={{ display: "grid", gap: 12 }}>
                  {share.documents.map(doc => <div
                    key={doc.id}
                    style={{
                      display: "grid",
                      gap: 10,
                      padding: "14px 16px",
                      border: "1px solid var(--line)",
                      borderRadius: "var(--radius-md)",
                      background: "var(--subtle)",
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0 }}>
                        <FileCheck2 size={16} style={{ color: "var(--accent-dark)", flex: "none" }} aria-hidden="true"/>
                        <strong style={{ fontSize: "var(--text-sm)", color: "var(--ink)" }}>{doc.title}</strong>
                      </div>
                      <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                        {doc.category && <Badge tone="neutral">{doc.category}</Badge>}
                        {doc.expires_at && <Badge tone="neutral">Valid until {longDate(doc.expires_at) ?? doc.expires_at}</Badge>}
                      </div>
                    </div>
                    {doc.description && <p style={{ margin: 0, color: "var(--ink-2)", fontSize: "var(--text-xs)", lineHeight: 1.55 }}>
                      {doc.description}
                    </p>}
                    {doc.files.length === 0
                      ? <small style={{ color: "var(--muted)", fontSize: "var(--text-xs)" }}>
                        No downloadable files are currently attached to this document.
                      </small>
                      : <div style={{ display: "grid", gap: 6 }}>
                        {doc.files.map(file => <div
                          key={file.file_id}
                          style={{
                            display: "flex",
                            alignItems: "center",
                            justifyContent: "space-between",
                            gap: 12,
                            flexWrap: "wrap",
                            padding: "10px 12px",
                            border: "1px solid var(--line)",
                            borderRadius: "var(--radius-sm)",
                            background: "var(--surface)",
                          }}
                        >
                          <div style={{ display: "grid", gap: 2, minWidth: 0 }}>
                            <strong style={{ fontSize: "var(--text-sm)", color: "var(--ink)", wordBreak: "break-word" }}>
                              {file.filename}
                            </strong>
                            <small style={{ color: "var(--muted)", fontSize: "var(--text-xs)" }}>
                              {formatBytes(file.size_bytes)} · SHA-256: <code title={file.sha256}>{file.sha256.slice(0, 12)}...</code>
                            </small>
                          </div>
                          {share.remaining_downloads > 0
                            ? <a
                              className="button button--primary button--sm"
                              href={trustShareFileDownloadUrl(slug, shareToken, file.file_id)}
                              download={file.filename}
                              onClick={() => { window.setTimeout(() => void shareQuery.refetch(), 900); }}
                            >
                              <Download size={14} aria-hidden="true"/> Download
                            </a>
                            : <Badge tone="amber">Download limit reached</Badge>}
                        </div>)}
                      </div>}
                  </div>)}
                </div>}
            </Card>
      )}

      {missing
        ? <Card className="public-trust__missing">
          <span className="public-trust__missing-icon" aria-hidden="true"><Globe2 size={22}/></span>
          <h1>This Trust Center is not available</h1>
          <p>
            The address may be mistyped, or the page is not published right now. Ask your contact at the
            company for a current link.
          </p>
        </Card>
        : page.isError
          ? <Card className="public-trust__missing" role="alert">
            <span className="public-trust__missing-icon is-error" aria-hidden="true"><CircleAlert size={22}/></span>
            <h1>Could not load this Trust Center</h1>
            <p>{page.error instanceof AppApiError ? page.error.message : "The page did not respond."}</p>
            <Button loading={page.isFetching} onClick={() => page.refetch()}>Try again</Button>
          </Card>
          : !published
            ? <div className="public-trust__sheet public-trust__loading" role="status" aria-label="Loading Trust Center">
              <div className="public-trust__loading-hero"><Skeleton width="30%" height={14}/><Skeleton width="65%" height={34}/><Skeleton width="80%"/></div>
              <div className="trust-content"><SkeletonText lines={6}/></div>
            </div>
            : <article className="public-trust__sheet">
              <TrustHero brand={company || "Trust Center"} page={published} linkContact/>
              {hasPublishedItems(published)
                ? <TrustSections page={published} slug={slug} interactive/>
                : <EmptyState icon={<ShieldCheck size={22}/>} title="Nothing is listed right now"
                  copy="Check back later for compliance programs, documents, and answers to common questions."/>}
            </article>}
      {published && longDate(published.published_at) && <p className="public-trust__meta">
        Last published {longDate(published.published_at)}. Every item is read from the live compliance record on
        each visit, and anything that stops holding up is removed automatically.
      </p>}
    </main>
    <footer className="public-trust__footer">
      <ShieldCheck size={14} aria-hidden="true"/> Powered by {PRODUCT_NAME}
    </footer>
  </div>;
}
