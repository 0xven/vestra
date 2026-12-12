import { actorCan } from "../../lib/permissions";
import { useQuery } from "@tanstack/react-query";
import { KeyRound, ShieldQuestion, Terminal, UsersRound } from "lucide-react";
import { adminQueryKeys, appQueryKeys, fetchSession, fetchSsoProviders } from "../../lib/appApi";
import type { SsoRoleMapping } from "../../lib/appApi";
import { Badge, Card, EmptyState, Page, PageHeader, SkeletonText } from "../../components/ui";
import { AdminRefusal } from "./AdminRefusal";

export function AdminSsoPage() {
  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const isAdmin = actorCan(session.data, "org_settings:manage");
  const providers = useQuery({ queryKey: adminQueryKeys.ssoProviders, queryFn: fetchSsoProviders });

  if (!session.isPending && !isAdmin) {
    return <AdminRefusal title="Single sign-on"/>;
  }

  return <Page className="admin-page ws-page">
    <PageHeader
      eyebrow="Administration"
      title="Single sign-on"
      description="Read-only. Provider secrets stay server-side and are never sent to the browser, so a provider is added or changed in config.yaml and the server is restarted, not from this page."
    />
    <Card className="admin-sso-note admin-note">
      <Terminal size={17}/>
      <span><strong>Adding or changing a provider</strong><small>See "Read-only Microsoft Entra configuration" and the SSO block in RUNBOOK.md, then restart the server.</small></span>
    </Card>
    {providers.isPending
      ? <Card><SkeletonText lines={4}/></Card>
      : providers.isError
      ? <Card className="policy-error ws-error" role="alert"><span><strong>Could not load single sign-on providers</strong><small>The API did not respond.</small></span></Card>
      : (providers.data?.providers.length ?? 0) === 0
      ? <Card><EmptyState icon={<ShieldQuestion size={26}/>} title="No SSO provider configured" copy="Everyone signs in with a password until a provider is added to config.yaml."/></Card>
      : <div className="admin-sso-grid">
          {providers.data!.providers.map(provider => <Card className="admin-sso-provider" key={provider.id}>
            <header><span className="admin-card-head__icon" aria-hidden="true"><KeyRound size={17}/></span><h3>{provider.label}</h3><Badge tone={provider.allow_signup ? "green" : "neutral"}>{provider.allow_signup ? "Allows signup" : "Existing accounts only"}</Badge></header>
            <dl className="detail-list">
              <div><dt>Provider id</dt><dd>{provider.id}</dd></div>
              <div><dt>Authorize endpoint</dt><dd className="break-all">{provider.authorize_endpoint}</dd></div>
              <div><dt>Token endpoint</dt><dd className="break-all">{provider.token_endpoint}</dd></div>
              <div><dt>Redirect URI</dt><dd className="break-all">{provider.redirect_uri}</dd></div>
            </dl>
            <RoleMappingSection providerId={provider.id} label={provider.label} mapping={provider.role_mapping}/>
          </Card>)}
        </div>}
  </Page>;
}

type MappedRoleEntry = NonNullable<SsoRoleMapping["default_role"]>;

/** How the provider's groups claim sets a Vestra role, exactly as the server
 * applies it at the next sign-in, with anything it skips called out. */
function RoleMappingSection({ providerId, label, mapping }: { providerId: string; label: string; mapping: SsoRoleMapping | null }) {
  const headingId = `sso-mapping-${providerId.replace(/[^A-Za-z0-9_-]/g, "-")}`;
  if (mapping === null) {
    return <section className="admin-sso-mapping" aria-labelledby={headingId}>
      <h4 id={headingId}><UsersRound size={15} aria-hidden="true"/>Role mapping</h4>
      <p className="admin-sso-mapping__empty">None. Roles for people who sign in with {label} are set by hand in Users.</p>
    </section>;
  }
  const skipped = mapping.rules.filter(rule => !rule.valid).length + (mapping.default_role && !mapping.default_role.valid ? 1 : 0);
  const notApplied = mapping.problems.length > 0;
  return <section className="admin-sso-mapping" aria-labelledby={headingId}>
    <h4 id={headingId}>
      <UsersRound size={15} aria-hidden="true"/>Role mapping
      {notApplied
        ? <Badge tone="red">Not applied</Badge>
        : skipped > 0
        ? <Badge tone="amber">{skipped} skipped</Badge>
        : <Badge tone="green">Applied at every sign-in</Badge>}
    </h4>
    {notApplied && <div className="admin-sso-mapping__problems" role="alert">
      <strong>This mapping is not applied, so sign-in leaves every role unchanged.</strong>
      <ul>{mapping.problems.map(problem => <li key={problem}>{problem}</li>)}</ul>
    </div>}
    <dl className="detail-list">
      <div><dt>Groups claim</dt><dd><code>{mapping.groups_claim}</code></dd></div>
      <div><dt>When no rule matches</dt><dd>{mapping.default_role === null
        ? "Role stays as it is"
        : <MappedRole entry={mapping.default_role}/>}</dd></div>
    </dl>
    {mapping.rules.length === 0
      ? <p className="admin-sso-mapping__empty">No rules.</p>
      : <table className="data-table admin-sso-mapping__rules">
          <caption>Rules for {label}. The first match wins, top to bottom.</caption>
          <thead><tr><th scope="col">#</th><th scope="col">Group</th><th scope="col">Role</th></tr></thead>
          <tbody>{mapping.rules.map((rule, index) => <tr key={index}>
            <td>{index + 1}</td>
            <td className="break-all">{rule.group ? <code>{rule.group}</code> : <span className="quiet-inline">No group</span>}</td>
            <td><MappedRole entry={rule}/></td>
          </tr>)}</tbody>
        </table>}
  </section>;
}

function MappedRole({ entry }: { entry: MappedRoleEntry }) {
  if (entry.valid) return <span>{entry.role_name}</span>;
  return <span className="admin-sso-mapping__skipped">
    <span>{entry.role || "No role"} <Badge tone="red">Skipped</Badge></span>
    <small>{entry.problem}. It grants nothing.</small>
  </span>;
}
