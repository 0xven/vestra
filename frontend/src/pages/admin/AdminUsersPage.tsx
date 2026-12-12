import { actorCan } from "../../lib/permissions";
import { PRODUCT_NAME } from "../../lib/brand";
import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CircleAlert, KeyRound, Plus, ShieldCheck, UserCog, UserRoundMinus, UserRoundX, Users } from "lucide-react";
import {
  adminQueryKeys, AppApiError, appQueryKeys, createAdminUser, fetchRoles, fetchSession, fetchUsers, roleQueryKeys,
  setAdminUserPassword, updateAdminUser,
} from "../../lib/appApi";
import type { AppUser } from "../../lib/appApi";
import {
  Avatar, Badge, Button, Card, DataTable, Drawer, EmptyState, KpiTile, Menu, Modal, Page, PageHeader,
  Pagination, SearchField, Skeleton, SkeletonText, usePaged, useToast,
} from "../../components/ui";
import type { DataColumn } from "../../components/ui";
import { AdminRefusal } from "./AdminRefusal";

// Built-in roles keep their colors; a custom role reads as neutral.
const ROLE_TONE: Record<string, "purple" | "blue" | "green" | "neutral"> = {
  admin: "purple", owner: "blue", approver: "green", employee: "neutral", auditor: "neutral",
};
const toneFor = (role: string) => ROLE_TONE[role] ?? "neutral";

export function AdminUsersPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [settingPassword, setSettingPassword] = useState(false);
  const [draft, setDraft] = useState({ name: "", email: "", title: "", role: "employee" });
  const [passwordDraft, setPasswordDraft] = useState("");
  const [confirmDeactivate, setConfirmDeactivate] = useState<AppUser | null>(null);

  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const isAdmin = actorCan(session.data, "users:manage");
  const users = useQuery({ queryKey: adminQueryKeys.users, queryFn: fetchUsers });
  const roles = useQuery({ queryKey: roleQueryKeys.roles, queryFn: fetchRoles, enabled: isAdmin });
  const roleOptions = roles.data?.roles ?? [];
  const roleName = (key: string) => roleOptions.find(role => role.key === key)?.name ?? key;
  // The current role always appears, even before the list loads or if it is gone.
  const optionsFor = (current: string) => roleOptions.some(role => role.key === current)
    ? roleOptions
    : [{ key: current, name: current, can: { assign: { allowed: true, reason: "" } } }, ...roleOptions];

  const rows = users.data?.users ?? [];
  const selected = rows.find(user => user.id === selectedId) ?? null;

  const refresh = () => void queryClient.invalidateQueries({ queryKey: adminQueryKeys.users });
  const failed = (error: unknown) => toast.push({
    title: "Action refused",
    body: error instanceof AppApiError ? error.message : "The action could not be completed",
    tone: "error",
  });

  const create = useMutation({
    mutationFn: () => createAdminUser(draft),
    onSuccess: result => {
      refresh();
      setCreating(false);
      setDraft({ name: "", email: "", title: "", role: "employee" });
      setSelectedId(result.user.id);
      toast.push({ title: `${result.user.name} added`, tone: "success" });
    },
    onError: failed,
  });

  const patch = useMutation({
    mutationFn: (input: { id: string; patch: Record<string, unknown>; label: string }) =>
      updateAdminUser(input.id, input.patch),
    onSuccess: (_result, input) => { refresh(); setConfirmDeactivate(null); toast.push({ title: input.label, tone: "success" }); },
    onError: failed,
  });

  const setPassword = useMutation({
    mutationFn: () => setAdminUserPassword(selected!.id, passwordDraft),
    onSuccess: () => {
      setSettingPassword(false);
      setPasswordDraft("");
      toast.push({ title: "Password set", body: `${selected?.name} can now sign in with the new password.`, tone: "success" });
    },
    onError: failed,
  });

  const visible = useMemo(
    () => rows.filter(user => `${user.name} ${user.email} ${user.role}`.toLowerCase().includes(query.toLowerCase())),
    [rows, query],
  );
  const paged = usePaged(visible, 12, query);

  const columns: Array<DataColumn<AppUser>> = [
    {
      id: "name",
      header: "User",
      width: "32%",
      sortValue: user => user.name,
      cell: user => <div className="request-identity">
        <Avatar name={user.name}/>
        <span><strong>{user.name}</strong><small>{user.title || user.email}</small></span>
      </div>,
    },
    { id: "email", header: "Email", sortValue: user => user.email, cell: user => user.email, hideBelow: "sm" },
    {
      id: "role",
      header: "Role",
      nowrap: true,
      sortValue: user => user.role,
      cell: user => <Badge tone={toneFor(user.role)}>{roleName(user.role)}</Badge>,
    },
    {
      id: "status",
      header: "Status",
      nowrap: true,
      sortValue: user => user.active,
      cell: user => <Badge tone={user.active ? "green" : "neutral"}>{user.active ? "Active" : "Inactive"}</Badge>,
    },
    {
      id: "origin",
      header: "Origin",
      nowrap: true,
      cell: user => user.origin === "sample" ? <Badge tone="amber">Sample</Badge> : <span className="quiet-inline">Real</span>,
      hideBelow: "md",
    },
    {
      id: "actions",
      header: <span className="visually-hidden">Actions</span>,
      align: "end",
      width: "52px",
      cell: user => <Menu label={`Actions for ${user.name}`} actions={[
        { id: "open", label: "Open record", icon: <UserCog size={15}/>, onSelect: () => setSelectedId(user.id) },
        { id: "password", label: "Set password", icon: <KeyRound size={15}/>, onSelect: () => { setSelectedId(user.id); setSettingPassword(true); } },
        { id: "toggle", label: user.active ? "Deactivate" : "Activate", icon: <UserRoundX size={15}/>, tone: user.active ? "danger" : "default",
          onSelect: () => user.active
            ? setConfirmDeactivate(user)
            : patch.mutate({ id: user.id, patch: { active: true }, label: "User activated" }) },
      ]}/>,
    },
  ];

  const counts = useMemo(() => ({
    active: rows.filter(user => user.active).length,
    admins: rows.filter(user => user.role === "admin" && user.active).length,
    inactive: rows.filter(user => !user.active).length,
  }), [rows]);

  const kpi = (value: number) => users.isPending ? <Skeleton width={48} height={26}/> : users.isError ? "–" : value;

  if (!session.isPending && !isAdmin) {
    return <AdminRefusal title="Users"/>;
  }

  return <Page className="admin-page ws-page">
    <PageHeader
      eyebrow="Administration"
      title="Users"
      description="Create accounts, assign a built-in or custom role, and set a password when someone cannot use single sign-on."
      actions={<Button variant="primary" onClick={() => setCreating(true)}><Plus size={16}/> Add user</Button>}
    />

    {users.isError && <Card className="policy-error ws-error" role="alert">
      <CircleAlert size={18}/>
      <span><strong>Could not load users</strong><small>{users.error instanceof AppApiError ? users.error.message : "The API did not respond."}</small></span>
      <Button size="sm" loading={users.isFetching} onClick={() => users.refetch()}>Retry</Button>
    </Card>}

    <div className="kpi-grid kpi-grid--3">
      <KpiTile feature label="Active users" value={kpi(counts.active)} icon={<Users size={15}/>} hint={users.isError ? "Unavailable" : `${rows.length} accounts in total`} tone={users.isError ? "neutral" : "green"}/>
      <KpiTile label="Active admins" value={kpi(counts.admins)} icon={<ShieldCheck size={15}/>} hint="At least one is required" tone={users.isError ? "neutral" : counts.admins > 1 ? "green" : "amber"}/>
      <KpiTile label="Inactive accounts" value={kpi(counts.inactive)} icon={<UserRoundMinus size={15}/>} hint="Cannot sign in until activated" tone="neutral"/>
    </div>

    <Card className="table-card">
      <div className="table-toolbar">
        <SearchField value={query} onChange={setQuery} placeholder="Search users"/>
      </div>
      {users.isPending
        ? <div className="policy-loading"><SkeletonText lines={7}/></div>
        : users.isError ? null : <DataTable
            caption="Users"
            columns={columns}
            rows={paged.pageItems}
            rowKey={user => user.id}
            onRowClick={user => setSelectedId(user.id)}
            defaultSort={{ columnId: "name", direction: "asc" }}
            empty={<EmptyState icon={<Users size={26}/>} title="No users match" copy="Clear the search to see everyone."/>}
            footer={<Pagination page={paged.page} totalPages={paged.totalPages} from={paged.from} to={paged.to} total={paged.total} unit="users" onPageChange={paged.setPage}/>}
          />}
    </Card>

    <Drawer open={Boolean(selected) && !settingPassword} onClose={() => setSelectedId(null)} title={selected?.name ?? "User"} width={520}>
      {selected && <div className="person-detail ws-detail admin-user-detail">
        <div className="drawer-meta">
          <Badge tone={toneFor(selected.role)}>{roleName(selected.role)}</Badge>
          <Badge tone={selected.active ? "green" : "neutral"}>{selected.active ? "Active" : "Inactive"}</Badge>
          {selected.origin === "sample" && <Badge tone="amber">Sample record</Badge>}
          <span>{selected.email}</span>
        </div>

        <section className="ws-section">
        <h3>Access</h3>
        <label className="control-field">Role
          <select value={selected.role}
            onChange={event => patch.mutate({ id: selected.id, patch: { role: event.target.value }, label: "Role updated" })}>
            {optionsFor(selected.role).map(role => <option key={role.key} value={role.key} disabled={!role.can.assign.allowed}>{role.name}</option>)}
          </select>
          <small className="ws-field-hint">Applies immediately. A change that would leave no active admin is refused. Manage roles under Administration, Roles.</small>
        </label>

        <label className="control-field">Title
          <input defaultValue={selected.title} key={selected.id}
            onBlur={event => {
              if (event.target.value !== selected.title) {
                patch.mutate({ id: selected.id, patch: { title: event.target.value }, label: "Title updated" });
              }
            }}/>
          <small className="ws-field-hint">Saved when you leave the field.</small>
        </label>
        </section>

        <section className="ws-section">
        <h3>Sign-in</h3>
        <p>{selected.active ? "This account can sign in." : "This account is inactive and cannot sign in."}</p>
        <div className="person-lifecycle-actions">
          <Button size="sm" onClick={() => setSettingPassword(true)}><KeyRound size={15}/> Set password</Button>
          <Button size="sm" variant={selected.active ? "danger" : "default"}
            loading={patch.isPending && patch.variables?.id === selected.id && "active" in patch.variables.patch}
            onClick={() => selected.active
              ? setConfirmDeactivate(selected)
              : patch.mutate({ id: selected.id, patch: { active: true }, label: "User activated" })}>
            {selected.active ? "Deactivate" : "Activate"}
          </Button>
        </div>
        </section>
      </div>}
    </Drawer>

    <Modal
      open={creating}
      onClose={() => setCreating(false)}
      title="Add user"
      description="The new account has no password until one is set. It signs in with single sign-on once linked, or with a password you set here."
      footer={<>
        <Button onClick={() => setCreating(false)}>Cancel</Button>
        <Button variant="primary" disabled={!draft.name.trim() || !draft.email.includes("@")} loading={create.isPending}
          onClick={() => create.mutate()}>Add user</Button>
      </>}
    >
      <div className="form-grid ws-form">
        <label>Full name<input value={draft.name} onChange={event => setDraft({ ...draft, name: event.target.value })} placeholder="e.g. Noor Haddad"/></label>
        <label>Work email<input value={draft.email} onChange={event => setDraft({ ...draft, email: event.target.value })} placeholder="name@company.com"/></label>
        <label>Job title<input value={draft.title} onChange={event => setDraft({ ...draft, title: event.target.value })} placeholder="e.g. Platform Engineer"/></label>
        <label>Role
          <select value={draft.role} onChange={event => setDraft({ ...draft, role: event.target.value })}>
            {optionsFor(draft.role).map(role => <option key={role.key} value={role.key} disabled={!role.can.assign.allowed}>{role.name}</option>)}
          </select>
        </label>
      </div>
    </Modal>

    <Modal
      open={Boolean(confirmDeactivate)}
      onClose={() => setConfirmDeactivate(null)}
      title={`Deactivate ${confirmDeactivate?.name ?? "this user"}?`}
      description={`${confirmDeactivate?.name ?? "This person"}'s sessions end now and they can no longer sign in. You can activate the account again later.`}
      footer={<>
        <Button onClick={() => setConfirmDeactivate(null)}>Cancel</Button>
        <Button variant="danger" loading={patch.isPending}
          onClick={() => confirmDeactivate && patch.mutate({ id: confirmDeactivate.id, patch: { active: false }, label: "User deactivated" })}>
          Deactivate
        </Button>
      </>}
    ><p>Records they own are kept. Only their access to {PRODUCT_NAME} stops.</p></Modal>

    <Modal
      open={settingPassword}
      onClose={() => { setSettingPassword(false); setPasswordDraft(""); }}
      title={`Set a password for ${selected?.name ?? "this user"}`}
      description="At least 8 characters. This does not affect single sign-on."
      footer={<>
        <Button onClick={() => { setSettingPassword(false); setPasswordDraft(""); }}>Cancel</Button>
        <Button variant="primary" disabled={passwordDraft.length < 8} loading={setPassword.isPending} onClick={() => setPassword.mutate()}>
          Set password
        </Button>
      </>}
    >
      <div className="form-grid ws-form">
        <label className="span-2">New password<input type="password" autoComplete="new-password" value={passwordDraft} onChange={event => setPasswordDraft(event.target.value)} placeholder="At least 8 characters"/></label>
        <p className={`ws-requirement span-2${passwordDraft.length >= 8 ? " is-met" : ""}`}>
          {passwordDraft.length >= 8 ? "Long enough" : `${Math.max(0, 8 - passwordDraft.length)} more character${8 - passwordDraft.length === 1 ? "" : "s"} needed`}
        </p>
      </div>
    </Modal>
  </Page>;
}
