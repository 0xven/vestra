import { useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Copy, KeySquare, Plus, ShieldCheck, Trash2, UsersRound } from "lucide-react";
import {
  AppApiError, adminQueryKeys, appQueryKeys, createRole, deleteRole, duplicateRole, fetchPermissionCatalog,
  fetchRoles, fetchSession, roleQueryKeys, updateRole,
} from "../../lib/appApi";
import type { PermissionResource, RoleRecord } from "../../lib/appApi";
import { actorCan } from "../../lib/permissions";
import {
  Badge, Button, Card, DataTable, Drawer, EmptyState, KpiTile, Modal, Page, PageHeader, SkeletonText, useToast,
} from "../../components/ui";
import type { DataColumn } from "../../components/ui";
import { AdminRefusal } from "./AdminRefusal";

/**
 * Roles (KLR-080 phase 4): the five built-in roles, read-only, and the org's
 * own roles built from the permission catalog. The server enforces every rule
 * shown here, including that nobody can grant a permission they do not hold.
 */
export function AdminRolesPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const mayManage = actorCan(session.data, "roles:manage");
  const held = useMemo(() => new Set(session.data?.actor.permissions ?? []), [session.data]);
  const roles = useQuery({ queryKey: roleQueryKeys.roles, queryFn: fetchRoles, enabled: mayManage });
  const catalog = useQuery({ queryKey: roleQueryKeys.catalog, queryFn: fetchPermissionCatalog, enabled: mayManage });

  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [draft, setDraft] = useState({ name: "", description: "", from: "" });
  const rows = roles.data?.roles ?? [];
  const selected = rows.find(role => role.key === selectedKey) ?? null;

  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: roleQueryKeys.roles });
    void queryClient.invalidateQueries({ queryKey: adminQueryKeys.users });
    void queryClient.invalidateQueries({ queryKey: appQueryKeys.session });
  };
  const failed = (error: unknown) => toast.push({
    title: "Action refused",
    body: error instanceof AppApiError ? error.message : "The action could not be completed",
    tone: "error",
  });

  const create = useMutation({
    mutationFn: () => {
      const source = rows.find(role => role.key === draft.from);
      return createRole({ name: draft.name, description: draft.description, permissions: source?.permissions ?? [] });
    },
    onSuccess: result => {
      refresh();
      setCreating(false);
      setDraft({ name: "", description: "", from: "" });
      setSelectedKey(result.role.key);
      toast.push({ title: `${result.role.name} created`, body: "Choose its permissions, then save.", tone: "success" });
    },
    onError: failed,
  });
  const duplicate = useMutation({
    mutationFn: (key: string) => duplicateRole(key),
    onSuccess: result => { refresh(); setSelectedKey(result.role.key); toast.push({ title: `${result.role.name} created`, tone: "success" }); },
    onError: failed,
  });
  const save = useMutation({
    mutationFn: (input: { key: string; name: string; description: string; permissions: string[] }) =>
      updateRole(input.key, { name: input.name, description: input.description, permissions: input.permissions }),
    onSuccess: result => { refresh(); toast.push({ title: `${result.role.name} saved`, body: "Applies on each holder's next request.", tone: "success" }); },
    onError: failed,
  });
  const remove = useMutation({
    mutationFn: (key: string) => deleteRole(key),
    onSuccess: () => { refresh(); setSelectedKey(null); toast.push({ title: "Role deleted", tone: "success" }); },
    onError: failed,
  });

  const counts = useMemo(() => {
    const customRoles = rows.filter(role => !role.is_system);
    return { custom: customRoles.length, onCustom: customRoles.reduce((sum, role) => sum + role.member_count, 0) };
  }, [rows]);

  const columns: Array<DataColumn<RoleRecord>> = [
    {
      id: "name", header: "Role", width: "44%", sortValue: role => role.name,
      cell: role => <span className="request-identity"><span><strong>{role.name}</strong><small>{role.description || role.key}</small></span></span>,
    },
    {
      id: "type", header: "Type", nowrap: true, sortValue: role => (role.is_system ? 0 : 1),
      cell: role => <Badge tone={role.is_system ? "neutral" : "blue"}>{role.is_system ? "Built-in" : "Custom"}</Badge>,
    },
    { id: "members", header: "People", nowrap: true, align: "end", sortValue: role => role.member_count, cell: role => role.member_count },
    {
      id: "permissions", header: "Permissions", nowrap: true, align: "end", hideBelow: "sm",
      sortValue: role => role.permissions.length, cell: role => role.permissions.length,
    },
  ];

  if (!session.isPending && !mayManage) {
    return <AdminRefusal title="Roles"/>;
  }

  return <Page className="admin-page ws-page">
    <PageHeader
      eyebrow="Administration"
      title="Roles"
      description="Five built-in roles, plus roles you build from the permission catalog. A change applies on each holder's next request, and nobody can grant a permission they do not hold."
      actions={<Button variant="primary" onClick={() => setCreating(true)}><Plus size={16}/> New role</Button>}
    />

    <div className="kpi-grid kpi-grid--3">
      <KpiTile feature label="Custom roles" value={counts.custom} icon={<KeySquare size={15}/>} hint="Defined by this organization" tone="neutral"/>
      <KpiTile label="People on custom roles" value={counts.onCustom} icon={<UsersRound size={15}/>} hint="Everyone else holds a built-in role" tone="neutral"/>
      <KpiTile label="Built-in roles" value={rows.filter(role => role.is_system).length} icon={<ShieldCheck size={15}/>} hint="Read-only. Duplicate one to tailor it." tone="neutral"/>
    </div>

    <Card className="table-card">
      {roles.isPending
        ? <div className="policy-loading"><SkeletonText lines={6}/></div>
        : roles.isError
          ? <div className="policy-error ws-error" role="alert">
            <span>The roles could not be loaded.</span>
            <Button size="sm" loading={roles.isFetching} onClick={() => roles.refetch()}>Retry</Button>
          </div>
          : <DataTable
              caption="Roles"
              columns={columns}
              rows={rows}
              rowKey={role => role.key}
              onRowClick={role => setSelectedKey(role.key)}
              empty={<EmptyState icon={<KeySquare size={26}/>} title="No roles" copy="The built-in roles should always appear here."/>}
            />}
    </Card>

    <Drawer open={Boolean(selected)} onClose={() => setSelectedKey(null)} title={selected?.name ?? "Role"} width={640}>
      {selected && <RoleDetail
        key={selected.key + (selected.updated_at ?? "")}
        role={selected}
        resources={catalog.data?.resources ?? []}
        held={held}
        saving={save.isPending}
        deleting={remove.isPending}
        duplicating={duplicate.isPending}
        onSave={input => save.mutate({ key: selected.key, ...input })}
        onDelete={() => remove.mutate(selected.key)}
        onDuplicate={() => duplicate.mutate(selected.key)}
      />}
    </Drawer>

    <Modal
      open={creating}
      onClose={() => setCreating(false)}
      title="New role"
      description="Start blank or from an existing role's permissions. You can change the permissions after it is created."
      footer={<>
        <Button onClick={() => setCreating(false)}>Cancel</Button>
        <Button variant="primary" disabled={!draft.name.trim()} loading={create.isPending} onClick={() => create.mutate()}>Create role</Button>
      </>}
    >
      <div className="form-grid ws-form">
        <label className="span-2">Name<input value={draft.name} maxLength={60} onChange={event => setDraft({ ...draft, name: event.target.value })} placeholder="e.g. Vendor manager"/></label>
        <label className="span-2">Description<input value={draft.description} maxLength={400} onChange={event => setDraft({ ...draft, description: event.target.value })} placeholder="What people in this role do"/></label>
        <label className="span-2">Start from
          <select value={draft.from} onChange={event => setDraft({ ...draft, from: event.target.value })}>
            <option value="">No permissions</option>
            {rows.map(role => <option key={role.key} value={role.key} disabled={!role.can.duplicate.allowed}>{role.name}</option>)}
          </select>
        </label>
      </div>
    </Modal>
  </Page>;
}

function RoleDetail({ role, resources, held, saving, deleting, duplicating, onSave, onDelete, onDuplicate }: {
  role: RoleRecord;
  resources: PermissionResource[];
  held: ReadonlySet<string>;
  saving: boolean;
  deleting: boolean;
  duplicating: boolean;
  onSave: (input: { name: string; description: string; permissions: string[] }) => void;
  onDelete: () => void;
  onDuplicate: () => void;
}) {
  const editable = role.can.edit.allowed;
  const [name, setName] = useState(role.name);
  const [description, setDescription] = useState(role.description);
  const [chosen, setChosen] = useState<Set<string>>(() => new Set(role.permissions));
  useEffect(() => { setChosen(new Set(role.permissions)); }, [role.permissions]);

  const dirty = name.trim() !== role.name || description.trim() !== role.description
    || chosen.size !== role.permissions.length || role.permissions.some(key => !chosen.has(key));
  const toggle = (key: string) => setChosen(current => {
    const next = new Set(current);
    if (next.has(key)) next.delete(key); else next.add(key);
    return next;
  });

  const groups = useMemo(() => {
    const byGroup = new Map<string, PermissionResource[]>();
    for (const resource of resources) byGroup.set(resource.group, [...(byGroup.get(resource.group) ?? []), resource]);
    return [...byGroup.entries()];
  }, [resources]);

  return <div className="ws-detail role-detail">
    <div className="drawer-meta">
      <Badge tone={role.is_system ? "neutral" : "blue"}>{role.is_system ? "Built-in" : "Custom"}</Badge>
      <span>{role.member_count} {role.member_count === 1 ? "person" : "people"}</span>
      <span>{chosen.size} permissions</span>
    </div>

    {role.is_system
      ? <section className="ws-section">
          <p>{role.description}</p>
          <p className="quiet-line">{role.can.edit.reason}</p>
          <Button size="sm" disabled={!role.can.duplicate.allowed} loading={duplicating} onClick={onDuplicate}>
            <Copy size={15}/> Duplicate as custom role
          </Button>
        </section>
      : <section className="ws-section">
          <div className="form-grid ws-form">
            <label className="span-2">Name<input value={name} maxLength={60} disabled={!editable} onChange={event => setName(event.target.value)}/></label>
            <label className="span-2">Description<input value={description} maxLength={400} disabled={!editable} onChange={event => setDescription(event.target.value)}/></label>
          </div>
          {!editable && <p className="quiet-line">{role.can.edit.reason}</p>}
        </section>}

    <section className="ws-section" aria-label="Permissions">
      <h3>Permissions</h3>
      {resources.length === 0 && <SkeletonText lines={5}/>}
      {groups.map(([group, members]) => <div className="role-matrix-group" key={group}>
        <h4>{group}</h4>
        {members.map(resource => <fieldset className="role-matrix-row" key={resource.resource}>
          <legend>{resource.label}</legend>
          <div className="role-matrix-actions">
            {resource.actions.map(action => {
              const has = chosen.has(action.key);
              // A permission you do not hold can be taken away but never added.
              const blocked = !editable || (!has && !held.has(action.key));
              return <label className="checkbox-field" key={action.key}
                title={!editable ? undefined : blocked ? "You cannot grant a permission you do not hold" : undefined}>
                <input type="checkbox" checked={has} disabled={blocked} onChange={() => toggle(action.key)}
                  aria-label={`${resource.label}: ${action.label}`}/>
                {action.label}
              </label>;
            })}
          </div>
        </fieldset>)}
      </div>)}
    </section>

    {!role.is_system && <div className="person-lifecycle-actions role-detail-actions">
      <Button variant="primary" disabled={!editable || !dirty || !name.trim()} loading={saving}
        onClick={() => onSave({ name: name.trim(), description: description.trim(), permissions: [...chosen].sort() })}>
        Save role
      </Button>
      <Button variant="danger" disabled={!role.can.delete.allowed} loading={deleting} onClick={onDelete}
        title={role.can.delete.allowed ? undefined : role.can.delete.reason}>
        <Trash2 size={15}/> Delete
      </Button>
      {!role.can.delete.allowed && <small className="ws-field-hint">{role.can.delete.reason}</small>}
    </div>}
  </div>;
}
