import { describe, expect, it } from "vitest";
import rolePermissions from "../test/rolePermissions.json";
import { canAny, canVisit, toPermissions } from "./permissions";

const forRole = (role: keyof typeof rolePermissions) => toPermissions(rolePermissions[role]);

describe("permissions", () => {
  it("treats a session with no permission list as unrestricted", () => {
    expect(toPermissions(undefined)).toBeNull();
    expect(canAny(null, "vendors:read")).toBe(true);
    expect(canVisit(null, "/vendors")).toBe(true);
  });

  it("matches any one of the keys", () => {
    expect(canAny(toPermissions(["tasks:read_own"]), "tasks:read", "tasks:read_own")).toBe(true);
    expect(canAny(toPermissions([]), "tasks:read", "tasks:read_own")).toBe(false);
  });

  it("gates destinations by the longest matching prefix", () => {
    const employee = forRole("employee");
    expect(canVisit(employee, "/policies")).toBe(true);
    expect(canVisit(employee, "/policy-builder")).toBe(false);
    expect(canVisit(employee, "/vendors")).toBe(false);
    expect(canVisit(employee, "/my-tasks")).toBe(true);
    expect(canVisit(employee, "/overview")).toBe(true);
    expect(canVisit(employee, "/admin/audit-log")).toBe(false);
  });

  it("lets the auditor read evidence and the audit log but nothing else", () => {
    const auditor = forRole("auditor");
    for (const path of ["/controls", "/documents", "/audits", "/risks", "/admin/audit-log", "/dashboard"]) {
      expect(canVisit(auditor, path), path).toBe(true);
    }
    for (const path of ["/vendors", "/personnel", "/policy-builder", "/admin/users", "/reports", "/my-tasks"]) {
      expect(canVisit(auditor, path), path).toBe(false);
    }
  });

  it("lets an admin visit everything", () => {
    const admin = forRole("admin");
    for (const path of ["/vendors", "/admin/users", "/admin/connectors", "/policy-builder"]) {
      expect(canVisit(admin, path), path).toBe(true);
    }
  });
});
