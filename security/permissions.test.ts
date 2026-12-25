import { describe, expect, it, vi } from "vitest";
import { createRoleAuthorisation, type RoleAssignment } from "./permissions";

type Role = "boss" | "lead";
type Permission = "read" | "write" | "assign";
type Scope = { type: "global"; id?: undefined } | { type: "team"; id: number };

const GLOBAL: Scope = { type: "global" };
const team = (id: number): Scope => ({ type: "team", id });

const { permissionsIn, can, isAllowed, canAssignRole, outranks } = createRoleAuthorisation<Role, Permission, Scope>({
  roles: {
    boss: { scope: "global", permissions: ["read", "write", "assign"] },
    lead: { scope: "team", permissions: ["read", "assign"] },
  },
  globalScope: GLOBAL,
  assignPermission: "assign",
});

const boss: RoleAssignment = { role: "boss", scope_type: "global", scope_id: 0 };
const lead: RoleAssignment = { role: "lead", scope_type: "team", scope_id: 7 };

describe("can", () => {
  it("allows nothing without an assignment", () => {
    expect(permissionsIn([], GLOBAL).size).toBe(0);
    expect(can([], "read")).toBe(false);
  });

  it("applies global roles everywhere and scoped roles only in their scope", () => {
    expect(can([boss], "write", team(8))).toBe(true);
    expect(can([lead], "read", team(7))).toBe(true);
    expect(can([lead], "read", team(8))).toBe(false);
    expect(can([lead], "read")).toBe(false);
  });

  it("ignores unknown roles and roles outside their boundary", () => {
    expect(can([{ ...boss, role: "toString" }], "read")).toBe(false);
    expect(can([{ ...lead, role: "boss" }], "read", team(7))).toBe(false);
  });
});

describe("isAllowed", () => {
  it("checks the loaded assignments, globally unless a scope is given", async () => {
    await expect(isAllowed(async () => [boss], "write")).resolves.toBe(true);
    await expect(isAllowed(async () => [lead], "read", team(7))).resolves.toBe(true);
    await expect(isAllowed(async () => [lead], "read")).resolves.toBe(false);
  });

  it("refuses a null scope without loading", async () => {
    const load = vi.fn(async () => [boss]);
    await expect(isAllowed(load, "read", null)).resolves.toBe(false);
    expect(load).not.toHaveBeenCalled();
  });
});

describe("canAssignRole", () => {
  it("requires the assign permission and every permission of the role", () => {
    expect(canAssignRole([boss], "lead", team(7))).toBe(true);
    expect(canAssignRole([lead], "lead", team(7))).toBe(true);
    expect(canAssignRole([lead], "lead", team(8))).toBe(false);
    expect(canAssignRole([lead], "boss", GLOBAL)).toBe(false);
  });

  it("refuses an unknown role or a scope outside the role's boundary", () => {
    expect(canAssignRole([boss], "toString" as Role, GLOBAL)).toBe(false);
    expect(canAssignRole([boss], "boss", team(7))).toBe(false);
  });
});

describe("outranks", () => {
  it("is true only when the target holds something the caller lacks there", () => {
    expect(outranks(boss, [lead])).toBe(true);
    expect(outranks(lead, [boss])).toBe(false);
    expect(outranks(lead, [lead])).toBe(false);
    expect(outranks({ ...lead, scope_id: 8 }, [lead])).toBe(true);
    expect(outranks({ ...boss, role: "retired" }, [])).toBe(false);
  });
});
