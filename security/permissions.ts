/**
 * Scoped role-based authorisation. The host project supplies its roles, permissions and scope types,
 * and loads a user's role assignments from its own storage.
 */

/** Where something happens, e.g. `{ type: "platform" }` or `{ type: "team", id: 7 }`. */
export type ScopeLike = { type: string; id?: number };

/** One role given to a user. Pass only assignments that are in force (not expired or revoked). */
export type RoleAssignment<R extends string = string> = {
  role: R;
  scope_type: string;
  /** Ignored for the global scope */
  scope_id: number;
};

export type RoleDefinition<P extends string = string, T extends string = string> = {
  /** The boundary of the role: the only kind of scope it can be assigned to */
  scope: T;
  /** Everything the role allows. Roles do not inherit from each other. */
  permissions: readonly P[];
};

export type RoleAuthorisationConfig<R extends string, P extends string, S extends ScopeLike> = {
  roles: Readonly<Record<R, RoleDefinition<P, S["type"]>>>;
  /** The scope without an id. Roles of its type apply in every scope. */
  globalScope: S;
  /** The permission needed to give roles to others */
  assignPermission: P;
};

export function createRoleAuthorisation<R extends string, P extends string, S extends ScopeLike>(
  { roles, globalScope, assignPermission }: RoleAuthorisationConfig<R, P, S>,
) {
  // Role names come from storage, so they may no longer exist or match an inherited property
  const definitionOf = (role: string) => Object.hasOwn(roles, role) ? roles[role as R] : undefined;

  /**
   * Everything the assignments allow in a scope: the union of the global roles and the roles of that scope.
   * Assignments with an unknown role, or outside the role's boundary, grant nothing.
   */
  function permissionsIn(assignments: readonly RoleAssignment[], scope: S): Set<P> {
    const permissions = new Set<P>();
    for (const a of assignments) {
      const definition = definitionOf(a.role);
      if (!definition || definition.scope !== a.scope_type) continue;
      const applies = a.scope_type === globalScope.type
        || (scope.type === a.scope_type && scope.id === a.scope_id);
      if (applies) definition.permissions.forEach((p) => permissions.add(p));
    }
    return permissions;
  }

  function can(assignments: readonly RoleAssignment[], permission: P, scope: S = globalScope): boolean {
    return permissionsIn(assignments, scope).has(permission);
  }

  /**
   * The check for a request: loads the caller's assignments and tests the permission in `scope`.
   * Returns false, without loading, if `scope` is null (the request names no valid scope).
   */
  async function isAllowed(
    loadAssignments: () => Promise<readonly RoleAssignment[]>,
    permission: P,
    scope: S | null = globalScope,
  ): Promise<boolean> {
    return scope !== null && can(await loadAssignments(), permission, scope);
  }

  /**
   * Whether someone with these assignments may give `role` to a user in `scope`. Requires the assign
   * permission there, and every permission of the role, so nobody can hand out more than they have.
   * Returns false for an unknown role or a scope outside the role's boundary.
   */
  function canAssignRole(assignments: readonly RoleAssignment[], role: R, scope: S): boolean {
    const definition = definitionOf(role);
    if (!definition || definition.scope !== scope.type) return false;
    const own = permissionsIn(assignments, scope);
    return own.has(assignPermission) && definition.permissions.every((p) => own.has(p));
  }

  /** Whether the target's assignment holds a permission, in its scope, that the caller does not hold there. */
  function outranks(target: RoleAssignment, caller: readonly RoleAssignment[]): boolean {
    const definition = definitionOf(target.role);
    if (!definition) return false;
    const scope = target.scope_type === globalScope.type
      ? globalScope
      : { type: target.scope_type, id: target.scope_id } as S;
    const own = permissionsIn(caller, scope);
    return definition.permissions.some((p) => !own.has(p));
  }

  return { permissionsIn, can, isAllowed, canAssignRole, outranks };
}
