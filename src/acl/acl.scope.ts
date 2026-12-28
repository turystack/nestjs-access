import type {
	AccessProfile,
	AccessRole,
	AccessWorkspaceRole,
} from '@/access.types.js'

/**
 * Whether the profile holds a link to the organization as a whole
 * (`organization_role`), not only to some of its workspaces. What a route
 * declared `organizationWide` asks for, and what an operation checks before
 * offering an action on the organization itself (its plan, its settings, its
 * team across workspaces) — in a workspace or not.
 */
export function actsForWholeOrganization(profile: AccessProfile): boolean {
	const organization = profile.organization_id ?? null

	return organization !== null && profile.organization_role !== undefined
}

/**
 * The role the session acts with: in a workspace (`workspace_id`), the role
 * held in that workspace (`workspace_role`, when it was granted there);
 * without one, the role held in the organization as a whole. A workspace
 * session never falls back to the organization's role. `undefined` when the
 * profile holds none.
 */
export function effectiveRoleOf(
	profile: AccessProfile,
): AccessRole | AccessWorkspaceRole | undefined {
	const workspace = profile.workspace_id ?? null

	if (workspace === null) {
		return profile.organization_role
	}

	const held = profile.workspace_role?.workspace_id === workspace

	return held ? profile.workspace_role : undefined
}

/**
 * Whether a request may name `workspace_id` as the workspace it writes in.
 * Refused only when it names a workspace where the person holds a link
 * (`workspace_ids`) while the session acts in another one. A workspace where
 * the person holds no link — of their organization or of another — passes:
 * the operation reads it through the reader, which never reaches it, and
 * answers that resource's 404, so a refusal here never tells another tenant
 * the workspace exists. A session of the whole organization, a profile of no
 * organization and a request that names no workspace pass. A session in a
 * workspace whose profile lists no workspaces names only its own.
 */
export function admitsWorkspace(
	profile: AccessProfile,
	workspace_id: string | undefined,
): boolean {
	const outsideOrganization = (profile.organization_id ?? null) === null
	const session = profile.workspace_id ?? null

	if (workspace_id === undefined || outsideOrganization || session === null) {
		return true
	}

	if (workspace_id === session) {
		return true
	}

	const linked = profile.workspace_ids?.includes(workspace_id) ?? true

	return !linked
}
