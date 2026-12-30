import {
	Ability,
	AbilityBuilder,
	type MongoQuery,
	subject as subjectFactory,
} from '@casl/ability'

import type {
	AccessAclContext,
	AccessPermissions,
	AccessProfile,
} from '@/access.types.js'

import { effectiveRoleOf } from './acl.scope.js'

/**
 * Abilities are the person's own grants plus the role the session acts
 * with (`effectiveRoleOf`): in a workspace, the role held there, its
 * grants conditioned on that `workspace_id`; without one, the role held in
 * the organization, conditioned on `organization_id` alone.
 *
 * `organization:manage` grants everything in the organization;
 * `workspace:manage` grants everything within the role's workspace.
 */
function defineAbilities(user: AccessProfile, permissions: AccessPermissions) {
	const { can, build } = new AbilityBuilder(Ability)

	const grant = (permissionIds: string[], condition: MongoQuery) => {
		for (const permission of permissionIds) {
			const [subject, action] = permission.split(':')

			if (subject === 'organization' && action === 'manage') {
				can('manage', 'all', {
					organization_id: user.organization_id,
				})
			} else if (
				subject === 'workspace' &&
				action === 'manage' &&
				'workspace_id' in condition
			) {
				can('manage', 'all', condition)
			} else if (action === 'manage') {
				const actions = permissions[subject] ?? []

				for (const expanded of actions.filter((a) => a !== 'manage')) {
					can(expanded, subject, condition)
				}
			} else {
				can(action, subject, condition)
			}
		}
	}

	// The person's own grants: no role and no organization scope them, so
	// they match wherever the person is — the operation checks the row is
	// theirs. A `manage` and an `all` are dropped: CASL reads them as every
	// action and every subject, and only a role is trusted with that.
	for (const permission of user.permission_ids ?? []) {
		const [subject, action] = permission.split(':')

		if (subject && action && action !== 'manage' && subject !== 'all') {
			can(action, subject, {
				user_id: user.user_id,
			})
		}
	}

	const role = effectiveRoleOf(user)

	if (role && 'workspace_id' in role) {
		grant(role.permission_ids, {
			organization_id: user.organization_id,
			workspace_id: role.workspace_id,
		})
	} else if (role) {
		grant(role.permission_ids, {
			organization_id: user.organization_id,
		})
	}

	return build()
}

/**
 * Whether the session holds the key: what `@ACL` checks on a route, and an
 * audience's `access` on every session. `permissions` is the module's
 * catalog, which a `manage` expands into.
 */
export function holdsPermission(
	user: AccessProfile,
	permission: string,
	permissions: AccessPermissions,
	context?: AccessAclContext,
): boolean {
	const ability = defineAbilities(user, permissions)
	const [subject, action] = permission.split(':')

	// The checked resource: the user's organization, plus whatever the
	// route declares. A session in a workspace acts there: its role's
	// grants carry that workspace_id and hold on the request unless the
	// route names another workspace, whose id simply fails the conditions.
	const resource = {
		organization_id: user.organization_id,
		user_id: user.user_id,
		...(typeof user.workspace_id === 'string' && {
			workspace_id: user.workspace_id,
		}),
		...context,
	}

	return ability.can(
		action,
		subjectFactory(subject, {
			type: subject,
			...resource,
		}),
	)
}
