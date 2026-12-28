import {
	Ability,
	AbilityBuilder,
	type MongoQuery,
	subject as subjectFactory,
} from '@casl/ability'
import { Inject, Injectable } from '@nestjs/common'

import { ACCESS_OPTIONS } from '@/access.constants.js'
import type {
	AccessAclContext,
	AccessOptions,
	AccessProfile,
} from '@/access.types.js'

import { effectiveRoleOf } from './acl.scope.js'

import { AccessForbiddenException } from '@/exceptions/access-forbidden.exception.js'

@Injectable()
export class AccessService {
	constructor(
		@Inject(ACCESS_OPTIONS)
		private readonly options: AccessOptions,
	) {}

	/**
	 * Abilities are the person's own grants plus the role the session acts
	 * with (`effectiveRoleOf`): in a workspace, the role held there, its
	 * grants conditioned on that `workspace_id`; without one, the role held in
	 * the organization, conditioned on `organization_id` alone.
	 *
	 * `organization:manage` grants everything in the organization;
	 * `workspace:manage` grants everything within the role's workspace.
	 */
	private defineAbilities(user: AccessProfile) {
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
					const actions = this.options.permissions[subject] ?? []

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

	public canPerformAction(
		user: AccessProfile,
		permission: string,
		context?: AccessAclContext,
	) {
		const ability = this.defineAbilities(user)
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

		const authorized = ability.can(
			action,
			subjectFactory(subject, {
				type: subject,
				...resource,
			}),
		)

		if (!authorized) {
			throw new AccessForbiddenException()
		}
	}
}
