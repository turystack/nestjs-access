import { beforeEach, describe, expect, it } from 'vitest'

import type {
	AccessOptions,
	AccessPermissions,
	AccessProfile,
} from '@/access.types.js'

import { AccessService } from './acl.service.js'

import { AccessForbiddenException } from '@/exceptions/access-forbidden.exception.js'

const PERMISSIONS: AccessPermissions = {
	billing: [
		'read',
		'update',
	],
	product: [
		'manage',
		'create',
		'read',
		'update',
		'delete',
	],
	user: [
		'create',
		'read',
		'update',
		'delete',
	],
}

function createProfile(input: {
	organizationPermissions?: string[]
	workspacePermissions?: string[]
	workspaceId?: string
}): AccessProfile {
	return {
		organization_id: 'org-1',
		...(input.organizationPermissions
			? {
					organization_role: {
						name: 'Org Role',
						permission_ids: input.organizationPermissions,
						role_id: 'role-org',
					},
				}
			: {}),
		...(input.workspacePermissions
			? {
					// The session acts in the workspace its role was granted in.
					workspace_id: input.workspaceId ?? 'ws-1',
					workspace_role: {
						name: 'Workspace Role',
						permission_ids: input.workspacePermissions,
						role_id: 'role-ws',
						workspace_id: input.workspaceId ?? 'ws-1',
					},
				}
			: {}),
		user_id: 'user-1',
	}
}

describe('AccessService', () => {
	let service: AccessService

	beforeEach(() => {
		const options: AccessOptions = {
			permissions: PERMISSIONS,
			secret: 'test',
		}
		service = new AccessService(options)
	})

	describe('organization role', () => {
		it('should allow when the organization role has the exact permission', () => {
			const profile = createProfile({
				organizationPermissions: [
					'billing:read',
				],
			})

			expect(() =>
				service.canPerformAction(profile, 'billing:read'),
			).not.toThrow()
		})

		it('should throw when the permission is missing', () => {
			const profile = createProfile({
				organizationPermissions: [
					'billing:read',
				],
			})

			expect(() => service.canPerformAction(profile, 'billing:update')).toThrow(
				AccessForbiddenException,
			)
		})

		it('should apply organization grants in any workspace context', () => {
			const profile = createProfile({
				organizationPermissions: [
					'product:read',
				],
			})

			expect(() =>
				service.canPerformAction(profile, 'product:read', {
					workspace_id: 'ws-9',
				}),
			).not.toThrow()
		})

		it('should let organization:manage do everything, in any context', () => {
			const profile = createProfile({
				organizationPermissions: [
					'organization:manage',
				],
			})

			expect(() =>
				service.canPerformAction(profile, 'billing:update'),
			).not.toThrow()
			expect(() =>
				service.canPerformAction(profile, 'product:delete', {
					workspace_id: 'ws-2',
				}),
			).not.toThrow()
		})

		it('should expand subject:manage into the catalog actions', () => {
			const profile = createProfile({
				organizationPermissions: [
					'product:manage',
				],
			})

			expect(() =>
				service.canPerformAction(profile, 'product:read'),
			).not.toThrow()
			expect(() =>
				service.canPerformAction(profile, 'product:delete'),
			).not.toThrow()
		})

		it('should deny a mismatched organization context', () => {
			const profile = createProfile({
				organizationPermissions: [
					'billing:read',
				],
			})

			expect(() =>
				service.canPerformAction(profile, 'billing:read', {
					organization_id: 'org-other',
				}),
			).toThrow(AccessForbiddenException)
		})
	})

	describe('workspace role', () => {
		it('should allow in the workspace the role belongs to', () => {
			const profile = createProfile({
				workspaceId: 'ws-1',
				workspacePermissions: [
					'product:create',
				],
			})

			expect(() =>
				service.canPerformAction(profile, 'product:create', {
					workspace_id: 'ws-1',
				}),
			).not.toThrow()
		})

		it('should deny in another workspace', () => {
			const profile = createProfile({
				workspaceId: 'ws-1',
				workspacePermissions: [
					'product:create',
				],
			})

			expect(() =>
				service.canPerformAction(profile, 'product:create', {
					workspace_id: 'ws-2',
				}),
			).toThrow(AccessForbiddenException)
		})

		it('should not hold the workspace role in a session of the whole organization', () => {
			const profile = {
				...createProfile({
					workspaceId: 'ws-1',
					workspacePermissions: [
						'billing:read',
					],
				}),
				workspace_id: null,
			}

			expect(() => service.canPerformAction(profile, 'billing:read')).toThrow(
				AccessForbiddenException,
			)
		})

		it('should let workspace:manage do everything within its workspace only', () => {
			const profile = createProfile({
				workspaceId: 'ws-1',
				workspacePermissions: [
					'workspace:manage',
				],
			})

			expect(() =>
				service.canPerformAction(profile, 'product:delete', {
					workspace_id: 'ws-1',
				}),
			).not.toThrow()
			expect(() =>
				service.canPerformAction(profile, 'product:delete', {
					workspace_id: 'ws-2',
				}),
			).toThrow(AccessForbiddenException)
		})
	})

	describe('one role per session', () => {
		const both = createProfile({
			organizationPermissions: [
				'billing:read',
			],
			workspaceId: 'ws-1',
			workspacePermissions: [
				'product:create',
			],
		})

		it('acts with the organization role in a session of the whole organization', () => {
			const profile = {
				...both,
				workspace_id: null,
			}

			expect(() =>
				service.canPerformAction(profile, 'billing:read'),
			).not.toThrow()
			expect(() =>
				service.canPerformAction(profile, 'product:create', {
					workspace_id: 'ws-1',
				}),
			).toThrow(AccessForbiddenException)
		})

		it('acts with the workspace role in a session in that workspace', () => {
			expect(() =>
				service.canPerformAction(both, 'product:create'),
			).not.toThrow()
			expect(() => service.canPerformAction(both, 'billing:read')).toThrow(
				AccessForbiddenException,
			)
		})
	})

	describe('no roles', () => {
		it('should deny a user with no roles', () => {
			const profile = createProfile({})

			expect(() => service.canPerformAction(profile, 'user:read')).toThrow(
				AccessForbiddenException,
			)
		})
	})

	/**
	 * A person acting for no organization — an end customer — holds grants of
	 * their own, in no role. They open the person's routes and nothing an
	 * organization's role would.
	 */
	describe("the person's own grants", () => {
		const person: AccessProfile = {
			organization_id: null,
			permission_ids: [
				'customer:profile.read',
			],
			user_id: 'user-1',
		}

		it('should allow what the person holds, with no organization', () => {
			expect(() =>
				service.canPerformAction(person, 'customer:profile.read'),
			).not.toThrow()
		})

		it('should deny anything else, as a person with no role', () => {
			expect(() => service.canPerformAction(person, 'billing:read')).toThrow(
				AccessForbiddenException,
			)
		})

		it('should hold beside the roles of a member, in any context', () => {
			const member: AccessProfile = {
				...createProfile({
					organizationPermissions: [
						'billing:read',
					],
				}),
				permission_ids: [
					'customer:profile.read',
				],
			}

			expect(() =>
				service.canPerformAction(member, 'customer:profile.read', {
					organization_id: 'org-2',
				}),
			).not.toThrow()
			expect(() =>
				service.canPerformAction(member, 'billing:read'),
			).not.toThrow()
		})

		it('should never let a manage of their own reach everything', () => {
			const holder: AccessProfile = {
				...person,
				permission_ids: [
					'organization:manage',
					'product:manage',
				],
			}

			expect(() => service.canPerformAction(holder, 'billing:read')).toThrow(
				AccessForbiddenException,
			)
			expect(() => service.canPerformAction(holder, 'product:read')).toThrow(
				AccessForbiddenException,
			)
		})

		/**
		 * `all` is CASL's wildcard subject, as `manage` is its wildcard action:
		 * `all:read` of their own would read every subject a role guards.
		 */
		it('should never let an `all` of their own reach every subject', () => {
			const holder: AccessProfile = {
				...person,
				permission_ids: [
					'all:read',
					'all:profile.read',
				],
			}

			expect(() => service.canPerformAction(holder, 'billing:read')).toThrow(
				AccessForbiddenException,
			)
			expect(() =>
				service.canPerformAction(holder, 'console:profile.read'),
			).toThrow(AccessForbiddenException)
		})

		it('should ignore a grant of their own that names no action', () => {
			const holder: AccessProfile = {
				...person,
				permission_ids: [
					'billing',
				],
			}

			expect(() => service.canPerformAction(holder, 'billing:read')).toThrow(
				AccessForbiddenException,
			)
		})
	})

	describe('a session in a workspace', () => {
		it("lets a workspace role's grants hold on a route that names no workspace", () => {
			const profile = {
				...createProfile({
					workspaceId: 'ws-1',
					workspacePermissions: [
						'product:read',
					],
				}),
				workspace_id: 'ws-1',
			}

			expect(() =>
				service.canPerformAction(profile, 'product:read'),
			).not.toThrow()
		})

		it('refuses the workspace role on a route that names another workspace', () => {
			const profile = {
				...createProfile({
					workspaceId: 'ws-1',
					workspacePermissions: [
						'product:read',
					],
				}),
				workspace_id: 'ws-1',
			}

			expect(() =>
				service.canPerformAction(profile, 'product:read', {
					workspace_id: 'ws-2',
				}),
			).toThrow(AccessForbiddenException)
		})

		it('does not fall back to the organization role in the workspace the session acts in', () => {
			const profile = {
				...createProfile({
					organizationPermissions: [
						'billing:read',
					],
				}),
				workspace_id: 'ws-1',
			}

			expect(() => service.canPerformAction(profile, 'billing:read')).toThrow(
				AccessForbiddenException,
			)
		})
	})
})
