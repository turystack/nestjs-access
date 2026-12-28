import { describe, expect, it } from 'vitest'

import type { AccessProfile } from '@/access.types.js'

import {
	actsForWholeOrganization,
	admitsWorkspace,
	effectiveRoleOf,
} from './acl.scope.js'

const role = {
	name: 'Admin',
	permission_ids: [],
	role_id: 'role-1',
}

const workspaceRole = {
	...role,
	role_id: 'role-ws',
	workspace_id: 'ws-1',
}

describe('actsForWholeOrganization', () => {
	it('is true for a link to the organization, in a workspace or not', () => {
		expect(
			actsForWholeOrganization({
				organization_id: 'org-1',
				organization_role: role,
				user_id: 'user-1',
				workspace_id: 'ws-1',
			}),
		).toBe(true)
	})

	it('is false for links to workspaces alone, and for no organization', () => {
		const confined: AccessProfile = {
			organization_id: 'org-1',
			user_id: 'user-1',
			workspace_id: 'ws-1',
			workspace_role: workspaceRole,
		}

		expect(actsForWholeOrganization(confined)).toBe(false)
		expect(
			actsForWholeOrganization({
				organization_id: null,
				user_id: 'user-1',
			}),
		).toBe(false)
	})
})

describe('effectiveRoleOf', () => {
	it('is the role of the workspace the session acts in', () => {
		expect(
			effectiveRoleOf({
				organization_id: 'org-1',
				organization_role: role,
				user_id: 'user-1',
				workspace_id: 'ws-1',
				workspace_role: workspaceRole,
			}),
		).toBe(workspaceRole)
	})

	it('is the organization role in a session of the whole organization', () => {
		expect(
			effectiveRoleOf({
				organization_id: 'org-1',
				organization_role: role,
				user_id: 'user-1',
				workspace_id: null,
				workspace_role: workspaceRole,
			}),
		).toBe(role)
	})

	it('never falls back to the organization role in a workspace without a role there', () => {
		expect(
			effectiveRoleOf({
				organization_id: 'org-1',
				organization_role: role,
				user_id: 'user-1',
				workspace_id: 'ws-2',
				workspace_role: workspaceRole,
			}),
		).toBeUndefined()
	})
})

describe('admitsWorkspace', () => {
	it('refuses, in a workspace, only another workspace where the person holds a link', () => {
		const inWorkspace: AccessProfile = {
			organization_id: 'org-1',
			organization_role: role,
			user_id: 'user-1',
			workspace_id: 'ws-2',
			workspace_ids: [
				'ws-1',
				'ws-2',
			],
		}

		expect(admitsWorkspace(inWorkspace, 'ws-2')).toBe(true)
		expect(admitsWorkspace(inWorkspace, 'ws-1')).toBe(false)
	})

	it('lets a workspace where the person holds no link through, so the operation answers its 404', () => {
		const inWorkspace: AccessProfile = {
			organization_id: 'org-1',
			organization_role: role,
			user_id: 'user-1',
			workspace_id: 'ws-1',
			workspace_ids: [
				'ws-1',
			],
		}

		expect(admitsWorkspace(inWorkspace, 'ws-of-another-org')).toBe(true)
		expect(
			admitsWorkspace(
				{
					...inWorkspace,
					workspace_id: undefined,
				},
				'ws-of-another-org',
			),
		).toBe(true)
	})

	it('lets a session of the whole organization name any workspace', () => {
		const wholeOrganization: AccessProfile = {
			organization_id: 'org-1',
			organization_role: role,
			user_id: 'user-1',
			workspace_ids: [
				'ws-1',
			],
		}

		expect(admitsWorkspace(wholeOrganization, 'ws-1')).toBe(true)
		expect(admitsWorkspace(wholeOrganization, 'ws-2')).toBe(true)
	})

	it('keeps a workspace session whose profile lists no workspaces to its own', () => {
		const unlisted: AccessProfile = {
			organization_id: 'org-1',
			organization_role: role,
			user_id: 'user-1',
			workspace_id: 'ws-1',
		}

		expect(admitsWorkspace(unlisted, 'ws-1')).toBe(true)
		expect(admitsWorkspace(unlisted, 'ws-2')).toBe(false)
	})

	it('does not bound a person of no organization, nor a profile that lists no workspaces', () => {
		expect(
			admitsWorkspace(
				{
					organization_id: null,
					user_id: 'user-1',
				},
				'ws-9',
			),
		).toBe(true)
		expect(
			admitsWorkspace(
				{
					organization_id: 'org-1',
					organization_role: role,
					user_id: 'user-1',
				},
				'ws-9',
			),
		).toBe(true)
	})
})
