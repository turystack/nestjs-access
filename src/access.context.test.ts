import { getCurrentContext, runWithContext } from '@turystack/nestjs-context'
import { afterEach, describe, expect, it } from 'vitest'

import {
	publishProfileToContext,
	resetAccessContextPublisher,
} from '@/access.context.js'
import type { AccessProfile } from '@/access.types.js'

const profile: AccessProfile = {
	organization_id: 'org-1',
	organization_role: {
		name: 'Owner',
		permission_ids: [
			'order:read',
		],
		role_id: 'role-1',
	},
	user_id: 'user-9',
}

afterEach(() => {
	resetAccessContextPublisher()
})

describe('publishProfileToContext', () => {
	it('publishes the actor into the operation in flight', async () => {
		await runWithContext(
			{
				correlationId: 'req-1',
			},
			async () => {
				await publishProfileToContext(profile)

				expect(getCurrentContext()?.actor).toEqual({
					id: 'user-9',
					organizationId: 'org-1',
					role: {
						name: 'Owner',
						permissionIds: [
							'order:read',
						],
						roleId: 'role-1',
					},
				})
			},
		)
	})

	it('publishes the session and the client the token was minted for, for the audit trail', async () => {
		await runWithContext(
			{
				correlationId: 'req-1',
			},
			async () => {
				await publishProfileToContext({
					...profile,
					client: 'console',
					session_id: 'ses-1',
				})

				expect(getCurrentContext()?.actor).toEqual({
					client: 'console',
					id: 'user-9',
					organizationId: 'org-1',
					role: {
						name: 'Owner',
						permissionIds: [
							'order:read',
						],
						roleId: 'role-1',
					},
					sessionId: 'ses-1',
				})
			},
		)
	})

	it('publishes the workspace the session acts in and the role it acts with there', async () => {
		await runWithContext(
			{
				correlationId: 'req-1',
			},
			async () => {
				await publishProfileToContext({
					organization_id: 'org-1',
					user_id: 'user-9',
					workspace_id: 'ws-1',
					workspace_ids: [
						'ws-1',
						'ws-2',
					],
					workspace_role: {
						name: 'Gerente',
						permission_ids: [
							'console:product.read',
						],
						role_id: 'role-ws',
						workspace_id: 'ws-1',
					},
				})

				expect(getCurrentContext()?.actor).toEqual({
					id: 'user-9',
					organizationId: 'org-1',
					role: {
						name: 'Gerente',
						permissionIds: [
							'console:product.read',
						],
						roleId: 'role-ws',
					},
					workspaceId: 'ws-1',
					workspaceIds: [
						'ws-1',
						'ws-2',
					],
				})
			},
		)
	})

	it('publishes the organization role for a session of the whole organization', async () => {
		await runWithContext(
			{
				correlationId: 'req-1',
			},
			async () => {
				await publishProfileToContext({
					organization_id: 'org-1',
					organization_role: {
						name: 'Dono',
						permission_ids: [],
						role_id: 'role-org',
					},
					user_id: 'user-9',
					workspace_ids: [],
				})

				expect(getCurrentContext()?.actor).toEqual({
					id: 'user-9',
					organizationId: 'org-1',
					role: {
						name: 'Dono',
						permissionIds: [],
						roleId: 'role-org',
					},
					workspaceIds: [],
				})
			},
		)
	})

	it('marks the actor as the operator when the audience acts as one', async () => {
		await runWithContext(
			{
				correlationId: 'req-1',
			},
			async () => {
				await publishProfileToContext(profile, {
					operator: true,
				})

				expect(getCurrentContext()?.actor).toMatchObject({
					id: 'user-9',
					kind: 'operator',
				})
			},
		)
	})

	it('publishes the organization as the tenant boundary', async () => {
		await runWithContext(
			{
				correlationId: 'req-1',
			},
			async () => {
				await publishProfileToContext(profile)

				expect(getCurrentContext()?.tenantId).toBe('org-1')
			},
		)
	})

	it('publishes no tenant for a person acting for no organization', async () => {
		await runWithContext(
			{
				correlationId: 'req-1',
			},
			async () => {
				await publishProfileToContext({
					organization_id: null,
					permission_ids: [
						'customer:profile.read',
					],
					user_id: 'user-9',
				})

				expect(getCurrentContext()?.actor).toEqual({
					id: 'user-9',
				})
				expect(getCurrentContext()?.tenantId).toBeUndefined()
			},
		)
	})

	it('keeps the correlation id the entrypoint opened with', async () => {
		await runWithContext(
			{
				correlationId: 'req-7',
			},
			async () => {
				await publishProfileToContext(profile)

				// Authentication happens mid-request; opening a new scope here would
				// sever the chain that started at the edge.
				expect(getCurrentContext()?.correlationId).toBe('req-7')
			},
		)
	})

	it('is visible to code running later in the same operation', async () => {
		await runWithContext(
			{
				correlationId: 'req-2',
			},
			async () => {
				await publishProfileToContext(profile)
				await new Promise((tick) => setTimeout(tick, 5))

				expect(getCurrentContext()?.actor?.id).toBe('user-9')
			},
		)
	})

	it('does nothing outside a context scope', async () => {
		await expect(publishProfileToContext(profile)).resolves.toBeUndefined()
		expect(getCurrentContext()).toBeUndefined()
	})
})
