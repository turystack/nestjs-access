import type { ExecutionContext } from '@nestjs/common'
import type { Reflector } from '@nestjs/core'
import { describe, expect, it, vi } from 'vitest'

import type {
	AccessAclMetadata,
	AccessOptions,
	AccessProfile,
} from '@/access.types.js'

import { AclGuard } from './acl.guard.js'
import type { AccessService } from './acl.service.js'

import { AccessForbiddenException } from '@/exceptions/access-forbidden.exception.js'
import { AccessInvalidChoiceException } from '@/exceptions/access-invalid-choice.exception.js'

type MockRequest = {
	params: {
		organizationId: string
	}
	query?: Record<string, unknown>
	user: AccessProfile | undefined
}

const mockProfile: AccessProfile = {
	organization_id: 'org-1',
	organization_role: {
		name: 'Admin',
		permission_ids: [
			'user:read',
		],
		role_id: 'role-1',
	},
	user_id: 'user-1',
}

function createContext(
	metadata: AccessAclMetadata<MockRequest> | undefined,
	profile?: AccessProfile,
	query?: Record<string, unknown>,
) {
	const request: MockRequest = {
		params: {
			organizationId: 'org-1',
		},
		...(query
			? {
					query,
				}
			: {}),
		user: profile,
	}
	const handler = () => {}

	const reflector = {
		getAllAndOverride: vi.fn().mockReturnValue(metadata),
	}

	const aclService = {
		canPerformAction: vi.fn(),
	}

	const context = {
		getClass: () => class {},
		getHandler: () => handler,
		switchToHttp: () => ({
			getRequest: () => request,
		}),
	}

	return {
		aclService: aclService as unknown as AccessService,
		context: context as unknown as ExecutionContext,
		reflector: reflector as unknown as Reflector,
		request,
	}
}

describe('AclGuard', () => {
	it('should return true when no ACL metadata', async () => {
		const { reflector, aclService, context } = createContext(undefined)
		const guard = new AclGuard(reflector, aclService)

		const result = await guard.canActivate(context)
		expect(result).toBe(true)
	})

	it('should return false when no profile on request', async () => {
		const metadata: AccessAclMetadata<MockRequest> = {
			getContext: (request) => ({
				organization_id: request.params.organizationId,
			}),
			permission: 'user:read',
		}
		const { reflector, aclService, context } = createContext(
			metadata,
			undefined,
		)
		const guard = new AclGuard(reflector, aclService)

		const result = await guard.canActivate(context)
		expect(result).toBe(false)
	})

	it('should call aclService.canPerformAction and return true', async () => {
		const metadata: AccessAclMetadata<MockRequest> = {
			getContext: (request) => ({
				organization_id: request.params.organizationId,
			}),
			permission: 'user:read',
		}
		const { reflector, aclService, context } = createContext(
			metadata,
			mockProfile,
		)
		const guard = new AclGuard(reflector, aclService)

		const result = await guard.canActivate(context)
		expect(result).toBe(true)
		expect(aclService.canPerformAction).toHaveBeenCalledWith(
			mockProfile,
			'user:read',
			{
				organization_id: 'org-1',
			},
		)
	})

	describe('a route that requires an organization', () => {
		class OutOfScope extends Error {
			readonly code = 'iam.out_of_scope'
		}

		const organizationless: AccessProfile = {
			organization_id: null,
			permission_ids: [
				'organization:create',
			],
			user_id: 'user-1',
		}

		const requiring: AccessAclMetadata<MockRequest> = {
			permission: 'member:read',
			requireOrganization: true,
		}

		const projectOptions: AccessOptions = {
			organizationRequiredError: () => new OutOfScope('out of scope'),
			permissions: {},
			secret: 'secret',
		}

		function guardFor(
			metadata: AccessAclMetadata<MockRequest>,
			profile: AccessProfile,
			options?: AccessOptions,
		) {
			const { reflector, aclService, context } = createContext(
				metadata,
				profile,
			)

			return {
				aclService,
				run: () =>
					new AclGuard(reflector, aclService, options).canActivate(context),
			}
		}

		it('refuses a session that acts for no organization with the project error, after the key check', async () => {
			const { aclService, run } = guardFor(
				requiring,
				organizationless,
				projectOptions,
			)

			const refusal = await run().catch((error: unknown) => error)

			expect(refusal).toBeInstanceOf(OutOfScope)
			expect(refusal).toMatchObject({
				code: 'iam.out_of_scope',
				message: 'out of scope',
			})
			expect(aclService.canPerformAction).toHaveBeenCalledWith(
				organizationless,
				'member:read',
				undefined,
			)
		})

		it('refuses with 403 access.forbidden when the project names no error', async () => {
			const { run } = guardFor(requiring, organizationless)

			const refusal = await run().catch((error: unknown) => error)

			expect(refusal).toBeInstanceOf(AccessForbiddenException)
			expect(refusal).toMatchObject({
				code: 'access.forbidden',
				message: 'You are not authorized to perform this action.',
			})
		})

		it('refuses a profile that names no organization at all, as one that acts for none', async () => {
			const { run } = guardFor(
				requiring,
				{
					user_id: 'user-1',
				} as AccessProfile,
				projectOptions,
			)

			await expect(run()).rejects.toBeInstanceOf(OutOfScope)
		})

		it('lets a session that acts for an organization through', async () => {
			const { run } = guardFor(requiring, mockProfile, projectOptions)

			await expect(run()).resolves.toBe(true)
		})

		it('answers a missing key before the organization: the key refusal wins', async () => {
			const { aclService, run } = guardFor(
				requiring,
				organizationless,
				projectOptions,
			)
			vi.mocked(aclService.canPerformAction).mockImplementation(() => {
				throw new AccessForbiddenException()
			})

			await expect(run()).rejects.toBeInstanceOf(AccessForbiddenException)
		})

		it('lets a session with no organization through a route that requires none', async () => {
			const { run } = guardFor(
				{
					permission: 'organization:create',
				},
				organizationless,
				projectOptions,
			)

			await expect(run()).resolves.toBe(true)
		})
	})

	describe('a route on the whole organization', () => {
		class WholeOrganizationRequired extends Error {
			readonly code = 'iam.organization_wide_required'
		}

		const wide: AccessAclMetadata<MockRequest> = {
			organizationWide: true,
			permission: 'billing:read',
			requireOrganization: true,
		}
		const confined: AccessProfile = {
			organization_id: 'org-1',
			user_id: 'user-1',
			workspace_id: 'ws-1',
			workspace_role: {
				name: 'Gerente',
				permission_ids: [
					'billing:read',
				],
				role_id: 'role-ws',
				workspace_id: 'ws-1',
			},
		}

		it('refuses a role held in one workspace alone with the project error, after the key check', async () => {
			const { reflector, aclService, context } = createContext(wide, confined)
			const refusal = await new AclGuard(reflector, aclService, {
				organizationWideRequiredError: () =>
					new WholeOrganizationRequired('whole organization'),
				permissions: {},
				secret: 'secret',
			})
				.canActivate(context)
				.catch((error: unknown) => error)

			expect(refusal).toBeInstanceOf(WholeOrganizationRequired)
			expect(aclService.canPerformAction).toHaveBeenCalledWith(
				confined,
				'billing:read',
				undefined,
			)
		})

		it('refuses with 403 access.forbidden when the project names no error', async () => {
			const { reflector, aclService, context } = createContext(wide, confined)
			const refusal = await new AclGuard(reflector, aclService)
				.canActivate(context)
				.catch((error: unknown) => error)

			expect(refusal).toBeInstanceOf(AccessForbiddenException)
		})

		it('lets a role of the whole organization through, in a workspace or not', async () => {
			const { reflector, aclService, context } = createContext(wide, {
				...mockProfile,
				workspace_id: 'ws-1',
			})

			await expect(
				new AclGuard(reflector, aclService).canActivate(context),
			).resolves.toBe(true)
		})
	})

	describe('a body that names its workspace', () => {
		class OutOfScope extends Error {}

		const create: AccessAclMetadata<MockRequest> = {
			permission: 'product:create',
			requireOrganization: true,
		}

		function run(profile: AccessProfile, workspace_id: unknown) {
			const { reflector, aclService, context, request } = createContext(
				create,
				profile,
			)

			Object.assign(request, {
				body: {
					workspace_id,
				},
			})

			return new AclGuard(reflector, aclService, {
				permissions: {},
				secret: 'secret',
				workspaceOutOfScopeError: () => new OutOfScope('out of scope'),
			})
				.canActivate(context)
				.catch((error: unknown) => error)
		}

		const inWorkspace: AccessProfile = {
			...mockProfile,
			workspace_id: 'ws-1',
			workspace_ids: [
				'ws-1',
				'ws-2',
			],
		}
		const wholeOrganization: AccessProfile = {
			...mockProfile,
			workspace_ids: [
				'ws-1',
			],
		}

		it('takes the workspace of the session, and refuses another where the person holds a link with the project error', async () => {
			expect(await run(inWorkspace, 'ws-1')).toBe(true)
			expect(await run(inWorkspace, 'ws-2')).toBeInstanceOf(OutOfScope)
		})

		it('lets a workspace where the person holds no link through, for the operation to answer its 404 — never a 403 that tells another tenant it exists', async () => {
			expect(await run(inWorkspace, 'ws-9')).toBe(true)
			expect(await run(wholeOrganization, 'ws-9')).toBe(true)
		})

		it('takes, in a session of the whole organization, a workspace the person holds a link in', async () => {
			expect(await run(wholeOrganization, 'ws-1')).toBe(true)
		})

		it('does not bound a body without a workspace', async () => {
			expect(await run(inWorkspace, undefined)).toBe(true)
		})
	})

	describe('a route whose key the query chooses', () => {
		const impact: AccessAclMetadata<MockRequest> = {
			byQuery: 'action',
			getContext: (request) => ({
				organization_id: request.params.organizationId,
			}),
			keys: {
				archive: 'console:product.archive',
				delete: 'console:product.delete',
				update: 'console:product.update',
			},
			permission: [
				'console:product.archive',
				'console:product.delete',
				'console:product.update',
			],
		}

		function run(
			query: Record<string, unknown> | undefined,
			metadata: AccessAclMetadata<MockRequest> = impact,
		) {
			const { reflector, aclService, context } = createContext(
				metadata,
				mockProfile,
				query,
			)

			return {
				aclService,
				result: () =>
					new AclGuard(reflector, aclService)
						.canActivate(context)
						.catch((error: unknown) => error),
			}
		}

		it.each([
			[
				'update',
				'console:product.update',
			],
			[
				'delete',
				'console:product.delete',
			],
			[
				'archive',
				'console:product.archive',
			],
		])('checks the key of ?action=%s: %s', async (action, key) => {
			const { aclService, result } = run({
				action,
			})

			await expect(result()).resolves.toBe(true)
			expect(aclService.canPerformAction).toHaveBeenCalledTimes(1)
			expect(aclService.canPerformAction).toHaveBeenCalledWith(
				mockProfile,
				key,
				{
					organization_id: 'org-1',
				},
			)
		})

		it('refuses with 403 access.forbidden a person without the chosen key', async () => {
			const guarded = run({
				action: 'delete',
			})
			vi.mocked(guarded.aclService.canPerformAction).mockImplementation(() => {
				throw new AccessForbiddenException()
			})

			const refusal = await guarded.result()

			expect(refusal).toBeInstanceOf(AccessForbiddenException)
			expect(refusal).toMatchObject({
				code: 'access.forbidden',
				statusCode: 403,
			})
		})

		it.each([
			[
				'a value outside the map',
				{
					action: 'publish',
				},
			],
			[
				'no value',
				{},
			],
			[
				'no query string at all',
				undefined,
			],
			[
				'an empty value',
				{
					action: '',
				},
			],
			[
				'a repeated parameter',
				{
					action: [
						'update',
						'delete',
					],
				},
			],
			[
				'a nested object',
				{
					action: {
						update: '1',
					},
				},
			],
			[
				'an inherited property name',
				{
					action: 'constructor',
				},
			],
			[
				'the prototype key',
				{
					action: '__proto__',
				},
			],
			[
				'a value in another case',
				{
					action: 'DELETE',
				},
			],
		])(
			'answers %s with 400 validation.invalid_payload, before any permission',
			async (_, query) => {
				const { aclService, result } = run(query)

				const refusal = await result()

				expect(refusal).toBeInstanceOf(AccessInvalidChoiceException)
				expect(refusal).toMatchObject({
					code: 'validation.invalid_payload',
					metadata: {
						errors: [
							{
								code: 'invalid_value',
								message:
									'Invalid option: expected one of "archive"|"delete"|"update"',
								path: 'action',
							},
						],
					},
					statusCode: 400,
				})
				expect(aclService.canPerformAction).not.toHaveBeenCalled()
			},
		)

		it('reads only the parameter it names', async () => {
			const { aclService, result } = run({
				kind: 'delete',
				operation: 'update',
			})

			await expect(result()).resolves.toBeInstanceOf(
				AccessInvalidChoiceException,
			)
			expect(aclService.canPerformAction).not.toHaveBeenCalled()
		})

		it('refuses a session with no organization after the chosen key, when the route requires one', async () => {
			const organizationless: AccessProfile = {
				organization_id: null,
				user_id: 'user-1',
			}
			const { reflector, aclService, context } = createContext(
				{
					...impact,
					requireOrganization: true,
				},
				organizationless,
				{
					action: 'update',
				},
			)

			const refusal = await new AclGuard(reflector, aclService)
				.canActivate(context)
				.catch((error: unknown) => error)

			expect(refusal).toBeInstanceOf(AccessForbiddenException)
			expect(aclService.canPerformAction).toHaveBeenCalledWith(
				organizationless,
				'console:product.update',
				{
					organization_id: 'org-1',
				},
			)
		})

		it('still answers false for a request with no profile, without reading the query', async () => {
			const { reflector, aclService, context } = createContext(
				impact,
				undefined,
				{
					action: 'publish',
				},
			)

			await expect(
				new AclGuard(reflector, aclService).canActivate(context),
			).resolves.toBe(false)
		})
	})
})
