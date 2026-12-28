import { Controller, type ExecutionContext } from '@nestjs/common'
import { getCurrentContext, runWithContext } from '@turystack/nestjs-context'
import { SignJWT } from 'jose'
import {
	beforeEach,
	describe,
	expect,
	expectTypeOf,
	it,
	type Mock,
	vi,
} from 'vitest'
import { z } from 'zod'

import { resetAccessContextPublisher } from '@/access.context.js'
import type {
	AccessOptions,
	AccessProfile,
	AccessProfileResolver,
} from '@/access.types.js'

import { AuthGuard } from './auth.guard.js'

import { AccessUnauthorizedException } from '@/exceptions/access-unauthorized.exception.js'

const SECRET = 'test-secret-key-for-jwt-signing'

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

async function createToken(payload: Record<string, unknown>, secret = SECRET) {
	const secretKey = new TextEncoder().encode(secret)
	return new SignJWT(payload)
		.setProtectedHeader({
			alg: 'HS256',
		})
		.setIssuedAt()
		.sign(secretKey)
}

function createContext(headers: Record<string, string> = {}) {
	const request = {
		headers,
		user: undefined as AccessProfile | undefined,
	}
	const context = {
		request,
		switchToHttp: () => ({
			getRequest: () => request,
		}),
	}
	return context as unknown as ExecutionContext & {
		request: typeof request
	}
}

describe('AuthGuard', () => {
	let guard: AuthGuard
	let profileResolver: Mock<AccessProfileResolver['resolveProfile']>
	let options: AccessOptions

	beforeEach(() => {
		profileResolver = vi
			.fn<AccessProfileResolver['resolveProfile']>()
			.mockResolvedValue(mockProfile)
		options = {
			permissions: {},
			secret: SECRET,
		}
		guard = new AuthGuard(options, {
			resolveProfile: profileResolver,
		})
	})

	it('should throw AccessUnauthorizedException when no authorization header', async () => {
		const executionContext = createContext()
		await expect(guard.canActivate(executionContext)).rejects.toThrow(
			AccessUnauthorizedException,
		)
	})

	it('should throw AccessUnauthorizedException when token is empty', async () => {
		const executionContext = createContext({
			authorization: 'Bearer ',
		})
		await expect(guard.canActivate(executionContext)).rejects.toThrow(
			AccessUnauthorizedException,
		)
	})

	it('should throw AccessUnauthorizedException when token is invalid', async () => {
		const executionContext = createContext({
			authorization: 'Bearer invalid-token',
		})
		await expect(guard.canActivate(executionContext)).rejects.toThrow(
			AccessUnauthorizedException,
		)
	})

	it('should throw AccessUnauthorizedException when token has no user_id', async () => {
		const token = await createToken({
			sub: 'no-user_id-field',
		})
		const executionContext = createContext({
			authorization: `Bearer ${token}`,
		})
		await expect(guard.canActivate(executionContext)).rejects.toThrow(
			AccessUnauthorizedException,
		)
	})

	it('should throw AccessUnauthorizedException when profileResolver returns null', async () => {
		profileResolver.mockResolvedValue(null)
		const token = await createToken({
			user_id: 'user-1',
		})
		const executionContext = createContext({
			authorization: `Bearer ${token}`,
		})
		await expect(guard.canActivate(executionContext)).rejects.toThrow(
			AccessUnauthorizedException,
		)
	})

	it('should set request.user and return true on valid token', async () => {
		const token = await createToken({
			user_id: 'user-1',
		})
		const executionContext = createContext({
			authorization: `Bearer ${token}`,
		})
		const result = await guard.canActivate(executionContext)

		expect(result).toBe(true)
		expect(executionContext.request.user).toEqual(mockProfile)
		expect(profileResolver).toHaveBeenCalledWith('user-1', undefined, undefined)
	})

	it('hands the resolver the sign-in the token carries', async () => {
		const token = await createToken({
			session_id: 'session-1',
			user_id: 'user-1',
		})
		const executionContext = createContext({
			authorization: `Bearer ${token}`,
		})

		await guard.canActivate(executionContext)

		expect(profileResolver).toHaveBeenCalledWith(
			'user-1',
			undefined,
			'session-1',
		)
	})

	it('refuses a token whose sign-in the resolver no longer knows', async () => {
		profileResolver.mockResolvedValueOnce(null)

		const token = await createToken({
			session_id: 'revoked',
			user_id: 'user-1',
		})
		const executionContext = createContext({
			authorization: `Bearer ${token}`,
		})

		await expect(guard.canActivate(executionContext)).rejects.toThrow(
			AccessUnauthorizedException,
		)
	})

	describe('the profile typed by the project schema', () => {
		const profileIdsSchema = z.object({
			organization_id: z
				.string()
				.regex(/^org_[a-z0-9]+$/u)
				.brand<'OrganizationId'>()
				.nullable(),
			session_id: z
				.string()
				.regex(/^ses_[a-z0-9]+$/u)
				.brand<'SessionId'>()
				.optional(),
			user_id: z
				.string()
				.regex(/^usr_[a-z0-9]+$/u)
				.brand<'UserId'>(),
		})

		type TypedProfile = AccessProfile<z.output<typeof profileIdsSchema>>

		const resolved: AccessProfile = {
			client: 'console',
			locale: 'pt-br',
			organization_id: 'org_1',
			organization_role: {
				name: 'Owner',
				permission_ids: [
					'member:read',
				],
				role_id: 'rol_1',
			},
			permission_ids: [],
			session_id: 'ses_1',
			user_id: 'usr_1',
		}

		async function guardedRequest(profile: AccessProfile | null) {
			profileResolver.mockResolvedValue(profile)
			const typedGuard = new AuthGuard(
				{
					...options,
					profileSchema: profileIdsSchema,
				},
				{
					resolveProfile: profileResolver,
				},
			)
			const token = await createToken({
				session_id: 'ses_1',
				user_id: 'usr_1',
			})
			const executionContext = createContext({
				authorization: `Bearer ${token}`,
			})

			return {
				executionContext,
				run: () => typedGuard.canActivate(executionContext),
			}
		}

		it('hands the route the whole profile with the ids the schema validated', async () => {
			const { executionContext, run } = await guardedRequest(resolved)

			await expect(run()).resolves.toBe(true)
			expect(executionContext.request.user).toEqual({
				client: 'console',
				locale: 'pt-br',
				organization_id: 'org_1',
				organization_role: {
					name: 'Owner',
					permission_ids: [
						'member:read',
					],
					role_id: 'rol_1',
				},
				permission_ids: [],
				session_id: 'ses_1',
				user_id: 'usr_1',
			})
			expectTypeOf<TypedProfile['user_id']>().toEqualTypeOf<
				string & z.core.$brand<'UserId'>
			>()
			expectTypeOf<TypedProfile['organization_id']>().toEqualTypeOf<
				(string & z.core.$brand<'OrganizationId'>) | null
			>()
		})

		it('keeps a profile that acts for no organization', async () => {
			const { executionContext, run } = await guardedRequest({
				...resolved,
				organization_id: null,
				organization_role: undefined,
			})

			await expect(run()).resolves.toBe(true)
			expect(executionContext.request.user).toEqual({
				client: 'console',
				locale: 'pt-br',
				organization_id: null,
				organization_role: undefined,
				permission_ids: [],
				session_id: 'ses_1',
				user_id: 'usr_1',
			})
		})

		it('refuses with 401 a profile whose organization id the schema does not accept, and sets no user', async () => {
			const { executionContext, run } = await guardedRequest({
				...resolved,
				organization_id: 'not-an-organization',
			})

			const refusal = await run().catch((error: unknown) => error)

			expect(refusal).toBeInstanceOf(AccessUnauthorizedException)
			expect(refusal).toMatchObject({
				code: 'access.unauthorized',
				message: 'Unauthorized.',
			})
			expect(executionContext.request.user).toBeUndefined()
		})

		it('lets an error of the resolver through, never as a 401', async () => {
			const { executionContext, run } = await guardedRequest(resolved)

			profileResolver.mockRejectedValueOnce(new Error('connection lost'))

			await expect(run()).rejects.toThrow('connection lost')
			expect(executionContext.request.user).toBeUndefined()
		})

		it('refuses with 401 a profile with a malformed person id', async () => {
			const { executionContext, run } = await guardedRequest({
				...resolved,
				user_id: 'usr-UPPER',
			})

			await expect(run()).rejects.toBeInstanceOf(AccessUnauthorizedException)
			expect(executionContext.request.user).toBeUndefined()
		})
	})

	describe('who acts, published to the context', () => {
		@Controller('backoffice/members')
		class BackofficeMembers {}

		@Controller('console/members')
		class ConsoleMembers {}

		async function actorAfter(controller: new () => unknown) {
			resetAccessContextPublisher()
			profileResolver.mockResolvedValue({
				...mockProfile,
				client: controller === BackofficeMembers ? 'backoffice' : 'console',
				session_id: 'ses-1',
			})
			const guarded = new AuthGuard(
				{
					...options,
					audiences: {
						backoffice: {
							clients: [
								'backoffice',
							],
							operator: true,
							permissions: 'backoffice',
						},
						console: {
							clients: [
								'console',
							],
							permissions: 'console',
						},
					},
				},
				{
					resolveProfile: profileResolver,
				},
			)
			const token = await createToken({
				session_id: 'ses-1',
				user_id: 'user-1',
			})
			const executionContext = createContext({
				authorization: `Bearer ${token}`,
			})
			Object.assign(executionContext, {
				getClass: () => controller,
			})

			return runWithContext(
				{
					correlationId: 'req-1',
				},
				async () => {
					await guarded.canActivate(executionContext)
					return getCurrentContext()?.actor
				},
			)
		}

		it('marks a session on an operator audience as the operator, with its session and client', async () => {
			expect(await actorAfter(BackofficeMembers)).toMatchObject({
				client: 'backoffice',
				id: 'user-1',
				kind: 'operator',
				sessionId: 'ses-1',
			})
		})

		it('leaves a session on any other audience a user', async () => {
			const actor = await actorAfter(ConsoleMembers)

			expect(actor).toMatchObject({
				client: 'console',
				id: 'user-1',
				sessionId: 'ses-1',
			})
			expect(actor).not.toHaveProperty('kind')
		})
	})
})
