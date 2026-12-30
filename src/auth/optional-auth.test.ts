import { Controller, type ExecutionContext, Get } from '@nestjs/common'
import { Reflector } from '@nestjs/core'
import { RequiredActionError } from '@turystack/exceptions'
import { SignJWT } from 'jose'
import { describe, expect, it, vi } from 'vitest'

import type { AccessOptions, AccessProfile } from '@/access.types.js'

import { AclGuard } from '@/acl/acl.guard.js'
import { AccessService } from '@/acl/acl.service.js'
import {
	audienceViolations,
	declarationsOf,
	optionalAuthViolations,
} from '@/audience/audience.check.js'
import { AuthGuard } from '@/auth/auth.guard.js'
import { ACL } from '@/decorators/acl.decorator.js'
import { Auth } from '@/decorators/auth.decorator.js'
import { profileFactory } from '@/decorators/authenticated-profile.decorator.js'
import { OptionalAuth } from '@/decorators/optional-auth.decorator.js'
import { Public } from '@/decorators/public.decorator.js'
import { AccessForbiddenException } from '@/exceptions/access-forbidden.exception.js'
import { AccessUnauthorizedException } from '@/exceptions/access-unauthorized.exception.js'

const SECRET = 'test-secret'

const KEY = 'customer:event.read'

const PERSON: AccessProfile = {
	client: 'member_app',
	organization_id: null,
	permission_ids: [
		KEY,
	],
	user_id: 'user-1',
}

const OPTIONS: AccessOptions = {
	audiences: {
		console: {
			clients: [
				'console',
			],
			permissions: 'console',
		},
		member: {
			clients: [
				'member_app',
			],
			permissions: 'customer',
		},
	},
	cookiePerClient: true,
	permissions: {},
	secret: SECRET,
	tokenSource: 'both',
}

@Controller('member')
class EventController {
	@OptionalAuth()
	@ACL(KEY)
	@Get('events')
	list() {}

	@ACL(KEY)
	@Get('events/mine')
	mine() {}
}

@OptionalAuth()
@Auth()
@Controller('member')
class ClassOptionalController {
	@Get('spots')
	list() {}
}

function tokenOf(
	payload: Record<string, unknown> = {
		user_id: 'user-1',
	},
	expiresAt: number | string = '15m',
) {
	return new SignJWT(payload)
		.setProtectedHeader({
			alg: 'HS256',
		})
		.setExpirationTime(expiresAt)
		.sign(new TextEncoder().encode(SECRET))
}

async function call(
	headers: Record<string, string>,
	{
		controller = EventController,
		handler = EventController.prototype.list,
		options = OPTIONS,
		pending = [],
		profile = PERSON,
	}: {
		controller?: new () => object
		handler?: () => void
		options?: AccessOptions
		pending?: {
			kind: string
		}[]
		profile?: AccessProfile | null
	} = {},
) {
	const request: Record<string, unknown> = {
		headers,
		path: '/api/v1/member/events',
	}
	const context = {
		getClass: () => controller,
		getHandler: () => handler,
		switchToHttp: () => ({
			getRequest: () => request,
		}),
	} as unknown as ExecutionContext
	const resolveProfile = vi.fn().mockResolvedValue(profile)
	const resolveRequiredActions = vi.fn().mockResolvedValue(pending)
	const authGuard = new AuthGuard(
		options,
		{
			resolveProfile,
		},
		{
			resolveRequiredActions,
		},
	)
	const aclGuard = new AclGuard(
		new Reflector(),
		new AccessService(options),
		options,
	)
	const allowed =
		(await authGuard.canActivate(context)) &&
		(await aclGuard.canActivate(context))

	return {
		allowed,
		profile: profileFactory(undefined, context),
		resolveProfile,
		resolveRequiredActions,
	}
}

const EXPIRED = Math.floor(Date.now() / 1000) - 60

describe('@OptionalAuth', () => {
	it.each([
		[
			'no header and no cookie',
			{},
		],
		[
			'only cookies that hold no session',
			{
				cookie: 'theme=dark; session_member_app=',
			},
		],
		[
			"another app's cookies, which this audience does not read",
			{
				cookie: 'session_console=token; refresh_console=token',
			},
		],
	])('lets a visitor in with %s', async (_, headers) => {
		const answer = await call(headers as Record<string, string>)

		expect(answer.allowed).toBe(true)
		expect(answer.profile).toBeUndefined()
		expect(answer.resolveProfile).not.toHaveBeenCalled()
		expect(answer.resolveRequiredActions).not.toHaveBeenCalled()
	})

	it('lets a visitor in when the declaration is on the class', async () => {
		await expect(
			call(
				{},
				{
					controller: ClassOptionalController,
					handler: ClassOptionalController.prototype.list,
				},
			),
		).resolves.toMatchObject({
			allowed: true,
			profile: undefined,
		})
	})

	it.each([
		[
			'a bearer token',
			(token: string) => ({
				authorization: `Bearer ${token}`,
			}),
		],
		[
			'a cookie',
			(token: string) => ({
				cookie: `session_member_app=${token}`,
			}),
		],
	])('serves the person of a valid session sent as %s', async (_, sent) => {
		await expect(call(sent(await tokenOf()))).resolves.toMatchObject({
			allowed: true,
			profile: PERSON,
		})
	})

	describe.each([
		[
			'bearer token',
			(token: string) => ({
				authorization: `Bearer ${token}`,
			}),
		],
		[
			'cookie',
			(token: string) => ({
				cookie: `session_member_app=${token}`,
			}),
		],
	])('a %s that does not hold is 401, never a visitor', (_, sent) => {
		it('expired', async () => {
			const token = await tokenOf(undefined, EXPIRED)

			await expect(call(sent(token))).rejects.toThrow(
				AccessUnauthorizedException,
			)
		})

		it.each([
			'not-a-token',
			'%',
		])('invalid (%s)', async (token) => {
			await expect(call(sent(token))).rejects.toThrow(
				AccessUnauthorizedException,
			)
		})

		it('revoked: the resolver no longer knows the session', async () => {
			await expect(
				call(sent(await tokenOf()), {
					profile: null,
				}),
			).rejects.toThrow(AccessUnauthorizedException)
		})

		it("of another audience's client", async () => {
			await expect(
				call(sent(await tokenOf()), {
					profile: {
						...PERSON,
						client: 'console',
					},
				}),
			).rejects.toThrow(AccessUnauthorizedException)
		})
	})

	it.each([
		[
			'an Authorization header with no token',
			{
				authorization: 'Bearer ',
			},
			OPTIONS,
		],
		[
			'only the refresh cookie an expired session leaves',
			{
				cookie: 'refresh_member_app=opaque',
			},
			OPTIONS,
		],
		[
			'only the refresh cookie, shared by every client',
			{
				cookie: 'refresh=opaque',
			},
			{
				...OPTIONS,
				cookiePerClient: false,
			},
		],
		[
			'only the refresh cookie, under a name of the project',
			{
				cookie: 'renewal=opaque',
			},
			{
				...OPTIONS,
				cookiePerClient: false,
				refreshCookieName: 'renewal',
				tokenSource: 'cookie' as const,
			},
		],
	])('refuses %s', async (_, headers, options) => {
		await expect(
			call(headers as Record<string, string>, {
				options,
			}),
		).rejects.toThrow(AccessUnauthorizedException)
	})

	it('reads no cookie when the token comes from the header alone', async () => {
		await expect(
			call(
				{
					cookie: 'refresh_member_app=opaque',
				},
				{
					options: {
						...OPTIONS,
						tokenSource: 'header',
					},
				},
			),
		).resolves.toMatchObject({
			allowed: true,
		})
	})

	describe('on an audience that asks a key of every session', () => {
		const options: AccessOptions = {
			...OPTIONS,
			audiences: {
				member: {
					access: 'customer:app.access',
					clients: [
						'member_app',
					],
					permissions: 'customer',
				},
			},
		}

		it('still lets a visitor in', async () => {
			await expect(
				call(
					{},
					{
						options,
					},
				),
			).resolves.toMatchObject({
				allowed: true,
				profile: undefined,
			})
		})

		it('refuses a session without the key, never a visitor', async () => {
			await expect(
				call(
					{
						authorization: `Bearer ${await tokenOf()}`,
					},
					{
						options,
					},
				),
			).rejects.toMatchObject({
				code: 'access.audience_denied',
				statusCode: 403,
			})
		})
	})

	it('still refuses a signed-in person without the key', async () => {
		await expect(
			call(
				{
					authorization: `Bearer ${await tokenOf()}`,
				},
				{
					profile: {
						...PERSON,
						permission_ids: [],
					},
				},
			),
		).rejects.toThrow(AccessForbiddenException)
	})

	it('still holds a signed-in person to the pending steps', async () => {
		await expect(
			call(
				{
					authorization: `Bearer ${await tokenOf()}`,
				},
				{
					pending: [
						{
							kind: 'accept_terms',
						},
					],
				},
			),
		).rejects.toThrow(RequiredActionError)
	})

	it('changes nothing on a route without it', async () => {
		await expect(
			call(
				{},
				{
					handler: EventController.prototype.mine,
				},
			),
		).rejects.toThrow(AccessUnauthorizedException)
	})

	describe('at boot', () => {
		it('accepts an optional route that states its key', () => {
			expect(optionalAuthViolations(EventController)).toEqual([])
			expect(optionalAuthViolations(ClassOptionalController)).toEqual([])
			expect(
				audienceViolations(
					declarationsOf(EventController),
					OPTIONS.audiences ?? {},
				),
			).toEqual([])
		})

		it('names each route that contradicts it', () => {
			@Controller('member')
			class BrokenController {
				@OptionalAuth()
				@Get('unguarded')
				unguarded() {}

				@OptionalAuth()
				@Public()
				@ACL(KEY)
				@Get('public')
				open() {}

				@OptionalAuth()
				@ACL(KEY, {
					requireOrganization: true,
				})
				@Get('organization')
				organization() {}
			}

			expect(optionalAuthViolations(BrokenController)).toEqual([
				expect.stringContaining(
					'BrokenController.unguarded is @OptionalAuth() with neither @ACL nor @Auth()',
				),
				expect.stringContaining(
					'BrokenController.open is both @OptionalAuth() and @Public()',
				),
				expect.stringContaining(
					'BrokenController.organization is @OptionalAuth() and requires an organization',
				),
			])
		})
	})
})
