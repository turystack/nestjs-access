import type { ExecutionContext } from '@nestjs/common'
import { RequiredActionError } from '@turystack/exceptions'
import { SignJWT } from 'jose'
import { describe, expect, it, vi } from 'vitest'

import type {
	AccessProfile,
	AccessRequiredAction,
	AccessRequiredActionsResolver,
} from '@/access.types.js'

import { AuthGuard } from '@/auth/auth.guard.js'
import { AllowRequiredActions } from '@/decorators/allow-required-actions.decorator.js'
import { Auth } from '@/decorators/auth.decorator.js'
import { Public } from '@/decorators/public.decorator.js'
import { requiredActionsFactory } from '@/decorators/required-actions.decorator.js'
import { AccessUnauthorizedException } from '@/exceptions/access-unauthorized.exception.js'
import { requiredActionsOf } from '@/required-actions/required-actions.js'
import { AccessRequiredActionsService } from '@/required-actions/required-actions.service.js'

const SECRET = 'test-secret-key-for-jwt-signing'

const profile: AccessProfile = {
	organization_id: null,
	user_id: 'user-1',
}

const TERMS: AccessRequiredAction = {
	kind: 'accept_terms',
	version: '2026-12',
}
const SETUP: AccessRequiredAction = {
	kind: 'organization_setup',
}

class GuardedController {
	read() {}

	@AllowRequiredActions()
	profile() {}

	@AllowRequiredActions('organization_setup')
	setUp() {}
}

@Auth()
class MixedController {
	read() {}

	@Public()
	signOut() {}
}

@AllowRequiredActions()
class FreedController {
	read() {}

	@AllowRequiredActions('organization_setup')
	setUp() {}
}

async function bearer(): Promise<Record<string, string>> {
	const token = await new SignJWT({
		user_id: 'user-1',
	})
		.setProtectedHeader({
			alg: 'HS256',
		})
		.setIssuedAt()
		.sign(new TextEncoder().encode(SECRET))

	return {
		authorization: `Bearer ${token}`,
	}
}

async function contextOf(
	controller: new () => object,
	handler: string,
	request?: Record<string, unknown>,
) {
	const target = request ?? {
		headers: await bearer(),
	}

	return {
		context: {
			getClass: () => controller,
			getHandler: () =>
				(controller.prototype as Record<string, unknown>)[handler],
			switchToHttp: () => ({
				getRequest: () => target,
			}),
		} as unknown as ExecutionContext,
		request: target,
	}
}

function guardWith(pending: readonly AccessRequiredAction[] | Error) {
	const resolveRequiredActions = vi.fn<
		AccessRequiredActionsResolver['resolveRequiredActions']
	>(async () => {
		if (pending instanceof Error) {
			throw pending
		}

		return pending
	})
	const guard = new AuthGuard(
		{
			permissions: {},
			secret: SECRET,
		},
		{
			resolveProfile: async () => profile,
		},
		{
			resolveRequiredActions,
		},
	)

	return {
		guard,
		resolveRequiredActions,
	}
}

describe('required actions in AuthGuard', () => {
	it('lets every route through when nothing is pending, and hands the resolver the profile', async () => {
		const { guard, resolveRequiredActions } = guardWith([])
		const { context, request } = await contextOf(GuardedController, 'read')

		await expect(guard.canActivate(context)).resolves.toBe(true)
		expect(resolveRequiredActions).toHaveBeenCalledWith(profile)
		expect(requiredActionsOf(request)).toEqual([])
	})

	it('refuses a route with 403 access.required_action and the whole list, in order', async () => {
		const { guard } = guardWith([
			TERMS,
			SETUP,
		])
		const { context } = await contextOf(GuardedController, 'read')

		const error = await guard
			.canActivate(context)
			.catch((caught: unknown) => caught)

		expect(error).toBeInstanceOf(RequiredActionError)
		expect(error).toMatchObject({
			code: 'access.required_action',
			metadata: {
				required_actions: [
					TERMS,
					SETUP,
				],
			},
			statusCode: 403,
		})
	})

	it('lets a route freed with no kinds run whatever is pending', async () => {
		const { guard } = guardWith([
			TERMS,
			SETUP,
		])
		const { context, request } = await contextOf(GuardedController, 'profile')

		await expect(guard.canActivate(context)).resolves.toBe(true)
		expect(requiredActionsOf(request)).toEqual([
			TERMS,
			SETUP,
		])
	})

	it('lets a route freed for a kind run only while every pending kind is among its own', async () => {
		const onlySetup = guardWith([
			SETUP,
		])
		const both = guardWith([
			TERMS,
			SETUP,
		])

		await expect(
			onlySetup.guard.canActivate(
				(await contextOf(GuardedController, 'setUp')).context,
			),
		).resolves.toBe(true)
		await expect(
			both.guard.canActivate(
				(await contextOf(GuardedController, 'setUp')).context,
			),
		).rejects.toThrow(RequiredActionError)
	})

	it("reads the handler's declaration before its controller's", async () => {
		const { guard } = guardWith([
			TERMS,
		])

		await expect(
			guard.canActivate((await contextOf(FreedController, 'read')).context),
		).resolves.toBe(true)
		await expect(
			guard.canActivate((await contextOf(FreedController, 'setUp')).context),
		).rejects.toThrow(RequiredActionError)
	})

	it('asks the resolver once per request, though the guard runs twice', async () => {
		const { guard, resolveRequiredActions } = guardWith([
			SETUP,
		])
		const { context } = await contextOf(GuardedController, 'profile')

		await guard.canActivate(context)
		await guard.canActivate(context)

		expect(resolveRequiredActions).toHaveBeenCalledTimes(1)
	})

	it('lets a resolver failure through as it is, never as a 401', async () => {
		const failure = new Error('database down')
		const { guard } = guardWith(failure)
		const { context } = await contextOf(GuardedController, 'read')

		await expect(guard.canActivate(context)).rejects.toBe(failure)
	})

	it('reads an answer that is no list as nothing pending', async () => {
		const { guard } = guardWith(
			null as unknown as readonly AccessRequiredAction[],
		)
		const { context } = await contextOf(GuardedController, 'read')

		await expect(guard.canActivate(context)).resolves.toBe(true)
	})

	it('still refuses a request without a token with 401, before any resolver', async () => {
		const { guard, resolveRequiredActions } = guardWith([
			SETUP,
		])
		const { context } = await contextOf(GuardedController, 'read', {
			headers: {},
		})

		await expect(guard.canActivate(context)).rejects.toThrow(
			AccessUnauthorizedException,
		)
		expect(resolveRequiredActions).not.toHaveBeenCalled()
	})

	it('checks nothing and resolves nothing without a resolver', async () => {
		const guard = new AuthGuard(
			{
				permissions: {},
				secret: SECRET,
			},
			{
				resolveProfile: async () => profile,
			},
			null,
		)
		const { context, request } = await contextOf(GuardedController, 'read')

		await expect(guard.canActivate(context)).resolves.toBe(true)
		expect(requiredActionsOf(request)).toEqual([])
	})

	it('hands the handler the resolved list through @RequiredActions', async () => {
		const { guard } = guardWith([
			SETUP,
		])
		const { context } = await contextOf(GuardedController, 'profile')

		await guard.canActivate(context)

		expect(requiredActionsFactory(undefined, context)).toEqual([
			SETUP,
		])
	})
	it('never refuses a @Public() method of an @Auth() controller for a pending step, and still authenticates it', async () => {
		const { guard } = guardWith([
			SETUP,
		])

		await expect(
			guard.canActivate((await contextOf(MixedController, 'signOut')).context),
		).resolves.toBe(true)
		await expect(
			guard.canActivate((await contextOf(MixedController, 'read')).context),
		).rejects.toThrow(RequiredActionError)
		await expect(
			guard.canActivate(
				(
					await contextOf(MixedController, 'signOut', {
						headers: {},
					})
				).context,
			),
		).rejects.toThrow(AccessUnauthorizedException)
	})

	it('drops answered items with no string kind, and refuses nothing when none is left', async () => {
		const { guard } = guardWith([
			{
				kind: 3,
			},
			null,
			'organization_setup',
		] as unknown as AccessRequiredAction[])
		const { context, request } = await contextOf(GuardedController, 'read')

		await expect(guard.canActivate(context)).resolves.toBe(true)
		expect(requiredActionsOf(request)).toEqual([])

		const mixed = guardWith([
			{
				kind: 3,
			},
			SETUP,
		] as unknown as AccessRequiredAction[])
		const refused = await mixed.guard
			.canActivate((await contextOf(GuardedController, 'read')).context)
			.catch((caught: unknown) => caught)

		expect(refused).toMatchObject({
			metadata: {
				required_actions: [
					SETUP,
				],
			},
		})
	})
})

describe('AccessRequiredActionsService', () => {
	it('asks the resolver every time, with no request cache, and drops items with no kind', async () => {
		const resolveRequiredActions = vi
			.fn<AccessRequiredActionsResolver['resolveRequiredActions']>()
			.mockResolvedValueOnce([
				TERMS,
				SETUP,
			])
			.mockResolvedValueOnce([
				{
					kind: 7,
				} as unknown as AccessRequiredAction,
				SETUP,
			])
		const service = new AccessRequiredActionsService({
			resolveRequiredActions,
		})

		await expect(service.resolve(profile)).resolves.toEqual([
			TERMS,
			SETUP,
		])
		await expect(service.resolve(profile)).resolves.toEqual([
			SETUP,
		])
		expect(resolveRequiredActions).toHaveBeenCalledTimes(2)
		expect(resolveRequiredActions).toHaveBeenCalledWith(profile)
	})

	it('answers nothing pending with no resolver registered', async () => {
		await expect(
			new AccessRequiredActionsService(null).resolve(profile),
		).resolves.toEqual([])
		await expect(
			new AccessRequiredActionsService().resolve(profile),
		).resolves.toEqual([])
	})
})
