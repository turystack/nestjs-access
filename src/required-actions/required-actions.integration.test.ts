import type { ExecutionContext } from '@nestjs/common'
import { type ArgumentsHost, Controller, Injectable } from '@nestjs/common'
import { Test } from '@nestjs/testing'
import { AppErrorTransform } from '@turystack/nestjs-server'
import { describe, expect, it, vi } from 'vitest'

import { ACCESS_REQUIRED_ACTIONS_RESOLVER } from '@/access.constants.js'
import { AccessModule } from '@/access.module.js'
import type {
	AccessProfile,
	AccessProfileResolver,
	AccessRequiredAction,
	AccessRequiredActionsResolver,
} from '@/access.types.js'

import { AuthGuard } from '@/auth/auth.guard.js'
import { ACL } from '@/decorators/acl.decorator.js'
import { AllowRequiredActions } from '@/decorators/allow-required-actions.decorator.js'
import { requiredActionsFactory } from '@/decorators/required-actions.decorator.js'
import { AccessTokenService } from '@/token/index.js'

type User = {
	accepted_terms: boolean
	organization_id: string | null
	user_id: string
}

const users = new Map<string, User>([
	[
		'u-new',
		{
			accepted_terms: false,
			organization_id: null,
			user_id: 'u-new',
		},
	],
	[
		'u-ready',
		{
			accepted_terms: true,
			organization_id: 'org-1',
			user_id: 'u-ready',
		},
	],
])

type ProfileWithUser = AccessProfile & {
	accepted_terms: boolean
}

// the project's profile resolver already loads what the pending steps depend on
@Injectable()
class ProfileResolverService implements AccessProfileResolver {
	async resolveProfile(userId: string): Promise<AccessProfile | null> {
		const user = users.get(userId)

		if (!user) {
			return null
		}

		const profile: ProfileWithUser = {
			accepted_terms: user.accepted_terms,
			organization_id: user.organization_id,
			permission_ids: [
				'console:profile.read',
				'console:organization.setup',
				'console:order.read',
			],
			user_id: user.user_id,
		}

		return profile
	}
}

// ...so the second bridge answers from the profile, with no query of its own
@Injectable()
class RequiredActionsResolverService implements AccessRequiredActionsResolver {
	readonly calls = vi.fn()

	async resolveRequiredActions(
		profile: AccessProfile,
	): Promise<AccessRequiredAction[]> {
		this.calls(profile.user_id)
		const pending: AccessRequiredAction[] = []
		const { accepted_terms } = profile as ProfileWithUser

		if (!accepted_terms) {
			pending.push({
				kind: 'accept_terms',
			})
		}

		if (profile.organization_id === null) {
			pending.push({
				kind: 'organization_setup',
			})
		}

		return pending
	}
}

@Controller('console')
class ConsoleController {
	@AllowRequiredActions()
	@ACL('console:profile.read')
	getProfile() {}

	@AllowRequiredActions('organization_setup')
	@ACL('console:organization.setup')
	setUpOrganization() {}

	@ACL('console:order.read')
	listOrders() {}
}

async function setUp() {
	const moduleRef = await Test.createTestingModule({
		controllers: [
			ConsoleController,
		],
		imports: [
			AccessModule.register({
				permissions: {
					console: [
						'profile.read',
						'organization.setup',
						'order.read',
					],
				},
				profileResolver: ProfileResolverService,
				requiredActionsResolver: RequiredActionsResolverService,
				secret: 'integration-secret',
			}),
		],
	}).compile()
	const tokens = moduleRef.get(AccessTokenService)
	const guard = moduleRef.get(AuthGuard)

	async function call(userId: string, handler: keyof ConsoleController) {
		const { access_token } = await tokens.issueTokens(userId)
		const request = {
			headers: {
				authorization: `Bearer ${access_token}`,
			},
		}
		const context = {
			getClass: () => ConsoleController,
			getHandler: () => ConsoleController.prototype[handler],
			switchToHttp: () => ({
				getRequest: () => request,
			}),
		} as unknown as ExecutionContext

		try {
			await guard.canActivate(context)

			return {
				pending: requiredActionsFactory(undefined, context),
				refused: undefined,
			}
		} catch (error) {
			let body: unknown
			const response = {
				headersSent: false,
				json(sent: unknown) {
					body = sent
					return response
				},
				status() {
					return response
				},
			}

			new AppErrorTransform().catch(error, {
				switchToHttp: () => ({
					getResponse: () => response,
				}),
			} as unknown as ArgumentsHost)

			return {
				pending: undefined,
				refused: body,
			}
		}
	}

	return {
		call,
		resolver: moduleRef.get<RequiredActionsResolverService>(
			ACCESS_REQUIRED_ACTIONS_RESOLVER,
		),
	}
}

describe('required actions (integration)', () => {
	it('refuses a blocked route on the wire with the pending list, in the resolver order', async () => {
		const { call } = await setUp()

		expect((await call('u-new', 'listOrders')).refused).toEqual({
			code: 'access.required_action',
			message: 'Complete the pending steps before continuing.',
			required_actions: [
				{
					kind: 'accept_terms',
				},
				{
					kind: 'organization_setup',
				},
			],
			status_code: 403,
		})
	})

	it('serves the profile read with the list it can answer, and follows the order on the step routes', async () => {
		const { call } = await setUp()

		expect((await call('u-new', 'getProfile')).pending).toEqual([
			{
				kind: 'accept_terms',
			},
			{
				kind: 'organization_setup',
			},
		])
		expect((await call('u-new', 'setUpOrganization')).refused).toMatchObject({
			code: 'access.required_action',
		})
	})

	it('lets a person with nothing pending through every route, asking the resolver once per request', async () => {
		const { call, resolver } = await setUp()

		for (const handler of [
			'listOrders',
			'getProfile',
			'setUpOrganization',
		] as const) {
			expect((await call('u-ready', handler)).pending).toEqual([])
		}

		expect(resolver.calls).toHaveBeenCalledTimes(3)
	})
})
