import { Controller, Get, SetMetadata, type Type } from '@nestjs/common'
import { Reflector } from '@nestjs/core'
import { Test } from '@nestjs/testing'
import { SignJWT } from 'jose'
import { describe, expect, it, vi } from 'vitest'

import { ACL_KEY } from '@/access.constants.js'
import { AccessModule } from '@/access.module.js'
import type {
	AccessAudiences,
	AccessProfile,
	AccessProfileResolver,
} from '@/access.types.js'

import { AclGuard } from '@/acl/acl.guard.js'
import type { AccessService } from '@/acl/acl.service.js'
import {
	type AccessRouteDeclaration,
	aclMapViolations,
	audienceViolations,
	declarationsOf,
	namespaceOf,
} from '@/audience/audience.check.js'
import {
	audienceOf,
	audiencesOfController,
	refusesClient,
	requestAudience,
} from '@/audience/audience.client.js'
import { AuthGuard } from '@/auth/auth.guard.js'
import { ACL } from '@/decorators/acl.decorator.js'
import { Auth } from '@/decorators/auth.decorator.js'
import { OptionalAuth } from '@/decorators/optional-auth.decorator.js'
import { Public } from '@/decorators/public.decorator.js'
import { AccessUnauthorizedException } from '@/exceptions/access-unauthorized.exception.js'

const SECRET = 'test-secret'

const AUDIENCES: AccessAudiences = {
	auth: {
		public: true,
	},
	checkout: {
		clients: [
			'checkout',
		],
		permissions: 'customer',
	},
	console: {
		clients: [
			'console',
		],
		permissions: 'console',
	},
	management: {
		clients: [
			'management_app',
		],
		permissions: 'console',
	},
	member: {
		clients: [
			'member_app',
		],
		permissions: 'customer',
	},
	webhooks: {
		public: true,
	},
}

function route(
	audience: string,
	permission?: string,
	options: Partial<AccessRouteDeclaration> = {},
): AccessRouteDeclaration {
	return {
		audience,
		authenticated: permission !== undefined,
		permission,
		public: false,
		route: `Controller.${audience}`,
		...options,
	}
}

class NoProfiles implements AccessProfileResolver {
	async resolveProfile() {
		return null
	}
}

@Controller('member/profile')
class MemberProfileController {
	@ACL('customer:profile.read')
	@Get()
	read() {
		return {}
	}
}

@Controller('management/profile')
class ManagementProfileController {
	@ACL('backoffice:profile.read')
	@Get()
	read() {
		return {}
	}
}

@ACL('customer:profile.read')
@Controller('checkout/profile')
class ClassGuardedController {
	@Get()
	read() {
		return {}
	}
}

@Controller('checkout/orders')
class BaseOrdersController {
	@ACL('customer:order.read')
	@Get()
	list() {
		return []
	}

	@Get('drafts')
	drafts() {
		return []
	}
}

@Controller('checkout/orders')
class OrdersController extends BaseOrdersController {}

@Controller([
	'console/profile',
	'management/profile',
])
class SharedProfileController {
	@ACL('console:profile.read')
	@Get()
	read() {
		return {}
	}
}

@Controller('partner/profile')
class UndeclaredAuthController {
	@Auth()
	@Get()
	read() {
		return {}
	}
}

@Controller('member/status')
class UnstatedController {
	@Get()
	read() {
		return {}
	}

	@Public()
	@Get('public')
	open() {
		return {}
	}
}

@Auth()
@Controller('webhooks/app-store')
class GuardedWebhookController {
	@Get()
	receive() {
		return {}
	}
}

@Controller('console/products')
class ProductImpactController {
	@ACL({
		byQuery: 'action',
		keys: {
			delete: 'console:product.delete',
			update: 'console:product.update',
		},
	})
	@Get(':product_id/impact')
	impact() {
		return {}
	}
}

@Controller('console/orders')
class StrayImpactController {
	@ACL({
		byQuery: 'action',
		keys: {
			cancel: 'console:order.cancel',
			refund: 'backoffice:order.refund',
		},
	})
	@Get(':order_id/impact')
	impact() {
		return {}
	}
}

@Controller('webhooks/impact')
class PublicImpactController {
	@ACL({
		byQuery: 'action',
		keys: {
			delete: 'console:product.delete',
		},
	})
	@Get()
	impact() {
		return {}
	}
}

@Controller('console/drafts')
class HandWrittenMapController {
	@SetMetadata(ACL_KEY, {
		byQuery: 'action',
		permission: [],
	})
	@Get(':draft_id/impact')
	impact() {
		return {}
	}
}

@SetMetadata(ACL_KEY, {
	byQuery: '',
	keys: {
		delete: 'console:draft.delete',
	},
	permission: [
		'console:draft.delete',
	],
})
@Controller('console/drafts')
class HandWrittenClassMapController {
	@Get()
	list() {
		return []
	}
}

async function boot(controllers: Type[], audiences?: AccessAudiences) {
	const moduleRef = await Test.createTestingModule({
		controllers,
		imports: [
			AccessModule.register({
				audiences,
				permissions: {},
				profileResolver: NoProfiles,
				secret: SECRET,
			}),
		],
	}).compile()

	await moduleRef.init()

	return moduleRef
}

function violationsOf(...controllers: Type[]): string[] {
	return audienceViolations(controllers.flatMap(declarationsOf), AUDIENCES)
}

@Controller('member')
class UnguardedOptionalController {
	@OptionalAuth()
	@Get('events')
	read() {}
}

describe('audience check', () => {
	it('reads the namespace before the colon, and the audience as the first path segment', () => {
		expect(namespaceOf('customer:profile.read')).toBe('customer')
		expect(audienceOf('/webhooks/stripe')).toBe('webhooks')
	})

	describe('audienceViolations', () => {
		it('accepts a key of the namespace each audience declares, shared by two audiences', () => {
			expect(
				audienceViolations(
					[
						route('checkout', 'customer:profile.read'),
						route('member', 'customer:profile.read'),
						route('console', 'console:role.read'),
						route('management', 'console:role.read'),
					],
					AUDIENCES,
				),
			).toEqual([])
		})

		it('refuses a key outside the namespace its audience declares', () => {
			expect(
				audienceViolations(
					[
						route('member', 'console:profile.read'),
					],
					AUDIENCES,
				),
			).toEqual([
				'Controller.member checks `console:profile.read`, outside the `customer` namespace the `member` audience declares',
			])
		})

		it('refuses an authenticated route or a key on a public audience, and accepts an unguarded one', () => {
			expect(
				audienceViolations(
					[
						route('webhooks', undefined, {
							authenticated: true,
						}),
						route('webhooks', 'customer:order.pay'),
						route('webhooks'),
					],
					AUDIENCES,
				),
			).toEqual([
				'Controller.webhooks authenticates on the public `webhooks` audience — a public audience holds no @ACL and no @Auth()',
				'Controller.webhooks checks `customer:order.pay` on the public `webhooks` audience — a public audience holds no @ACL and no @Auth()',
			])
		})
	})

	describe('a route whose key the query chooses', () => {
		it('declares every key of its map, and no fixed key', () => {
			expect(declarationsOf(ProductImpactController)).toEqual([
				{
					audience: 'console',
					authenticated: true,
					permission: undefined,
					permissions: [
						'console:product.delete',
						'console:product.update',
					],
					public: false,
					route: 'ProductImpactController.impact',
				},
			])
		})

		it('accepts a map whose keys are all of the audience namespace', () => {
			expect(violationsOf(ProductImpactController)).toEqual([])
		})

		it('names each key of the map outside the namespace', () => {
			expect(violationsOf(StrayImpactController)).toEqual([
				'StrayImpactController.impact checks `backoffice:order.refund`, outside the `console` namespace the `console` audience declares',
			])
		})

		it('names every key it checks on a public audience', () => {
			expect(violationsOf(PublicImpactController)).toEqual([
				'PublicImpactController.impact checks `console:product.delete` on the public `webhooks` audience — a public audience holds no @ACL and no @Auth()',
			])
			expect(
				audienceViolations(
					[
						route('webhooks', undefined, {
							authenticated: true,
							permissions: [
								'console:product.delete',
								'console:product.update',
							],
						}),
					],
					AUDIENCES,
				),
			).toEqual([
				'Controller.webhooks checks `console:product.delete`, `console:product.update` on the public `webhooks` audience — a public audience holds no @ACL and no @Auth()',
			])
		})

		it('names a map written by hand that picks no key, on the route or the class', () => {
			expect(aclMapViolations(HandWrittenMapController)).toEqual([
				'HandWrittenMapController.impact: the `action` map names no key',
			])
			expect(aclMapViolations(HandWrittenClassMapController)).toEqual([
				'HandWrittenClassMapController: `byQuery` names no query parameter',
			])
			expect(aclMapViolations(ProductImpactController)).toEqual([])
			expect(aclMapViolations(MemberProfileController)).toEqual([])
		})

		it('stops the boot on such a map even with no audiences declared', async () => {
			await expect(
				boot([
					HandWrittenMapController,
					HandWrittenClassMapController,
				]),
			).rejects.toThrow(
				[
					'[AccessModule] @ACL maps that pick no key:',
					'  HandWrittenMapController.impact: the `action` map names no key',
					'  HandWrittenClassMapController: `byQuery` names no query parameter',
				].join('\n'),
			)
		})

		it('boots a well-formed map with no audiences declared', async () => {
			await expect(
				boot([
					ProductImpactController,
				]),
			).resolves.toBeDefined()
		})

		it('stops the boot on a key outside the namespace', async () => {
			await expect(
				boot(
					[
						StrayImpactController,
					],
					AUDIENCES,
				),
			).rejects.toThrow(
				'StrayImpactController.impact checks `backoffice:order.refund`',
			)
		})
	})

	describe('declared on the class', () => {
		it("reads a class-level @ACL as each route's key", () => {
			expect(declarationsOf(ClassGuardedController)).toEqual([
				{
					audience: 'checkout',
					authenticated: true,
					permission: 'customer:profile.read',
					public: false,
					route: 'ClassGuardedController.read',
				},
			])
		})

		it('has the guard check a class-level @ACL', () => {
			const accessService = {
				canPerformAction: vi.fn(),
			}
			const guard = new AclGuard(
				new Reflector(),
				accessService as unknown as AccessService,
			)
			const profile: AccessProfile = {
				organization_id: null,
				user_id: 'u1',
			}
			const context = {
				getClass: () => ClassGuardedController,
				getHandler: () => ClassGuardedController.prototype.read,
				switchToHttp: () => ({
					getRequest: () => ({
						user: profile,
					}),
				}),
			}

			return guard
				.canActivate(context as never)
				.then(() =>
					expect(accessService.canPerformAction).toHaveBeenCalledWith(
						profile,
						'customer:profile.read',
						undefined,
					),
				)
		})
	})

	it('reads the routes a controller inherits, and refuses the inherited one that states nothing', () => {
		expect(
			declarationsOf(OrdersController).map(({ permission, route }) => [
				route,
				permission,
			]),
		).toEqual([
			[
				'OrdersController.list',
				'customer:order.read',
			],
			[
				'OrdersController.drafts',
				undefined,
			],
		])
		expect(violationsOf(OrdersController)).toEqual([
			'OrdersController.drafts states neither @ACL nor @Public() on the `checkout` audience — every route of an audience with a namespace says who may call it',
		])
	})

	it('checks a controller on every path it serves', () => {
		expect(audiencesOfController(SharedProfileController)).toEqual([
			'console',
			'management',
		])
		expect(violationsOf(SharedProfileController)).toEqual([])
		expect(
			audienceViolations(declarationsOf(SharedProfileController), {
				...AUDIENCES,
				management: {
					clients: [
						'management_app',
					],
					permissions: 'staff',
				},
			}),
		).toEqual([
			'SharedProfileController.read checks `console:profile.read`, outside the `staff` namespace the `management` audience declares',
		])
	})

	it('refuses an audience nobody declared, even under @Auth() alone', () => {
		expect(violationsOf(UndeclaredAuthController)).toEqual([
			'UndeclaredAuthController.read serves the `partner` audience, which `audiences` does not declare — declare it, with its permission namespace or as public',
		])
	})

	it('refuses a route with neither @ACL nor @Public() on an audience with a namespace', () => {
		expect(violationsOf(UnstatedController)).toEqual([
			'UnstatedController.read states neither @ACL nor @Public() on the `member` audience — every route of an audience with a namespace says who may call it',
		])
	})

	describe('the client a session was signed in through', () => {
		const profile = (client?: string): AccessProfile => ({
			client,
			organization_id: null,
			user_id: 'u1',
		})

		it('refuses a session of another client, or none, where the audience names its clients', () => {
			expect(refusesClient(AUDIENCES, 'checkout', profile('checkout'))).toBe(
				false,
			)
			expect(refusesClient(AUDIENCES, 'checkout', profile('console'))).toBe(
				true,
			)
			expect(refusesClient(AUDIENCES, 'management', profile('console'))).toBe(
				true,
			)
			expect(refusesClient(AUDIENCES, 'checkout', profile())).toBe(true)
		})

		it('refuses nothing where nothing is declared, or the audience is public', () => {
			expect(refusesClient(undefined, 'console', profile())).toBe(false)
			expect(refusesClient(AUDIENCES, 'webhooks', profile())).toBe(false)
		})

		it('refuses to boot on an audience with a namespace that names no client', () => {
			expect(
				audienceViolations(
					[
						route('console', 'console:role.read'),
					],
					{
						console: {
							clients: [],
							permissions: 'console',
						},
					},
				),
			).toEqual([
				'Controller.console serves the `console` audience, which names no client — every audience with a namespace names the clients whose sessions it serves',
			])
		})

		it('reads the audience after the version, never a path parameter that spells another one', () => {
			const both = [
				'checkout',
				'member',
			]

			expect(requestAudience(both, '/api/v1/member/items/checkout')).toBe(
				'member',
			)
			expect(requestAudience(both, '/member/items/checkout')).toBe('member')
		})

		it('picks the audience the request reached among those a controller serves', () => {
			expect(
				requestAudience(
					[
						'console',
						'management',
					],
					'/api/v1/management/profile?fields=user',
				),
			).toBe('management')
		})

		it('has the authentication guard answer 401 to a console session on checkout, so the app signs in again', async () => {
			const token = await new SignJWT({
				session_id: 's1',
				user_id: 'u1',
			})
				.setProtectedHeader({
					alg: 'HS256',
				})
				.sign(new TextEncoder().encode(SECRET))
			const guardFor = (client: string) =>
				new AuthGuard(
					{
						audiences: AUDIENCES,
						permissions: {},
						secret: SECRET,
					},
					{
						resolveProfile: async () => profile(client),
					},
				)
			const context = {
				getClass: () => ClassGuardedController,
				switchToHttp: () => ({
					getRequest: () => ({
						headers: {
							authorization: `Bearer ${token}`,
						},
						path: '/api/v1/checkout/profile',
					}),
				}),
			}

			await expect(
				guardFor('console').canActivate(context as never),
			).rejects.toBeInstanceOf(AccessUnauthorizedException)
			await expect(
				guardFor('checkout').canActivate(context as never),
			).resolves.toBe(true)
		})
	})

	it("reads the cookie of the request audience's client, never another app's", async () => {
		const sign = (sessionId: string) =>
			new SignJWT({
				session_id: sessionId,
				user_id: 'u1',
			})
				.setProtectedHeader({
					alg: 'HS256',
				})
				.sign(new TextEncoder().encode(SECRET))
		const consoleToken = await sign('console-session')
		const checkoutToken = await sign('checkout-session')
		const resolveProfile = vi.fn(
			async (_user: string, _workspace?: string, sessionId?: string) => ({
				client: sessionId === 'checkout-session' ? 'checkout' : 'console',
				organization_id: null,
				user_id: 'u1',
			}),
		)
		const guard = new AuthGuard(
			{
				audiences: AUDIENCES,
				cookiePerClient: true,
				permissions: {},
				secret: SECRET,
				tokenSource: 'both',
			},
			{
				resolveProfile,
			},
		)
		const request = {
			headers: {
				cookie: `session_console=${consoleToken}; session_checkout=${checkoutToken}`,
			},
			path: '/api/v1/checkout/profile',
		}

		await guard.canActivate({
			getClass: () => ClassGuardedController,
			switchToHttp: () => ({
				getRequest: () => request,
			}),
		} as never)

		expect(resolveProfile).toHaveBeenCalledWith(
			'u1',
			undefined,
			'checkout-session',
		)
	})

	describe('at boot', () => {
		it('boots when every route keeps to its audience', async () => {
			const moduleRef = await boot(
				[
					MemberProfileController,
				],
				AUDIENCES,
			)

			await moduleRef.close()
		})

		it('refuses to boot on a key outside the namespace, naming the route', async () => {
			await expect(
				boot(
					[
						ManagementProfileController,
					],
					AUDIENCES,
				),
			).rejects.toThrow(
				'ManagementProfileController.read checks `backoffice:profile.read`, outside the `console` namespace the `management` audience declares',
			)
		})

		it.each([
			[
				'of another namespace',
				'backoffice:app.access',
			],
			[
				'with no namespace',
				'app.access',
			],
			[
				'with no action, which no session could hold',
				'console',
			],
			[
				'that is empty',
				'',
			],
		])(
			'refuses to boot on an access key %s, naming the audience',
			async (_, access) => {
				await expect(
					boot([], {
						console: {
							access,
							clients: [
								'console',
							],
							permissions: 'console',
						},
					}),
				).rejects.toThrow(
					`the \`console\` audience asks every session for \`${access}\`, which is no key of the \`console\` namespace it declares`,
				)
			},
		)

		it('boots on an access key of the namespace the audience declares', async () => {
			const moduleRef = await boot(
				[
					MemberProfileController,
				],
				{
					...AUDIENCES,
					member: {
						access: 'customer:app.access',
						clients: [
							'member_app',
						],
						permissions: 'customer',
					},
				},
			)

			await moduleRef.close()
		})

		it('refuses to boot on a guarded public audience', async () => {
			await expect(
				boot(
					[
						GuardedWebhookController,
					],
					AUDIENCES,
				),
			).rejects.toThrow('on the public `webhooks` audience')
		})

		it('refuses to boot on an optional route with no guard, audiences declared or not', async () => {
			await expect(
				boot([
					UnguardedOptionalController,
				]),
			).rejects.toThrow(
				'UnguardedOptionalController.read is @OptionalAuth() with neither @ACL nor @Auth()',
			)
		})

		it('checks nothing when no audience is declared', async () => {
			const moduleRef = await boot([
				ManagementProfileController,
				GuardedWebhookController,
			])

			await moduleRef.close()
		})
	})
})
