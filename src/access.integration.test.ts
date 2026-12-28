import {
	Controller,
	type ExecutionContext,
	Injectable,
	Module,
} from '@nestjs/common'
import { Test } from '@nestjs/testing'
import { ForbiddenError } from '@turystack/exceptions'
import { describe, expect, it } from 'vitest'
import { z } from 'zod'

import { ACCESS_PROFILE_RESOLVER } from '@/access.constants.js'
import { AccessModule } from '@/access.module.js'
import type { AccessProfile, AccessProfileResolver } from '@/access.types.js'

import { AclGuard } from '@/acl/acl.guard.js'
import { AccessService } from '@/acl/acl.service.js'
import { AuthGuard } from '@/auth/auth.guard.js'
import { ACL } from '@/decorators/acl.decorator.js'
import { AccessForbiddenException } from '@/exceptions/access-forbidden.exception.js'
import { AccessInvalidChoiceException } from '@/exceptions/access-invalid-choice.exception.js'
import { AccessUnauthorizedException } from '@/exceptions/access-unauthorized.exception.js'
import { AccessTokenService } from '@/token/index.js'

const profile: AccessProfile = {
	organization_id: 'org-1',
	organization_role: {
		name: 'Admin',
		permission_ids: [
			'user:read',
		],
		role_id: 'role-1',
	},
	user_id: 'u1',
}

// a domain package (e.g. domains/identity)
type User = {
	id: string
	organization_id: string
	permission_ids: string[]
}

@Injectable()
class UserRepository {
	async findById(id: string): Promise<User> {
		return {
			id,
			organization_id: 'org-1',
			permission_ids: [
				'user:read',
			],
		}
	}
}

@Module({
	exports: [
		UserRepository,
	],
	providers: [
		UserRepository,
	],
})
class UserLibModule {}

// the project-level resolver — the single bridge between the access lib and the domain libs
@Injectable()
class ProfileResolverService implements AccessProfileResolver {
	constructor(private readonly userRepository: UserRepository) {}

	async resolveProfile(userId: string): Promise<AccessProfile | null> {
		const user = await this.userRepository.findById(userId)
		return user ? this.toProfile(user) : null
	}

	private toProfile(user: User): AccessProfile {
		return {
			organization_id: user.organization_id,
			organization_role: {
				name: 'Admin',
				permission_ids: user.permission_ids,
				role_id: 'role-1',
			},
			user_id: user.id,
		}
	}
}

@Injectable()
class DomainService {
	constructor(
		public readonly accessTokenService: AccessTokenService,
		public readonly accessService: AccessService,
	) {}
}

@Module({
	providers: [
		DomainService,
	],
})
class DomainLibModule {}

describe('AccessModule (integration)', () => {
	it('should wire the resolver through DI and share services app-wide', async () => {
		const moduleRef = await Test.createTestingModule({
			imports: [
				AccessModule.register({
					imports: [
						UserLibModule,
					],
					permissions: {
						user: [
							'read',
							'write',
						],
					},
					profileResolver: ProfileResolverService,
					secret: 'integration-secret',
				}),
				DomainLibModule,
			],
		}).compile()

		// the resolver class was instantiated by DI, with the lib dependency injected
		const resolver = moduleRef.get<AccessProfileResolver>(
			ACCESS_PROFILE_RESOLVER,
		)
		expect(resolver).toBeInstanceOf(ProfileResolverService)
		await expect(resolver.resolveProfile('u1')).resolves.toEqual(profile)

		// domain libs share the app-wide singletons
		const domainService = moduleRef.get(DomainService)
		expect(domainService.accessService).toBeInstanceOf(AccessService)
		expect(domainService.accessTokenService).toBe(
			moduleRef.get(AccessTokenService),
		)

		// real token round-trip — tokens are minted for one workspace
		const tokens = await domainService.accessTokenService.issueTokens('u1', {
			workspaceId: 'ws-1',
		})
		const verified = await domainService.accessTokenService.verifyRefreshToken(
			tokens.refresh_token,
		)
		expect(verified).toEqual({
			user_id: 'u1',
			workspace_id: 'ws-1',
		})

		// acl works against the registered permission catalog
		expect(() =>
			domainService.accessService.canPerformAction(profile, 'user:read', {
				organization_id: 'org-1',
			}),
		).not.toThrow()
	})
})

describe('the typed profile and the organization requirement (integration)', () => {
	const profileIdsSchema = z.object({
		organization_id: z
			.string()
			.regex(/^org_[a-z0-9]+$/u)
			.nullable(),
		session_id: z
			.string()
			.regex(/^ses_[a-z0-9]+$/u)
			.optional(),
		user_id: z.string().regex(/^usr_[a-z0-9]+$/u),
	})

	class OutOfScope extends ForbiddenError {
		constructor() {
			super('Out of scope.', undefined, 'iam.out_of_scope')
		}
	}

	const people = new Map<string, AccessProfile>([
		[
			'usr_team',
			{
				organization_id: 'org_1',
				organization_role: {
					name: 'Owner',
					permission_ids: [
						'member:read',
						'organization:create',
					],
					role_id: 'rol_1',
				},
				user_id: 'usr_team',
			},
		],
		[
			'usr_alone',
			{
				organization_id: null,
				permission_ids: [
					'member:read',
					'organization:create',
				],
				user_id: 'usr_alone',
			},
		],
		[
			'usr_broken',
			{
				organization_id: 'organization-1',
				permission_ids: [
					'organization:create',
				],
				user_id: 'usr_broken',
			},
		],
	])

	@Injectable()
	class PeopleResolver implements AccessProfileResolver {
		async resolveProfile(userId: string): Promise<AccessProfile | null> {
			return people.get(userId) ?? null
		}
	}

	@Controller('console')
	class MembersController {
		@ACL('member:read', {
			requireOrganization: true,
		})
		listMembers() {}

		@ACL('organization:create')
		createOrganization() {}
	}

	async function call(userId: string, handler: keyof MembersController) {
		const moduleRef = await Test.createTestingModule({
			controllers: [
				MembersController,
			],
			imports: [
				AccessModule.register({
					organizationRequiredError: () => new OutOfScope(),
					permissions: {
						member: [
							'read',
						],
						organization: [
							'create',
						],
					},
					profileResolver: PeopleResolver,
					profileSchema: profileIdsSchema,
					secret: 'integration-secret',
				}),
			],
		}).compile()
		const { access_token } = await moduleRef
			.get(AccessTokenService)
			.issueTokens(userId)
		const request: {
			headers: Record<string, string>
			user?: AccessProfile
		} = {
			headers: {
				authorization: `Bearer ${access_token}`,
			},
		}
		const context = {
			getClass: () => MembersController,
			getHandler: () => MembersController.prototype[handler],
			switchToHttp: () => ({
				getRequest: () => request,
			}),
		} as unknown as ExecutionContext

		try {
			await moduleRef.get(AuthGuard).canActivate(context)
			await moduleRef.get(AclGuard).canActivate(context)

			return {
				refused: undefined,
				user: request.user,
			}
		} catch (error) {
			return {
				refused: error as {
					code?: string
					statusCode?: number
				},
				user: request.user,
			}
		}
	}

	it('hands a route that requires an organization the profile of a team session', async () => {
		const outcome = await call('usr_team', 'listMembers')

		expect(outcome).toEqual({
			refused: undefined,
			user: {
				organization_id: 'org_1',
				organization_role: {
					name: 'Owner',
					permission_ids: [
						'member:read',
						'organization:create',
					],
					role_id: 'rol_1',
				},
				user_id: 'usr_team',
			},
		})
	})

	it('refuses a session with no organization on that route with the project code', async () => {
		const { refused } = await call('usr_alone', 'listMembers')

		expect(refused).toBeInstanceOf(OutOfScope)
		expect(refused).toMatchObject({
			code: 'iam.out_of_scope',
			message: 'Out of scope.',
		})
	})

	it('lets the same session through a route that requires no organization', async () => {
		const outcome = await call('usr_alone', 'createOrganization')

		expect(outcome).toEqual({
			refused: undefined,
			user: {
				organization_id: null,
				permission_ids: [
					'member:read',
					'organization:create',
				],
				user_id: 'usr_alone',
			},
		})
	})

	it('refuses with 401 a profile whose organization id is malformed, before any route', async () => {
		const outcome = await call('usr_broken', 'createOrganization')

		expect(outcome.refused).toBeInstanceOf(AccessUnauthorizedException)
		expect(outcome.refused).toMatchObject({
			code: 'access.unauthorized',
		})
		expect(outcome.user).toBeUndefined()
	})
})

describe('an impact route authorized by the action it previews (integration)', () => {
	// An editor may update a product, never delete it; the read key alone
	// opens no impact.
	const people = new Map<string, AccessProfile>([
		[
			'usr_editor',
			{
				organization_id: 'org_1',
				organization_role: {
					name: 'Editor',
					permission_ids: [
						'console:product.read',
						'console:product.update',
					],
					role_id: 'rol_editor',
				},
				user_id: 'usr_editor',
			},
		],
		[
			'usr_reader',
			{
				organization_id: 'org_1',
				organization_role: {
					name: 'Reader',
					permission_ids: [
						'console:product.read',
					],
					role_id: 'rol_reader',
				},
				user_id: 'usr_reader',
			},
		],
	])

	@Injectable()
	class PeopleResolver implements AccessProfileResolver {
		async resolveProfile(userId: string): Promise<AccessProfile | null> {
			return people.get(userId) ?? null
		}
	}

	@Controller('console/products')
	class ProductsController {
		@ACL({
			byQuery: 'action',
			keys: {
				delete: 'console:product.delete',
				update: 'console:product.update',
			},
		})
		impact() {}

		@ACL('console:product.read')
		read() {}
	}

	async function call(
		userId: string,
		handler: keyof ProductsController,
		query: Record<string, unknown>,
	) {
		const moduleRef = await Test.createTestingModule({
			controllers: [
				ProductsController,
			],
			imports: [
				AccessModule.register({
					permissions: {},
					profileResolver: PeopleResolver,
					secret: 'integration-secret',
				}),
			],
		}).compile()
		const { access_token } = await moduleRef
			.get(AccessTokenService)
			.issueTokens(userId)
		const request = {
			headers: {
				authorization: `Bearer ${access_token}`,
			},
			query,
		}
		const context = {
			getClass: () => ProductsController,
			getHandler: () => ProductsController.prototype[handler],
			switchToHttp: () => ({
				getRequest: () => request,
			}),
		} as unknown as ExecutionContext

		try {
			await moduleRef.get(AuthGuard).canActivate(context)
			return await moduleRef.get(AclGuard).canActivate(context)
		} catch (error) {
			return error
		}
	}

	it('lets the editor preview an update', async () => {
		await expect(
			call('usr_editor', 'impact', {
				action: 'update',
			}),
		).resolves.toBe(true)
	})

	it('refuses the editor a delete preview with 403: the key of the action, not of the read', async () => {
		const refusal = await call('usr_editor', 'impact', {
			action: 'delete',
		})

		expect(refusal).toBeInstanceOf(AccessForbiddenException)
		expect(refusal).toMatchObject({
			code: 'access.forbidden',
			statusCode: 403,
		})
	})

	it('refuses a reader every preview, though the reader may read the product', async () => {
		await expect(call('usr_reader', 'read', {})).resolves.toBe(true)
		await expect(
			call('usr_reader', 'impact', {
				action: 'update',
			}),
		).resolves.toBeInstanceOf(AccessForbiddenException)
	})

	it('answers 400 to an action the route does not serve, never a 403', async () => {
		const refusal = await call('usr_editor', 'impact', {
			action: 'archive',
		})

		expect(refusal).toBeInstanceOf(AccessInvalidChoiceException)
		expect(refusal).toMatchObject({
			code: 'validation.invalid_payload',
			statusCode: 400,
		})
	})

	it('keeps a fixed key deaf to the query', async () => {
		await expect(
			call('usr_reader', 'read', {
				action: 'delete',
			}),
		).resolves.toBe(true)
	})
})
