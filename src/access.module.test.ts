import type { ClassProvider, Provider } from '@nestjs/common'
import { Test } from '@nestjs/testing'
import { ConfigModule } from '@turystack/nestjs-config'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { z } from 'zod'

import {
	ACCESS_OPTIONS,
	ACCESS_PROFILE_RESOLVER,
	ACCESS_REQUIRED_ACTIONS_RESOLVER,
} from '@/access.constants.js'
import { AccessModule } from '@/access.module.js'
import type {
	AccessProfileResolver,
	AccessRequiredActionsResolver,
} from '@/access.types.js'

import { AclGuard } from '@/acl/acl.guard.js'
import { AccessService } from '@/acl/acl.service.js'
import { AuthGuard } from '@/auth/auth.guard.js'
import { AccessRequiredActionsService } from '@/required-actions/required-actions.service.js'
import { AccessTokenService } from '@/token/index.js'

class FakeProfileService implements AccessProfileResolver {
	async resolveProfile() {
		return null
	}
}

class FakeRequiredActionsService implements AccessRequiredActionsResolver {
	async resolveRequiredActions() {
		return []
	}
}

const findProvider = (providers: Provider[], token: unknown) =>
	providers.find(
		(provider) =>
			typeof provider === 'object' &&
			'provide' in provider &&
			provider.provide === token,
	)

describe('AccessModule', () => {
	describe('register', () => {
		afterEach(() => {
			vi.unstubAllEnvs()
		})

		it('should expose guards and services globally', () => {
			const dynamicModule = AccessModule.register({
				permissions: {
					user: [
						'read',
					],
				},
				profileResolver: FakeProfileService,
				secret: 'test-secret',
			})

			expect(dynamicModule.module).toBe(AccessModule)
			expect(dynamicModule.global).toBe(true)
			expect(dynamicModule.imports).toEqual([])
			expect(dynamicModule.exports).toEqual([
				ACCESS_OPTIONS,
				// A controller's `@Auth()` builds the guard in the controller's own
				// module, so the resolver has to be visible from there.
				ACCESS_PROFILE_RESOLVER,
				ACCESS_REQUIRED_ACTIONS_RESOLVER,
				AuthGuard,
				AclGuard,
				AccessService,
				AccessTokenService,
				AccessRequiredActionsService,
			])
		})

		it('binds no required-actions resolver unless one is given, and the class when it is', async () => {
			const without = await Test.createTestingModule({
				imports: [
					AccessModule.register({
						permissions: {},
						profileResolver: FakeProfileService,
						secret: 'test-secret',
					}),
				],
			}).compile()
			const withResolver = await Test.createTestingModule({
				imports: [
					AccessModule.register({
						permissions: {},
						profileResolver: FakeProfileService,
						requiredActionsResolver: FakeRequiredActionsService,
						secret: 'test-secret',
					}),
				],
			}).compile()

			expect(without.get(ACCESS_REQUIRED_ACTIONS_RESOLVER)).toBeNull()
			expect(withResolver.get(ACCESS_REQUIRED_ACTIONS_RESOLVER)).toBeInstanceOf(
				FakeRequiredActionsService,
			)
			expect(withResolver.get(ACCESS_OPTIONS)).not.toHaveProperty(
				'requiredActionsResolver',
			)
		})

		it('should strip the resolver and imports out of the options value', async () => {
			const moduleRef = await Test.createTestingModule({
				imports: [
					AccessModule.register({
						accessExpiresIn: '30m',
						permissions: {},
						profileResolver: FakeProfileService,
						secret: 'test-secret',
					}),
				],
			}).compile()

			expect(moduleRef.get(ACCESS_OPTIONS)).toEqual({
				accessExpiresIn: '30m',
				permissions: {},
				secret: 'test-secret',
			})
		})

		it('should bind the resolver class to the resolver token', () => {
			const dynamicModule = AccessModule.register({
				permissions: {},
				profileResolver: FakeProfileService,
				secret: 'test-secret',
			})

			const resolverProvider = findProvider(
				dynamicModule.providers ?? [],
				ACCESS_PROFILE_RESOLVER,
			) as ClassProvider
			expect(resolverProvider.useClass).toBe(FakeProfileService)
		})

		it('should forward imports for the resolver dependencies', () => {
			class UserLibModule {}

			const dynamicModule = AccessModule.register({
				imports: [
					UserLibModule,
				],
				permissions: {},
				profileResolver: FakeProfileService,
				secret: 'test-secret',
			})

			expect(dynamicModule.imports).toEqual([
				UserLibModule,
			])
		})

		it('should resolve options from a config factory', async () => {
			vi.stubEnv('ACCESS_SECRET', 'factory-secret')

			const moduleRef = await Test.createTestingModule({
				imports: [
					ConfigModule.register({
						envFilePath: false,
						schema: {
							ACCESS_SECRET: z.string(),
						},
					}),
					AccessModule.register((config) => ({
						permissions: {
							user: [
								'read',
							],
						},
						profileResolver: FakeProfileService,
						secret: config.get('ACCESS_SECRET') as string,
					})),
				],
			}).compile()

			expect(moduleRef.get(ACCESS_OPTIONS)).toEqual({
				permissions: {
					user: [
						'read',
					],
				},
				secret: 'factory-secret',
			})
			expect(moduleRef.get(ACCESS_PROFILE_RESOLVER)).toBeInstanceOf(
				FakeProfileService,
			)
			expect(moduleRef.get(ACCESS_REQUIRED_ACTIONS_RESOLVER)).toBeNull()
		})

		it('creates the required-actions resolver from a config factory', async () => {
			vi.stubEnv('ACCESS_SECRET', 'factory-secret')

			const moduleRef = await Test.createTestingModule({
				imports: [
					ConfigModule.register({
						envFilePath: false,
						schema: {
							ACCESS_SECRET: z.string(),
						},
					}),
					AccessModule.register((config) => ({
						permissions: {},
						profileResolver: FakeProfileService,
						requiredActionsResolver: FakeRequiredActionsService,
						secret: config.get('ACCESS_SECRET') as string,
					})),
				],
			}).compile()

			expect(moduleRef.get(ACCESS_REQUIRED_ACTIONS_RESOLVER)).toBeInstanceOf(
				FakeRequiredActionsService,
			)
			expect(moduleRef.get(ACCESS_OPTIONS)).not.toHaveProperty(
				'requiredActionsResolver',
			)
		})

		it('should reject a config factory without ConfigModule', async () => {
			await expect(
				Test.createTestingModule({
					imports: [
						AccessModule.register((config) => ({
							permissions: {},
							profileResolver: FakeProfileService,
							secret: config.get('ACCESS_SECRET') as string,
						})),
					],
				}).compile(),
			).rejects.toThrow(
				'requires ConfigModule (@turystack/nestjs-config) to be registered',
			)
		})
	})
})

describe('AccessModule, cookies per client', () => {
	it.each([
		'console app',
		'Console',
	])(
		'refuses to boot on the client id %j, which no cookie name holds',
		async (client) => {
			await expect(
				Test.createTestingModule({
					imports: [
						AccessModule.register({
							audiences: {
								console: {
									clients: [
										client,
									],
									permissions: 'console',
								},
							},
							cookiePerClient: true,
							permissions: {},
							profileResolver: FakeProfileService,
							secret: 'test-secret',
						}),
					],
				}).compile(),
			).rejects.toThrow('cannot be one')
		},
	)

	it('boots on client ids a cookie name holds, and checks nothing without cookies per client', async () => {
		for (const cookiePerClient of [
			true,
			false,
		]) {
			const moduleRef = await Test.createTestingModule({
				imports: [
					AccessModule.register({
						audiences: {
							console: {
								clients: [
									cookiePerClient ? 'console' : 'console app',
								],
								permissions: 'console',
							},
						},
						cookiePerClient,
						permissions: {},
						profileResolver: FakeProfileService,
						secret: 'test-secret',
					}),
				],
			}).compile()

			expect(moduleRef.get(ACCESS_OPTIONS).cookiePerClient).toBe(
				cookiePerClient,
			)
		}
	})
})
