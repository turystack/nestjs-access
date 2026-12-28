import { type DynamicModule, Module, type Provider } from '@nestjs/common'
import { ModuleRef } from '@nestjs/core'
import { ConfigService } from '@turystack/nestjs-config'

import {
	ACCESS_OPTIONS,
	ACCESS_PROFILE_RESOLVER,
	ACCESS_REQUIRED_ACTIONS_RESOLVER,
} from '@/access.constants.js'
import type {
	AccessModuleFactoryOptions,
	AccessModuleOptions,
	AccessOptions,
} from '@/access.types.js'

import { AclGuard } from '@/acl/acl.guard.js'
import { AccessService } from '@/acl/acl.service.js'
import { AccessAudienceCheck } from '@/audience/audience.check.js'
import { AuthGuard } from '@/auth/auth.guard.js'
import { AccessRequiredActionsService } from '@/required-actions/required-actions.service.js'
import { AccessTokenService } from '@/token/index.js'

/** Internal token holding the register options, resolved exactly once. */
const ACCESS_RESOLVED_OPTIONS = Symbol('ACCESS_RESOLVED_OPTIONS')

@Module({})
export class AccessModule {
	/**
	 * Registers access globally — once, in the API root. The only bridge to
	 * your project is `profileResolver`: a class implementing
	 * `AccessProfileResolver` (typically a project-level ProfileResolverService backed by
	 * a domain package's repository). It is instantiated via DI, so its
	 * dependencies come from global lib modules or from `imports`.
	 *
	 * The `(config) => options` factory form injects the `ConfigService` from
	 * `@turystack/nestjs-config` at boot. `imports` is only accepted in the plain form:
	 * the module structure is built before the `ConfigService` exists, so in
	 * the factory form the resolver's dependencies must come from global
	 * modules.
	 */
	static register(
		options:
			| AccessModuleOptions
			| ((config: ConfigService) => AccessModuleFactoryOptions),
	): DynamicModule {
		return {
			exports: [
				ACCESS_OPTIONS,
				// `@Auth()` puts the guard on a controller, and Nest builds an
				// enhancer in the *controller's* module — where it resolves from
				// that module plus the global ones. Without this the resolver is
				// invisible there, and the application fails at boot with an
				// unresolved parameter index on a class nobody wrote.
				ACCESS_PROFILE_RESOLVER,
				// The same reason: the guard reads the pending steps from there.
				ACCESS_REQUIRED_ACTIONS_RESOLVER,
				AuthGuard,
				AclGuard,
				AccessService,
				AccessTokenService,
				AccessRequiredActionsService,
			],
			global: true,
			imports: typeof options === 'function' ? [] : (options.imports ?? []),
			module: AccessModule,
			providers: AccessModule._resolveProviders(options),
		}
	}

	private static _resolveOptions(
		optionsOrFactory:
			| AccessModuleOptions
			| ((config: ConfigService) => AccessModuleFactoryOptions),
		config?: ConfigService,
	): AccessModuleFactoryOptions {
		if (typeof optionsOrFactory !== 'function') {
			return optionsOrFactory
		}

		if (!config) {
			throw new Error(
				'[AccessModule] register((config) => ...) requires ConfigModule (@turystack/nestjs-config) to be registered',
			)
		}

		return optionsOrFactory(config)
	}

	/**
	 * With cookies per client, each client names a cookie (`session_<client>`):
	 * an id no cookie name can hold stops the boot, rather than a guard reading
	 * a cookie the OAuth server never writes.
	 */
	private static _checkCookieClients(options: AccessOptions): void {
		if (options.cookiePerClient !== true) {
			return
		}

		for (const audience of Object.values(options.audiences ?? {})) {
			const clients = 'clients' in audience ? audience.clients : []

			for (const client of clients) {
				const fits = /^[a-z0-9_-]+$/u.test(client)

				if (!fits) {
					throw new Error(
						`[AccessModule] cookies per client name a cookie after each client, and ${JSON.stringify(client)} cannot be one — lowercase letters, digits, '_' or '-'`,
					)
				}
			}
		}
	}

	private static _resolveProviders(
		optionsOrFactory:
			| AccessModuleOptions
			| ((config: ConfigService) => AccessModuleFactoryOptions),
	): Provider[] {
		// The resolver binding is structural: in the plain form the class is
		// known at register time and bound via `useClass`, so `imports` can
		// provide its dependencies. In the factory form the class only exists
		// after the options resolve, so it is created through the module's
		// injector (global dependencies only).
		const profileResolverProvider: Provider =
			typeof optionsOrFactory === 'function'
				? {
						inject: [
							ACCESS_RESOLVED_OPTIONS,
							ModuleRef,
						],
						provide: ACCESS_PROFILE_RESOLVER,
						useFactory: (
							options: AccessModuleFactoryOptions,
							moduleRef: ModuleRef,
						) => moduleRef.create(options.profileResolver),
					}
				: {
						provide: ACCESS_PROFILE_RESOLVER,
						useClass: optionsOrFactory.profileResolver,
					}

		// Optional, and `null` when absent: the guard checks nothing then.
		const requiredActionsResolverProvider: Provider =
			typeof optionsOrFactory === 'function'
				? {
						inject: [
							ACCESS_RESOLVED_OPTIONS,
							ModuleRef,
						],
						provide: ACCESS_REQUIRED_ACTIONS_RESOLVER,
						useFactory: (
							options: AccessModuleFactoryOptions,
							moduleRef: ModuleRef,
						) =>
							options.requiredActionsResolver
								? moduleRef.create(options.requiredActionsResolver)
								: null,
					}
				: optionsOrFactory.requiredActionsResolver
					? {
							provide: ACCESS_REQUIRED_ACTIONS_RESOLVER,
							useClass: optionsOrFactory.requiredActionsResolver,
						}
					: {
							provide: ACCESS_REQUIRED_ACTIONS_RESOLVER,
							useValue: null,
						}

		return [
			{
				inject: [
					{
						optional: true,
						token: ConfigService,
					},
				],
				provide: ACCESS_RESOLVED_OPTIONS,
				useFactory: (config?: ConfigService) =>
					AccessModule._resolveOptions(optionsOrFactory, config),
			},
			{
				inject: [
					ACCESS_RESOLVED_OPTIONS,
				],
				provide: ACCESS_OPTIONS,
				useFactory: (options: AccessModuleOptions): AccessOptions => {
					const {
						imports,
						profileResolver,
						requiredActionsResolver,
						...accessOptions
					} = options

					AccessModule._checkCookieClients(accessOptions)

					return accessOptions
				},
			},
			profileResolverProvider,
			requiredActionsResolverProvider,
			AuthGuard,
			AclGuard,
			AccessService,
			AccessTokenService,
			AccessRequiredActionsService,
			AccessAudienceCheck,
		]
	}
}
