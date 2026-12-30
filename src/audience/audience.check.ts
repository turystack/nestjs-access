import {
	Inject,
	Injectable,
	type OnApplicationBootstrap,
	type Type,
} from '@nestjs/common'
import { ModulesContainer } from '@nestjs/core'

import {
	ACCESS_OPTIONS,
	ACL_KEY,
	OPTIONAL_AUTH_KEY,
	PUBLIC_KEY,
} from '@/access.constants.js'
import type {
	AccessAclMetadata,
	AccessAudiences,
	AccessOptions,
} from '@/access.types.js'

import { aclMapProblem, aclPermissionsOf } from '@/acl/acl.keys.js'
import { audiencesOfController } from '@/audience/audience.client.js'
import { AuthGuard } from '@/auth/auth.guard.js'

/** Nest's own metadata keys: a route's method and `@UseGuards`' list. */
const METHOD_METADATA = 'method'
const GUARDS_METADATA = '__guards__'

/** One route of a controller, on one of the audiences it serves, as declared. */
export type AccessRouteDeclaration = {
	audience: string
	/** Whether `@Auth()` or `@ACL`, on the route or its class, authenticates it. */
	authenticated: boolean
	/** The fixed key its `@ACL` checks, on the route or its class. */
	permission?: string
	/**
	 * Every key a `byQuery` `@ACL` may check, each key of its map once.
	 * Absent on a fixed key: `permission` alone is read.
	 */
	permissions?: readonly string[]
	/** Whether `@Public()`, on the route or its class, declares it public. */
	public: boolean
	/** `Controller.method`. */
	route: string
}

/** The namespace of a key: what comes before its `:`. */
export function namespaceOf(permission: string): string {
	return permission.split(':')[0] ?? ''
}

/**
 * What the declared audiences refuse in the routes, one sentence per route.
 * Every audience is declared; a public one authenticates nowhere; on one with
 * a namespace, every route states `@ACL` or `@Public()` and every key is of
 * that namespace.
 */
export function audienceViolations(
	routes: readonly AccessRouteDeclaration[],
	audiences: AccessAudiences,
): string[] {
	return routes.flatMap((declaration) => {
		const { audience, authenticated, route } = declaration
		const keys =
			declaration.permissions ??
			(declaration.permission === undefined
				? []
				: [
						declaration.permission,
					])
		const declared = Object.hasOwn(audiences, audience)
			? audiences[audience]
			: undefined

		if (!declared) {
			return [
				`${route} serves the \`${audience}\` audience, which \`audiences\` does not declare — declare it, with its permission namespace or as public`,
			]
		}

		if ('public' in declared) {
			const guarded = authenticated || keys.length > 0

			return guarded
				? [
						`${route} ${keys.length === 0 ? 'authenticates' : `checks ${keys.map((key) => `\`${key}\``).join(', ')}`} on the public \`${audience}\` audience — a public audience holds no @ACL and no @Auth()`,
					]
				: []
		}

		const bindsNoClient = declared.clients.length === 0

		if (bindsNoClient) {
			return [
				`${route} serves the \`${audience}\` audience, which names no client — every audience with a namespace names the clients whose sessions it serves`,
			]
		}

		if (keys.length === 0) {
			return declaration.public
				? []
				: [
						`${route} states neither @ACL nor @Public() on the \`${audience}\` audience — every route of an audience with a namespace says who may call it`,
					]
		}

		return keys
			.filter((key) => namespaceOf(key) !== declared.permissions)
			.map(
				(key) =>
					`${route} checks \`${key}\`, outside the \`${declared.permissions}\` namespace the \`${audience}\` audience declares`,
			)
	})
}

/**
 * Every audience whose `access` is no key of the namespace it declares, one
 * sentence each: no session of the audience could hold it by its own roles,
 * so the audience would refuse everyone.
 */
export function audienceAccessViolations(audiences: AccessAudiences): string[] {
	return Object.entries(audiences).flatMap(([audience, declared]) => {
		if (!('clients' in declared) || declared.access === undefined) {
			return []
		}

		const { access, permissions } = declared
		const isKey =
			namespaceOf(access) === permissions && Boolean(access.split(':')[1])

		return isKey
			? []
			: [
					`the \`${audience}\` audience asks every session for \`${access}\`, which is no key of the \`${permissions}\` namespace it declares`,
				]
	})
}

function hasAuthGuard(target: object): boolean {
	const guards = (Reflect.getMetadata(GUARDS_METADATA, target) ??
		[]) as unknown[]

	return guards.includes(AuthGuard)
}

/** Each route method of a class, its own and those it inherits, once by name. */
function routeHandlers(metatype: Type): [
	string,
	object,
][] {
	const handlers = new Map<string, object>()

	for (
		let prototype = metatype.prototype as object | null;
		prototype && prototype !== Object.prototype;
		prototype = Object.getPrototypeOf(prototype) as object | null
	) {
		for (const name of Object.getOwnPropertyNames(prototype)) {
			const handler = Object.getOwnPropertyDescriptor(prototype, name)?.value
			const isRoute =
				typeof handler === 'function' &&
				Reflect.getMetadata(METHOD_METADATA, handler) !== undefined

			if (name === 'constructor' || handlers.has(name) || !isRoute) {
				continue
			}

			handlers.set(name, handler as object)
		}
	}

	return [
		...handlers,
	]
}

/** Every route of a controller class, on each audience it serves. */
export function declarationsOf(metatype: Type): AccessRouteDeclaration[] {
	const audiences = audiencesOfController(metatype)
	const classAcl = Reflect.getMetadata(ACL_KEY, metatype) as
		| AccessAclMetadata
		| undefined
	const classPublic = Reflect.getMetadata(PUBLIC_KEY, metatype) === true
	const classAuthenticated = hasAuthGuard(metatype)

	return routeHandlers(metatype).flatMap(([name, handler]) => {
		const acl =
			(Reflect.getMetadata(ACL_KEY, handler) as
				| AccessAclMetadata
				| undefined) ?? classAcl
		const authenticated =
			classAuthenticated || hasAuthGuard(handler) || acl !== undefined
		const isPublic =
			classPublic || Reflect.getMetadata(PUBLIC_KEY, handler) === true

		// A fixed key stays in `permission`; a `byQuery` map lists its keys.
		const fixed =
			typeof acl?.permission === 'string' ? acl.permission : undefined
		const byQuery = acl !== undefined && fixed === undefined

		return audiences.map((audience) => ({
			audience,
			authenticated,
			permission: fixed,
			...(byQuery
				? {
						permissions: aclPermissionsOf(acl),
					}
				: {}),
			public: isPublic,
			route: `${metatype.name}.${name}`,
		}))
	})
}

/**
 * Every `@ACL` of a controller — on the class and on each route — whose
 * `byQuery` map could never pick a key, one sentence each. Metadata written
 * by hand skips the decorator's own check; this reads what is stored.
 */
export function aclMapViolations(metatype: Type): string[] {
	const targets: [
		string,
		object,
	][] = [
		[
			metatype.name,
			metatype,
		],
		...routeHandlers(metatype).map(
			([name, handler]): [
				string,
				object,
			] => [
				`${metatype.name}.${name}`,
				handler,
			],
		),
	]

	return targets.flatMap(([where, target]) => {
		const problem = aclMapProblem(Reflect.getMetadata(ACL_KEY, target))

		return problem === undefined
			? []
			: [
					`${where}: ${problem}`,
				]
	})
}

/**
 * Every `@OptionalAuth()` route of a controller whose declaration contradicts
 * it, one sentence each: with no guard no credential is read, `@Public()` says
 * the opposite, and a visitor acts for no organization.
 */
export function optionalAuthViolations(metatype: Type): string[] {
	return routeHandlers(metatype).flatMap(([name, handler]) => {
		const read = (key: string) =>
			Reflect.getMetadata(key, handler) ?? Reflect.getMetadata(key, metatype)

		if (read(OPTIONAL_AUTH_KEY) !== true) {
			return []
		}

		const acl = read(ACL_KEY) as AccessAclMetadata | undefined
		const isGuarded =
			acl !== undefined || hasAuthGuard(handler) || hasAuthGuard(metatype)
		const route = `${metatype.name}.${name}`

		return [
			...(isGuarded
				? []
				: [
						`${route} is @OptionalAuth() with neither @ACL nor @Auth() — no guard would read the credential it accepts`,
					]),
			...(read(PUBLIC_KEY) === true
				? [
						`${route} is both @OptionalAuth() and @Public() — keep the one the route means`,
					]
				: []),
			...(acl?.requireOrganization === true
				? [
						`${route} is @OptionalAuth() and requires an organization, which a visitor never acts for`,
					]
				: []),
		]
	})
}

/**
 * Holds the application's controllers to the audiences `AccessModule`
 * declares, once every module is built: an undeclared audience, a route with
 * neither `@ACL` nor `@Public()`, a key outside its audience's namespace (the
 * audience's own `access` included) or a guard on a public audience stops the
 * boot with every finding named. Before that, and with no `audiences` too, an
 * `@ACL` map that picks no key and an `@OptionalAuth()` its route contradicts
 * do.
 */
@Injectable()
export class AccessAudienceCheck implements OnApplicationBootstrap {
	constructor(
		@Inject(ACCESS_OPTIONS)
		private readonly options: AccessOptions,
		@Inject(ModulesContainer)
		private readonly modules: ModulesContainer,
	) {}

	onApplicationBootstrap(): void {
		const metatypes = new Set<Type>()

		for (const module of this.modules.values()) {
			for (const controller of module.controllers.values()) {
				if (controller.metatype) {
					metatypes.add(controller.metatype as Type)
				}
			}
		}

		// Always, audiences declared or not: a map that picks no key would
		// fail every request it serves.
		const brokenMaps = [
			...metatypes,
		].flatMap(aclMapViolations)

		if (brokenMaps.length > 0) {
			throw new Error(
				[
					'[AccessModule] @ACL maps that pick no key:',
					...brokenMaps.map((violation) => `  ${violation}`),
				].join('\n'),
			)
		}

		const contradictions = [
			...metatypes,
		].flatMap(optionalAuthViolations)

		if (contradictions.length > 0) {
			throw new Error(
				[
					'[AccessModule] @OptionalAuth() routes that contradict it:',
					...contradictions.map((violation) => `  ${violation}`),
				].join('\n'),
			)
		}

		const { audiences } = this.options

		if (!audiences) {
			return
		}

		const strayAccessKeys = audienceAccessViolations(audiences)

		if (strayAccessKeys.length > 0) {
			throw new Error(
				[
					'[AccessModule] audiences whose access key is not of their namespace:',
					...strayAccessKeys.map((violation) => `  ${violation}`),
				].join('\n'),
			)
		}

		const violations = audienceViolations(
			[
				...metatypes,
			].flatMap(declarationsOf),
			audiences,
		)

		if (violations.length > 0) {
			throw new Error(
				[
					'[AccessModule] routes outside the audiences they serve:',
					...violations.map((violation) => `  ${violation}`),
				].join('\n'),
			)
		}
	}
}
