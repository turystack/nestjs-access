import type { Type } from '@nestjs/common'

import type {
	AccessAudiences,
	AccessOptions,
	AccessProfile,
} from '@/access.types.js'

import { holdsPermission } from '@/acl/acl.abilities.js'

/** Nest's own metadata key for `@Controller`'s path. */
const PATH_METADATA = 'path'

/** The audience a controller path serves: its first segment. */
export function audienceOf(path: string): string {
	return path.replace(/^\/+/u, '').split('/')[0] ?? ''
}

/** Every audience a controller serves: the first segment of each of its paths. */
export function audiencesOfController(metatype: Type): string[] {
	const path = Reflect.getMetadata(PATH_METADATA, metatype) as
		| string
		| string[]
		| undefined
	const paths = Array.isArray(path)
		? path
		: [
				path ?? '',
			]

	return [
		...new Set(paths.map(audienceOf)),
	]
}

/**
 * The audience a request reached, among those its controller serves: the
 * segment right after the version (`/api/v1/<audience>/…`), else the first
 * segment of the path that is one of them. Never any segment: a path
 * parameter that spells another audience (`/api/v1/member/items/checkout`)
 * does not move the request to it.
 */
export function requestAudience(
	controllerAudiences: readonly string[],
	requestPath: string,
): string | undefined {
	if (controllerAudiences.length === 1) {
		return controllerAudiences[0]
	}

	// The router matches a path in any case, and so does this: an audience left
	// unread would skip the check of its clients.
	const served = new Map(
		controllerAudiences.map((audience) => [
			audience.toLowerCase(),
			audience,
		]),
	)
	const segments = (requestPath.split('?')[0] ?? '').toLowerCase().split('/')
	const version = segments.findIndex((segment) => /^v\d+$/u.test(segment))
	const afterVersion = version === -1 ? undefined : segments[version + 1]
	const versioned =
		afterVersion === undefined ? undefined : served.get(afterVersion)

	if (versioned !== undefined) {
		return versioned
	}

	const named = segments.find((segment) => served.has(segment))

	return named === undefined ? undefined : served.get(named)
}

/** The clients whose sessions an audience serves; none for a public or undeclared one. */
export function clientsOf(
	audiences: AccessAudiences | undefined,
	audience: string | undefined,
): readonly string[] {
	const declared =
		audiences && audience !== undefined && Object.hasOwn(audiences, audience)
			? audiences[audience]
			: undefined

	return declared && 'clients' in declared ? declared.clients : []
}

/**
 * Whether the audience refuses the session the profile rides on: it names the
 * clients it serves, and the profile's sign-in was made through none of them
 * — or through no client at all. A console token is no checkout token, even
 * where two audiences share a namespace.
 */
export function refusesClient(
	audiences: AccessAudiences | undefined,
	audience: string | undefined,
	profile: AccessProfile,
): boolean {
	const clients = clientsOf(audiences, audience)

	if (clients.length === 0) {
		return false
	}

	return profile.client === undefined || !clients.includes(profile.client)
}

/**
 * Whether the person holds the key the audience asks of every session
 * (`access`); always, where it names none. The guard asks it on each request,
 * and a sign-in asks it with the profile it resolved, before it opens a
 * session the guard would refuse. The client is `refusesClient`'s to check.
 */
export function admitsAudience(
	options: Pick<AccessOptions, 'audiences' | 'permissions'>,
	audience: string | undefined,
	profile: AccessProfile,
): boolean {
	const { audiences, permissions } = options
	const declared =
		audiences && audience !== undefined && Object.hasOwn(audiences, audience)
			? audiences[audience]
			: undefined
	const access = declared && 'clients' in declared ? declared.access : undefined

	return access === undefined || holdsPermission(profile, access, permissions)
}

/** Whether a session on the audience acts as the platform's operator. */
export function isOperatorAudience(
	audiences: AccessAudiences | undefined,
	audience: string | undefined,
): boolean {
	const declared =
		audiences && audience !== undefined && Object.hasOwn(audiences, audience)
			? audiences[audience]
			: undefined

	return Boolean(declared && 'operator' in declared && declared.operator)
}
