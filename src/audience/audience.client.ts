import type { Type } from '@nestjs/common'

import type { AccessAudiences, AccessProfile } from '@/access.types.js'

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

	const segments = (requestPath.split('?')[0] ?? '').split('/')
	const version = segments.findIndex((segment) => /^v\d+$/u.test(segment))
	const afterVersion = version === -1 ? undefined : segments[version + 1]
	const versioned =
		afterVersion !== undefined && controllerAudiences.includes(afterVersion)

	if (versioned) {
		return afterVersion
	}

	return segments.find((segment) => controllerAudiences.includes(segment))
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
