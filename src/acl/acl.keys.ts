import type { AccessAclMetadata } from '@/access.types.js'

import { AccessInvalidChoiceException } from '@/exceptions/access-invalid-choice.exception.js'

/**
 * Every key a route's `@ACL` may check: the fixed key alone, or each key of
 * its `byQuery` map once. A permission catalogue, a document of the routes or
 * a gate reads them from here instead of the metadata's shape.
 */
export function aclPermissionsOf(metadata: AccessAclMetadata<never>): string[] {
	const { permission } = metadata

	if (typeof permission === 'string') {
		return [
			permission,
		]
	}

	// Metadata written by hand (`SetMetadata(ACL_KEY, …)`) is read as found.
	return Array.isArray(permission)
		? permission.filter((key): key is string => typeof key === 'string')
		: []
}

/**
 * What is wrong with a `byQuery` map, or `undefined` when it can pick a key:
 * a parameter name, and at least one value, each a non-empty key. `@ACL`
 * refuses such a map when the class is declared; the boot reads it again on
 * every controller, so metadata written by hand (`SetMetadata(ACL_KEY, …)`)
 * fails at startup, never as a 500 on a request.
 */
export function aclMapProblem(metadata: unknown): string | undefined {
	if (typeof metadata !== 'object' || metadata === null) {
		return undefined
	}

	if (!('byQuery' in metadata) && !('keys' in metadata)) {
		return undefined
	}

	const { byQuery, keys } = metadata as {
		byQuery?: unknown
		keys?: unknown
	}

	if (typeof byQuery !== 'string' || byQuery === '') {
		return '`byQuery` names no query parameter'
	}

	if (typeof keys !== 'object' || keys === null || Array.isArray(keys)) {
		return `the \`${byQuery}\` map names no key`
	}

	const values = Object.keys(keys)

	if (values.length === 0) {
		return `the \`${byQuery}\` map names no key`
	}

	const blank = values.filter((value) => {
		const key = (keys as Record<string, unknown>)[value]

		return typeof key !== 'string' || key === ''
	})

	return blank.length > 0
		? `the \`${byQuery}\` map names no key for ${blank.map((value) => `\`${value}\``).join(', ')}`
		: undefined
}

type RequestWithQuery = {
	query?: Record<string, unknown>
}

/**
 * The key this request asks for. A fixed key is itself; a `byQuery` route
 * reads its parameter from the query string and answers the key the value
 * names. A value that is missing, repeated (`?action=a&action=b`) or outside
 * the map — an inherited name like `constructor` included — names no key:
 * `400`, as the route's query schema would.
 */
export function aclPermissionFor(
	metadata: AccessAclMetadata<never>,
	request: unknown,
): string {
	if (!('byQuery' in metadata)) {
		return metadata.permission
	}

	// The boot already refused a broken map; this names it if one slips by.
	const problem = aclMapProblem(metadata)

	if (problem !== undefined) {
		throw new Error(`[ACL] ${problem}`)
	}

	const value = (request as RequestWithQuery).query?.[metadata.byQuery]
	const chosen =
		typeof value === 'string' && Object.hasOwn(metadata.keys, value)
			? metadata.keys[value]
			: undefined

	if (chosen === undefined) {
		throw new AccessInvalidChoiceException(
			metadata.byQuery,
			Object.keys(metadata.keys),
		)
	}

	return chosen
}
