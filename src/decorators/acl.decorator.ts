import { applyDecorators, SetMetadata, UseGuards } from '@nestjs/common'

import { ACL_KEY } from '@/access.constants.js'
import type {
	AccessAclByQuery,
	AccessAclContext,
	AccessAclMetadata,
	AccessAclOptions,
} from '@/access.types.js'

import { AclGuard } from '@/acl/acl.guard.js'
import { aclMapProblem } from '@/acl/acl.keys.js'
import { AuthGuard } from '@/auth/auth.guard.js'

/**
 * The metadata of the first argument. A map is checked once, when the class
 * is declared: a route that could never pick a key is a boot error, not a 400
 * on every request.
 */
function permissionMetadataOf(permission: string | AccessAclByQuery):
	| {
			permission: string
	  }
	| ({
			permission: readonly string[]
	  } & AccessAclByQuery) {
	if (typeof permission === 'string') {
		return {
			permission,
		}
	}

	const problem = aclMapProblem(permission)

	if (problem !== undefined) {
		throw new Error(`[ACL] ${problem}`)
	}

	const { byQuery, keys } = permission

	return {
		byQuery,
		keys: {
			...keys,
		},
		permission: [
			...new Set(Object.values(keys)),
		],
	}
}

/**
 * Authenticates the request and checks `permission`. The second argument is
 * either the request-context reader (the original form) or
 * {@link AccessAclOptions} — `{ requireOrganization: true }` refuses a profile
 * that acts for no organization before the handler runs, and
 * `{ organizationWide: true }` also one whose role is held in one workspace
 * alone.
 *
 * The first argument is a fixed key, or {@link AccessAclByQuery} for a route
 * that serves several actions and asks for the key of the one the request
 * names — an impact preview asks for what the action itself asks for:
 *
 * @example
 * ```ts
 * @ACL('console:product.read')
 *
 * // GET products/{product_id}/impact?action=delete → console:product.delete
 * @ACL({
 *   byQuery: 'action',
 *   keys: { delete: 'console:product.delete', update: 'console:product.update' },
 * })
 * ```
 *
 * A value missing or outside `keys` is `400 validation.invalid_payload`
 * (`AccessInvalidChoiceException`); a person without the chosen key is
 * `403 access.forbidden`, as for a fixed key.
 *
 * @throws when the map names no parameter, no key, or a blank key.
 */
export const ACL = <T = {}>(
	permission: string | AccessAclByQuery,
	contextOrOptions?: ((request: T) => AccessAclContext) | AccessAclOptions<T>,
) => {
	const options: AccessAclOptions<T> =
		typeof contextOrOptions === 'function'
			? {
					context: contextOrOptions,
				}
			: (contextOrOptions ?? {})

	return applyDecorators(
		SetMetadata<string, AccessAclMetadata<T>>(ACL_KEY, {
			getContext: options.context,
			...permissionMetadataOf(permission),
			...(options.requireOrganization || options.organizationWide
				? {
						requireOrganization: true,
					}
				: {}),
			...(options.organizationWide
				? {
						organizationWide: true,
					}
				: {}),
		}),
		UseGuards(AuthGuard, AclGuard),
	)
}
