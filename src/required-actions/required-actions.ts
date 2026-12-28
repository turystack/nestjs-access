import type { ExecutionContext } from '@nestjs/common'
import { Reflector } from '@nestjs/core'
import { RequiredActionError } from '@turystack/exceptions'

import { ALLOW_REQUIRED_ACTIONS_KEY, PUBLIC_KEY } from '@/access.constants.js'
import type {
	AccessProfile,
	AccessRequiredAction,
	AccessRequiredActionsResolver,
} from '@/access.types.js'

/** What `@AllowRequiredActions` records: the kinds a route runs under, none = any. */
export type AllowRequiredActionsMetadata = {
	kinds: readonly string[]
}

const reflector = new Reflector()

/**
 * The pending list of each request, resolved at most once: `AuthGuard` runs
 * twice on a route that stacks `@Auth()` on the class and `@ACL` on the
 * method, and the param decorator reads it again in the handler. Keyed by the
 * request object, so it is released with it.
 */
const pendingByRequest = new WeakMap<
	object,
	Promise<readonly AccessRequiredAction[]>
>()
const resolvedByRequest = new WeakMap<object, readonly AccessRequiredAction[]>()

/**
 * The items of a resolver's answer that are pending steps: an object with a
 * string `kind`. Anything else — an answer that is no list, an item with no
 * kind — is dropped, never a refusal no one declared.
 */
export function pendingStepsOf(answer: unknown): AccessRequiredAction[] {
	if (!Array.isArray(answer)) {
		return []
	}

	return answer.filter(
		(item): item is AccessRequiredAction =>
			typeof item === 'object' &&
			item !== null &&
			typeof (
				item as {
					kind?: unknown
				}
			).kind === 'string',
	)
}

/** The request's pending list, asking the resolver only the first time. */
export async function pendingRequiredActions(
	request: object,
	profile: AccessProfile,
	resolver: AccessRequiredActionsResolver,
): Promise<readonly AccessRequiredAction[]> {
	let pending = pendingByRequest.get(request)

	if (pending === undefined) {
		pending = resolver.resolveRequiredActions(profile).then((actions) => {
			const list = pendingStepsOf(actions)

			resolvedByRequest.set(request, list)

			return list
		})
		pendingByRequest.set(request, pending)
	}

	return pending
}

/**
 * What blocks the person on this request, as the access guard resolved it —
 * `[]` with no resolver registered, nothing pending, or before the guard ran.
 * The profile read puts it in its `required_actions` without a second query.
 */
export function requiredActionsOf(
	request: object,
): readonly AccessRequiredAction[] {
	return resolvedByRequest.get(request) ?? []
}

/**
 * Whether the route is declared `@Public()`, on the handler or its class. A
 * public method inside an `@Auth()` controller still authenticates (the guard
 * sits on the class), but a pending step never refuses it: a public route is
 * the way out of a blocked product, not into it.
 */
export function isPublicRoute(context: ExecutionContext): boolean {
	const targets = [
		context.getHandler?.(),
		context.getClass?.(),
	].filter((target) => target !== undefined)

	return (
		reflector.getAllAndOverride<boolean | undefined>(PUBLIC_KEY, targets) ===
		true
	)
}

/** The `@AllowRequiredActions` of the handler, else of its controller. */
function allowanceOf(
	context: ExecutionContext,
): AllowRequiredActionsMetadata | undefined {
	const targets = [
		context.getHandler?.(),
		context.getClass?.(),
	].filter((target) => target !== undefined)

	return reflector.getAllAndOverride<AllowRequiredActionsMetadata | undefined>(
		ALLOW_REQUIRED_ACTIONS_KEY,
		targets,
	)
}

/**
 * Refuses the route with `403 access.required_action` while something it does
 * not run under is pending. The whole list goes in the body, in its order,
 * so the client opens the first step — the order the resolver decided.
 */
export function assertNoBlockingRequiredActions(
	context: ExecutionContext,
	pending: readonly AccessRequiredAction[],
): void {
	if (pending.length === 0) {
		return
	}

	const allowance = allowanceOf(context)

	if (allowance !== undefined) {
		const runsUnderAny = allowance.kinds.length === 0
		const runsUnderEvery = pending.every((action) =>
			allowance.kinds.includes(action.kind),
		)

		if (runsUnderAny || runsUnderEvery) {
			return
		}
	}

	throw new RequiredActionError(pending)
}
