import type { ExecutionContext } from '@nestjs/common'
import { Reflector } from '@nestjs/core'

import { OPTIONAL_AUTH_KEY } from '@/access.constants.js'

const reflector = new Reflector()

/** Whether the route is declared `@OptionalAuth()`, on the handler or its class. */
export function isOptionalAuthRoute(context: ExecutionContext): boolean {
	const targets = [
		context.getHandler?.(),
		context.getClass?.(),
	].filter((target) => target !== undefined)

	return (
		reflector.getAllAndOverride<boolean | undefined>(
			OPTIONAL_AUTH_KEY,
			targets,
		) === true
	)
}
