import { createParamDecorator, type ExecutionContext } from '@nestjs/common'

import { requiredActionsOf } from '@/required-actions/required-actions.js'

/** Factory behind `@RequiredActions` — exported for testing. */
export const requiredActionsFactory = (_: unknown, context: ExecutionContext) =>
	requiredActionsOf(context.switchToHttp().getRequest())

/**
 * Injects what blocks the person on this request — the list the access guard
 * resolved, `[]` when nothing is pending — so the profile read answers
 * `required_actions` without asking the resolver again.
 */
export const RequiredActions = createParamDecorator(requiredActionsFactory)
