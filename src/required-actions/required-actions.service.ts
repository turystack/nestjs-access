import { Inject, Injectable, Optional } from '@nestjs/common'

import { ACCESS_REQUIRED_ACTIONS_RESOLVER } from '@/access.constants.js'
import type {
	AccessProfile,
	AccessRequiredAction,
	AccessRequiredActionsResolver,
} from '@/access.types.js'

import { pendingStepsOf } from '@/required-actions/required-actions.js'

/**
 * Asks the project's `requiredActionsResolver` now, with no request cache —
 * for the two places the guard's list is not the answer:
 *
 * - the sign-in response: sign-in is `@Public()`, so no guard resolved
 *   anything; the orchestrator that completes it builds the profile and calls
 *   `resolve(profile)` to answer `required_actions`;
 * - the route that resolves a step: the list `@RequiredActions()` injects is
 *   the one from the start of the request, before the write; the route answers
 *   what is still pending by reading again.
 *
 * `[]` with no resolver registered. Items with no string `kind` are dropped.
 */
@Injectable()
export class AccessRequiredActionsService {
	constructor(
		@Optional()
		@Inject(ACCESS_REQUIRED_ACTIONS_RESOLVER)
		private readonly resolver?: AccessRequiredActionsResolver | null,
	) {}

	async resolve(profile: AccessProfile): Promise<AccessRequiredAction[]> {
		if (!this.resolver) {
			return []
		}

		return pendingStepsOf(await this.resolver.resolveRequiredActions(profile))
	}
}
