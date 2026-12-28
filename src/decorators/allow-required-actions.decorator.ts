import { SetMetadata } from '@nestjs/common'

import { ALLOW_REQUIRED_ACTIONS_KEY } from '@/access.constants.js'

import type { AllowRequiredActionsMetadata } from '@/required-actions/required-actions.js'

/**
 * Frees a route, or a whole controller, from the pending-step refusal
 * (`403 access.required_action`) the access guard answers while the project's
 * `requiredActionsResolver` reports something pending.
 *
 * - No kinds: the route runs whatever is pending — the profile read, the
 *   session, sign-out: what a person needs to see and leave a blocked product.
 * - Kinds: the route runs while every pending kind is among them — the route
 *   that resolves `organization_setup` declares it. With `accept_terms` also
 *   pending and not listed, it is refused, so the person follows the order
 *   the resolver returned.
 *
 * The handler's declaration wins over its controller's.
 *
 * @example
 * @AllowRequiredActions()
 * @ACL('console:profile.read')
 * getProfile() {}
 *
 * @AllowRequiredActions('organization_setup')
 * @ACL('console:organization.setup')
 * setUpOrganization() {}
 */
export const AllowRequiredActions = (...kinds: string[]) =>
	SetMetadata<string, AllowRequiredActionsMetadata>(
		ALLOW_REQUIRED_ACTIONS_KEY,
		{
			kinds,
		},
	)
