import { SetMetadata } from '@nestjs/common'

import { OPTIONAL_AUTH_KEY } from '@/access.constants.js'

/**
 * Lets a visitor into a guarded route: a request that carries no credential
 * reaches the handler with no profile (`@AuthenticatedProfile()` injects
 * `undefined`), and no permission is checked.
 *
 * A credential that is sent is always verified. An expired, invalid or revoked
 * one, or one of another audience's client, is `401 access.unauthorized` —
 * never a visitor. A valid one goes through the same checks as without this
 * decorator, its `@ACL` key and its pending steps included.
 *
 * It adds no guard, so it goes with `@ACL` or `@Auth()`, on the route or its
 * class; the module refuses to boot otherwise.
 *
 * @example
 * ```ts
 * @OptionalAuth()
 * @ACL('customer:event.read')
 * list(@AuthenticatedProfile() profile: AccessProfile | undefined) {}
 * ```
 */
export const OptionalAuth = () => SetMetadata(OPTIONAL_AUTH_KEY, true)
