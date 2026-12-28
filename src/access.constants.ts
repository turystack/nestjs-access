/** DI token for the access options (secret, permissions, TTLs). */
export const ACCESS_OPTIONS = Symbol('ACCESS_OPTIONS')

/** DI token for the app's {@link AccessProfileResolver} implementation. */
export const ACCESS_PROFILE_RESOLVER = Symbol('ACCESS_PROFILE_RESOLVER')

/** Metadata key used by the @ACL decorator. */
export const ACL_KEY = 'access:acl'

/** Metadata key used by the @Public decorator. */
export const PUBLIC_KEY = 'access:public'

/** Metadata key used by the @OptionalAuth decorator. */
export const OPTIONAL_AUTH_KEY = 'access:optional-auth'

/** DI token for the app's optional {@link AccessRequiredActionsResolver}; `null` when none is registered. */
export const ACCESS_REQUIRED_ACTIONS_RESOLVER = Symbol(
	'ACCESS_REQUIRED_ACTIONS_RESOLVER',
)

/** Metadata key used by the @AllowRequiredActions decorator. */
export const ALLOW_REQUIRED_ACTIONS_KEY = 'access:allow-required-actions'
