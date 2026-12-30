import { ForbiddenError } from '@turystack/exceptions'

/**
 * 403 from the authentication guard: a session of the audience's own client,
 * without the key its `access` asks of everyone. Apart from
 * `access.forbidden`, so the app tells a person it never opens for from one
 * missing a single permission. A `ForbiddenError` with the stable code
 * `access.audience_denied`, serialized by `AppErrorTransform` as
 * `{ status_code: 403, code: 'access.audience_denied', message }`.
 */
export class AccessAudienceDeniedException extends ForbiddenError {
	static readonly code = 'access.audience_denied'

	constructor(message = 'You do not have access to this application.') {
		super(message, undefined, AccessAudienceDeniedException.code)
	}
}
