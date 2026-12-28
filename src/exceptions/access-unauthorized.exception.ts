import { UnauthorizedError } from '@turystack/exceptions'

/**
 * 401 from the access guards and token service: a missing, invalid or expired
 * token, or a profile that no longer resolves. An `UnauthorizedError` with the
 * stable code `access.unauthorized`, serialized by `AppErrorTransform` as
 * `{ status_code: 401, code: 'access.unauthorized', message }`.
 */
export class AccessUnauthorizedException extends UnauthorizedError {
	static readonly code = 'access.unauthorized'

	constructor(message = 'Unauthorized.') {
		super(message, undefined, AccessUnauthorizedException.code)
	}
}
