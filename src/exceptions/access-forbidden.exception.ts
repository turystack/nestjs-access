import { ForbiddenError } from '@turystack/exceptions'

/**
 * 403 from the ACL guard and `AccessService`: authenticated, without the
 * permission. A `ForbiddenError` with the stable code `access.forbidden`,
 * serialized by `AppErrorTransform` as
 * `{ status_code: 403, code: 'access.forbidden', message }`.
 */
export class AccessForbiddenException extends ForbiddenError {
	static readonly code = 'access.forbidden'

	constructor(message = 'You are not authorized to perform this action.') {
		super(message, undefined, AccessForbiddenException.code)
	}
}
