import { ValidationError } from '@turystack/exceptions'

/**
 * 400 from the ACL guard on a route whose key is chosen by a query parameter
 * (`@ACL({ byQuery, keys })`): the value is missing, repeated or outside the
 * keys — no key to check, so no `403` that would blame a permission.
 *
 * Guards run before pipes, so the guard reaches the value before the route's
 * query schema does. It answers what that schema answers for the same enum:
 * `AppErrorTransform` (`@turystack/nestjs-server`) serializes it as
 * ```json
 * {
 *   "status_code": 400,
 *   "code": "validation.invalid_payload",
 *   "message": "Invalid payload",
 *   "errors": [{ "code": "invalid_value", "message": "Invalid option: expected one of \"delete\"|\"update\"", "path": "action" }]
 * }
 * ```
 */
export class AccessInvalidChoiceException extends ValidationError {
	static readonly code = 'validation.invalid_payload'

	constructor(parameter: string, choices: readonly string[]) {
		super(
			'Invalid payload',
			{
				errors: [
					{
						code: 'invalid_value',
						message: `Invalid option: expected one of ${choices
							.map((choice) => JSON.stringify(choice))
							.join('|')}`,
						path: parameter,
					},
				],
			},
			AccessInvalidChoiceException.code,
		)
	}
}
