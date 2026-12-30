import type { ArgumentsHost } from '@nestjs/common'
import { HttpException, Logger } from '@nestjs/common'
import {
	AppError,
	ForbiddenError,
	isAppError,
	UnauthorizedError,
	ValidationError,
} from '@turystack/exceptions'
import {
	AppErrorTransform,
	createZodValidationException,
} from '@turystack/nestjs-server'
import { describe, expect, it, vi } from 'vitest'
import { z } from 'zod'

import { AccessAudienceDeniedException } from '@/exceptions/access-audience-denied.exception.js'
import { AccessForbiddenException } from '@/exceptions/access-forbidden.exception.js'
import { AccessInvalidChoiceException } from '@/exceptions/access-invalid-choice.exception.js'
import { AccessUnauthorizedException } from '@/exceptions/access-unauthorized.exception.js'

/**
 * The body the real `AppErrorTransform` of `@turystack/nestjs-server` writes
 * for `error` — the wire, not the instance.
 */
function bodyOf(error: Error): unknown {
	let body: unknown
	const response = {
		headersSent: false,
		json(sent: unknown) {
			body = sent
			return response
		},
		status() {
			return response
		},
	}
	const quiet = [
		vi.spyOn(Logger.prototype, 'debug').mockImplementation(() => undefined),
		vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined),
	]

	new AppErrorTransform().catch(error, {
		switchToHttp: () => ({
			getResponse: () => response,
		}),
	} as unknown as ArgumentsHost)

	for (const spy of quiet) {
		spy.mockRestore()
	}

	return body
}

describe('access exceptions', () => {
	it('answers 401 with the stable code access.unauthorized', () => {
		const error = new AccessUnauthorizedException()

		expect(error).toBeInstanceOf(AccessUnauthorizedException)
		expect(error).toBeInstanceOf(UnauthorizedError)
		expect(error).toBeInstanceOf(AppError)
		expect(isAppError(error)).toBe(true)
		expect(error).not.toBeInstanceOf(HttpException)
		expect(error.statusCode).toBe(401)
		expect(error.code).toBe('access.unauthorized')
		expect(error.message).toBe('Unauthorized.')
		expect(AccessUnauthorizedException.code).toBe('access.unauthorized')
	})

	it('answers 403 with the stable code access.forbidden', () => {
		const error = new AccessForbiddenException()

		expect(error).toBeInstanceOf(AccessForbiddenException)
		expect(error).toBeInstanceOf(ForbiddenError)
		expect(isAppError(error)).toBe(true)
		expect(error.statusCode).toBe(403)
		expect(error.code).toBe('access.forbidden')
		expect(error.message).toBe('You are not authorized to perform this action.')
		expect(AccessForbiddenException.code).toBe('access.forbidden')
	})

	it('answers 403 with the stable code access.audience_denied, apart from a missing permission', () => {
		const error = new AccessAudienceDeniedException()

		expect(error).toBeInstanceOf(ForbiddenError)
		expect(error).not.toBeInstanceOf(AccessForbiddenException)
		expect(isAppError(error)).toBe(true)
		expect(error.statusCode).toBe(403)
		expect(error.code).toBe('access.audience_denied')
		expect(error.message).toBe('You do not have access to this application.')
		expect(AccessAudienceDeniedException.code).toBe('access.audience_denied')
	})

	it('keeps the code when a caller passes its own message', () => {
		const error = new AccessUnauthorizedException('Session expired.')

		expect(error.code).toBe('access.unauthorized')
		expect(error.message).toBe('Session expired.')
	})
})

describe('access exceptions on the wire', () => {
	it.each([
		[
			new AccessUnauthorizedException(),
			{
				code: 'access.unauthorized',
				message: 'Unauthorized.',
				status_code: 401,
			},
		],
		[
			new AccessForbiddenException(),
			{
				code: 'access.forbidden',
				message: 'You are not authorized to perform this action.',
				status_code: 403,
			},
		],
		[
			new AccessAudienceDeniedException(),
			{
				code: 'access.audience_denied',
				message: 'You do not have access to this application.',
				status_code: 403,
			},
		],
	])('answers %s as snake_case status_code', (error, expected) => {
		const body = bodyOf(error)

		expect(body).toEqual(expected)
		expect(body).not.toHaveProperty('statusCode')
	})
})

describe('the choice a query names no key for', () => {
	it('is a 400 ValidationError with the validation code', () => {
		const error = new AccessInvalidChoiceException('action', [
			'delete',
			'update',
		])

		expect(error).toBeInstanceOf(ValidationError)
		expect(isAppError(error)).toBe(true)
		expect(error.statusCode).toBe(400)
		expect(error.code).toBe('validation.invalid_payload')
		expect(AccessInvalidChoiceException.code).toBe('validation.invalid_payload')
	})

	it.each([
		[
			'a value outside the enum',
			{
				action: 'publish',
			},
		],
		[
			'no value',
			{},
		],
	])(
		'answers %s on the wire as the route query schema answers it',
		(_, query) => {
			const schema = z.object({
				action: z.enum([
					'delete',
					'update',
				]),
			})
			const parsed = schema.safeParse(query)

			expect(parsed.success).toBe(false)

			const fromSchema = bodyOf(
				createZodValidationException(parsed.error) as unknown as Error,
			)
			const fromGuard = bodyOf(
				new AccessInvalidChoiceException('action', [
					'delete',
					'update',
				]),
			)

			expect(fromGuard).toEqual(fromSchema)
			expect(fromGuard).toEqual({
				code: 'validation.invalid_payload',
				errors: [
					{
						code: 'invalid_value',
						message: 'Invalid option: expected one of "delete"|"update"',
						path: 'action',
					},
				],
				message: 'Invalid payload',
				status_code: 400,
			})
		},
	)
})
