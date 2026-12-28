import { jwtVerify, SignJWT } from 'jose'
import { describe, expect, it } from 'vitest'

import type { AccessOptions } from '@/access.types.js'

import {
	AccessTokenService,
	verifyAccessToken,
} from './access-token.service.js'

import { AccessUnauthorizedException } from '@/exceptions/access-unauthorized.exception.js'

const SECRET = 'test-secret-key-for-jwt-signing'

function createService(
	overrides: Partial<AccessOptions> = {},
): AccessTokenService {
	const options: AccessOptions = {
		permissions: {},
		secret: SECRET,
		...overrides,
	}

	return new AccessTokenService(options)
}

describe('AccessTokenService', () => {
	describe('issueTokens', () => {
		it('should return access_token, refresh_token, and expires_in', async () => {
			const service = createService()
			const result = await service.issueTokens('user-1')

			expect(result).toHaveProperty('access_token')
			expect(result).toHaveProperty('refresh_token')
			expect(result).toHaveProperty('expires_in')
			expect(typeof result.access_token).toBe('string')
			expect(typeof result.refresh_token).toBe('string')
			expect(typeof result.expires_in).toBe('number')
		})

		it('should use default expires_in of 15m (900s)', async () => {
			const service = createService()
			const result = await service.issueTokens('user-1')

			expect(result.expires_in).toBe(900)
		})

		it('should sign access_token with user_id', async () => {
			const service = createService()
			const result = await service.issueTokens('user-1')
			const secretKey = new TextEncoder().encode(SECRET)
			const { payload } = await jwtVerify(result.access_token, secretKey)

			expect(payload.user_id).toBe('user-1')
			expect(payload.rt).toBeUndefined()
		})

		it('should sign refresh_token with user_id and rt flag', async () => {
			const service = createService()
			const result = await service.issueTokens('user-1')
			const secretKey = new TextEncoder().encode(SECRET)
			const { payload } = await jwtVerify(result.refresh_token, secretKey)

			expect(payload.user_id).toBe('user-1')
			expect(payload.rt).toBe(true)
		})

		it('should respect custom accessExpiresIn', async () => {
			const service = createService({
				accessExpiresIn: '30m',
			})
			const result = await service.issueTokens('user-1')

			expect(result.expires_in).toBe(1800)
		})

		it('should fall back to 3600s when the format is outside the s/m/h/d pattern', async () => {
			const service = createService({
				accessExpiresIn: '2 hours',
			})
			const result = await service.issueTokens('user-1')

			expect(result.expires_in).toBe(3600)
		})

		it('should respect custom refreshExpiresIn', async () => {
			const service = createService({
				refreshExpiresIn: '14d',
			})
			const result = await service.issueTokens('user-1')
			const secretKey = new TextEncoder().encode(SECRET)
			const { payload } = await jwtVerify(result.refresh_token, secretKey)

			expect(payload.exp).toBeDefined()
		})
	})

	describe('issueAccessToken', () => {
		it('mints an access token alone, carrying the session it was issued for', async () => {
			const service = createService()
			const result = await service.issueAccessToken('user-1', {
				sessionId: 'session-1',
			})
			const { payload } = await jwtVerify(
				result.access_token,
				new TextEncoder().encode(SECRET),
			)

			expect(result).not.toHaveProperty('refresh_token')
			expect(result.expires_in).toBe(900)
			expect(payload).toMatchObject({
				session_id: 'session-1',
				user_id: 'user-1',
			})
		})

		it('leaves the session claim out when none is given', async () => {
			const service = createService()
			const { access_token } = await service.issueAccessToken('user-1')
			const { payload } = await jwtVerify(
				access_token,
				new TextEncoder().encode(SECRET),
			)

			expect(payload).not.toHaveProperty('session_id')
		})
	})

	describe('verifyAccessToken', () => {
		it('returns the user, the session and the workspace the token was minted for', async () => {
			const service = createService()
			const { access_token } = await service.issueAccessToken('user-1', {
				sessionId: 'ses-1',
				workspaceId: 'wsp-1',
			})

			await expect(service.verifyAccessToken(access_token)).resolves.toEqual({
				session_id: 'ses-1',
				user_id: 'user-1',
				workspace_id: 'wsp-1',
			})
			await expect(verifyAccessToken(access_token, SECRET)).resolves.toEqual({
				session_id: 'ses-1',
				user_id: 'user-1',
				workspace_id: 'wsp-1',
			})
		})

		it('leaves out the claims the token does not carry', async () => {
			const service = createService()
			const { access_token } = await service.issueAccessToken('user-1')

			await expect(service.verifyAccessToken(access_token)).resolves.toEqual({
				user_id: 'user-1',
			})
		})

		it('refuses a token signed with another secret', async () => {
			const { access_token } = await createService({
				secret: 'different-secret-key',
			}).issueAccessToken('user-1')

			await expect(
				createService().verifyAccessToken(access_token),
			).rejects.toThrow(AccessUnauthorizedException)
		})

		it('refuses an expired token', async () => {
			const { access_token } = await createService({
				accessExpiresIn: '0s',
			}).issueAccessToken('user-1')

			await new Promise((resolve) => setTimeout(resolve, 1100))

			await expect(verifyAccessToken(access_token, SECRET)).rejects.toThrow(
				AccessUnauthorizedException,
			)
		})

		it('refuses a token without a user and a string that is no token', async () => {
			const secretKey = new TextEncoder().encode(SECRET)
			const anonymous = await new SignJWT({})
				.setProtectedHeader({
					alg: 'HS256',
				})
				.sign(secretKey)

			await expect(verifyAccessToken(anonymous, SECRET)).rejects.toThrow(
				AccessUnauthorizedException,
			)
			await expect(verifyAccessToken('not-a-token', SECRET)).rejects.toThrow(
				AccessUnauthorizedException,
			)
		})

		it('refuses a refresh token presented as an access token', async () => {
			const service = createService()
			const { refresh_token } = await service.issueTokens('usr_123')

			await expect(verifyAccessToken(refresh_token, SECRET)).rejects.toThrow(
				AccessUnauthorizedException,
			)
		})
	})

	describe('verifyRefreshToken', () => {
		it('should verify a valid refresh token and return user_id', async () => {
			const service = createService()
			const { refresh_token } = await service.issueTokens('user-1')
			const result = await service.verifyRefreshToken(refresh_token)

			expect(result.user_id).toBe('user-1')
		})

		it('should reject an access token (no rt flag)', async () => {
			const service = createService()
			const { access_token } = await service.issueTokens('user-1')

			await expect(service.verifyRefreshToken(access_token)).rejects.toThrow(
				AccessUnauthorizedException,
			)
		})

		it('should reject a token signed with a different secret', async () => {
			const otherService = createService({
				secret: 'different-secret-key',
			})
			const { refresh_token } = await otherService.issueTokens('user-1')
			const service = createService()

			await expect(service.verifyRefreshToken(refresh_token)).rejects.toThrow()
		})

		it('should reject an invalid token string', async () => {
			const service = createService()

			await expect(
				service.verifyRefreshToken('not-a-valid-token'),
			).rejects.toThrow()
		})
	})
})
