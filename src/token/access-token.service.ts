import { Inject, Injectable } from '@nestjs/common'
import { jwtVerify, SignJWT } from 'jose'

import { ACCESS_OPTIONS } from '@/access.constants.js'
import type { AccessOptions, TokenOptions, TokenPair } from '@/access.types.js'

import { AccessUnauthorizedException } from '@/exceptions/access-unauthorized.exception.js'

/** What a verified access token names: who, and the sign-in and workspace it was minted for. */
export type AccessTokenClaims = {
	session_id?: string
	user_id: string
	workspace_id?: string
}

/**
 * Verifies an access token as `AuthGuard` does — HS256 with `secret`, a
 * `user_id` claim — and returns its claims. Outside a request too: a Lambda
 * authorizer checks the token the app sends to the API with this, then asks
 * the profile resolver whether its session still stands.
 *
 * @throws {AccessUnauthorizedException} on any invalid or expired token.
 */
export async function verifyAccessToken(
	token: string,
	secret: string,
): Promise<AccessTokenClaims> {
	try {
		const { payload } = await jwtVerify(
			token,
			new TextEncoder().encode(secret),
			{
				algorithms: [
					'HS256',
				],
			},
		)

		if (
			typeof payload.user_id !== 'string' ||
			payload.user_id === '' ||
			payload.rt !== undefined
		) {
			throw new AccessUnauthorizedException()
		}

		return {
			user_id: payload.user_id,
			...(typeof payload.session_id === 'string'
				? {
						session_id: payload.session_id,
					}
				: {}),
			...(typeof payload.workspace_id === 'string'
				? {
						workspace_id: payload.workspace_id,
					}
				: {}),
		}
	} catch {
		throw new AccessUnauthorizedException()
	}
}

@Injectable()
export class AccessTokenService {
	private readonly secretKey: Uint8Array

	constructor(
		@Inject(ACCESS_OPTIONS)
		private readonly options: AccessOptions,
	) {
		this.secretKey = new TextEncoder().encode(options.secret)
	}

	/**
	 * Issues an access/refresh pair minted for at most one workspace: pass
	 * `workspaceId` when the user selected a workspace, omit it for
	 * organization-only sessions. Switching workspaces = issuing new tokens.
	 *
	 * `sessionId` names the sign-in a server-side session ledger keeps for
	 * these tokens; the access token carries it as `session_id`, so the
	 * profile resolver can refuse a revoked sign-in before the token expires.
	 *
	 * `workspaceId` and `sessionId` are argument names, so they stay
	 * camelCase; the claims they write into the token are contract fields and
	 * read `workspace_id` and `session_id`.
	 */
	async issueTokens(
		userId: string,
		options?: TokenOptions,
	): Promise<TokenPair> {
		const refreshExpiresIn = this.options.refreshExpiresIn ?? '7d'
		const { access_token, expires_in } = await this.issueAccessToken(
			userId,
			options,
		)

		const refreshToken = await new SignJWT({
			rt: true,
			user_id: userId,
			...this.claims(options),
		})
			.setProtectedHeader({
				alg: 'HS256',
			})
			.setIssuedAt()
			.setExpirationTime(refreshExpiresIn)
			.sign(this.secretKey)

		return {
			access_token,
			expires_in,
			refresh_token: refreshToken,
		}
	}

	/**
	 * The access token alone, for a caller that keeps the refresh credential
	 * itself — an opaque token whose hash a session ledger stores — and so has
	 * no use for a signed refresh token.
	 */
	async issueAccessToken(
		userId: string,
		options?: TokenOptions,
	): Promise<Omit<TokenPair, 'refresh_token'>> {
		const accessExpiresIn = this.options.accessExpiresIn ?? '15m'

		const accessToken = await new SignJWT({
			user_id: userId,
			...this.claims(options),
		})
			.setProtectedHeader({
				alg: 'HS256',
			})
			.setIssuedAt()
			.setExpirationTime(accessExpiresIn)
			.sign(this.secretKey)

		return {
			access_token: accessToken,
			expires_in: this.parseExpiresIn(accessExpiresIn),
		}
	}

	/**
	 * The claims of an access token this service's secret signed — see
	 * {@link verifyAccessToken}.
	 *
	 * @throws {AccessUnauthorizedException} on any invalid or expired token.
	 */
	verifyAccessToken(token: string): Promise<AccessTokenClaims> {
		return verifyAccessToken(token, this.options.secret)
	}

	/** Returns the token subject and the workspace it was minted for, if any. */
	async verifyRefreshToken(token: string): Promise<{
		user_id: string
		workspace_id?: string
	}> {
		try {
			const { payload } = await jwtVerify(token, this.secretKey, {
				algorithms: [
					'HS256',
				],
			})

			if (!payload.rt || typeof payload.user_id !== 'string') {
				throw new AccessUnauthorizedException()
			}

			return {
				user_id: payload.user_id,
				...(typeof payload.workspace_id === 'string'
					? {
							workspace_id: payload.workspace_id,
						}
					: {}),
			}
		} catch {
			throw new AccessUnauthorizedException()
		}
	}

	private claims(options?: TokenOptions): {
		session_id?: string
		workspace_id?: string
	} {
		return {
			...(options?.sessionId
				? {
						session_id: options.sessionId,
					}
				: {}),
			...(options?.workspaceId
				? {
						workspace_id: options.workspaceId,
					}
				: {}),
		}
	}

	private parseExpiresIn(value: string): number {
		const match = value.match(/^(\d+)([smhd])$/)

		if (!match) {
			return 3600
		}

		const amount = Number.parseInt(match[1], 10)
		const unit = match[2]
		const multipliers: Record<string, number> = {
			d: 86400,
			h: 3600,
			m: 60,
			s: 1,
		}

		return amount * (multipliers[unit] ?? 3600)
	}
}
