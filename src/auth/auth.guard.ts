import {
	type CanActivate,
	type ExecutionContext,
	Inject,
	Injectable,
	Optional,
} from '@nestjs/common'

import {
	ACCESS_OPTIONS,
	ACCESS_PROFILE_RESOLVER,
	ACCESS_REQUIRED_ACTIONS_RESOLVER,
} from '@/access.constants.js'
import { publishProfileToContext } from '@/access.context.js'
import type {
	AccessOptions,
	AccessProfile,
	AccessProfileResolver,
	AccessRequiredActionsResolver,
} from '@/access.types.js'

import {
	admitsAudience,
	audiencesOfController,
	clientsOf,
	isOperatorAudience,
	refusesClient,
	requestAudience,
} from '@/audience/audience.client.js'
import { isOptionalAuthRoute } from '@/auth/optional-auth.js'
import { carriesSession, readAccessToken } from '@/auth/token-source.js'
import { AccessAudienceDeniedException } from '@/exceptions/access-audience-denied.exception.js'
import { AccessUnauthorizedException } from '@/exceptions/access-unauthorized.exception.js'
import {
	assertNoBlockingRequiredActions,
	isPublicRoute,
	pendingRequiredActions,
} from '@/required-actions/required-actions.js'
import { verifyAccessToken } from '@/token/access-token.service.js'

@Injectable()
export class AuthGuard implements CanActivate {
	constructor(
		@Inject(ACCESS_OPTIONS)
		private readonly options: AccessOptions,
		@Inject(ACCESS_PROFILE_RESOLVER)
		private readonly profileResolver: AccessProfileResolver,
		@Optional()
		@Inject(ACCESS_REQUIRED_ACTIONS_RESOLVER)
		private readonly requiredActionsResolver?: AccessRequiredActionsResolver | null,
	) {}

	async canActivate(context: ExecutionContext): Promise<boolean> {
		const request = context.switchToHttp().getRequest()
		const profile = await this.authenticate(context)

		if (!profile) {
			return true
		}

		// Outside the authentication's catch: a pending step is a 403 of its
		// own, and a resolver that fails is the server's failure, never a 401.
		if (this.requiredActionsResolver && !isPublicRoute(context)) {
			const pending = await pendingRequiredActions(
				request,
				profile,
				this.requiredActionsResolver,
			)

			assertNoBlockingRequiredActions(context, pending)
		}

		return true
	}

	/** The profile of the session, or `undefined` for a visitor `@OptionalAuth()` lets in. */
	private async authenticate(
		context: ExecutionContext,
	): Promise<AccessProfile | undefined> {
		const request = context.switchToHttp().getRequest()
		const controller = context.getClass?.()
		const audience = controller
			? requestAudience(
					audiencesOfController(controller),
					String(request.path ?? request.url ?? ''),
				)
			: undefined
		const clients = clientsOf(this.options.audiences, audience)
		const accessToken = readAccessToken(request, this.options, clients)

		if (!accessToken) {
			const isVisitor =
				isOptionalAuthRoute(context) &&
				!carriesSession(request, this.options, clients)

			if (isVisitor) {
				return undefined
			}

			throw new AccessUnauthorizedException()
		}

		// Only the token and the profile's shape answer 401: an error of the
		// resolver is the server's failure and goes up as itself.
		const decoded = await verifyAccessToken(
			accessToken,
			this.options.secret,
		).catch(() => {
			throw new AccessUnauthorizedException()
		})

		const resolved = await this.profileResolver.resolveProfile(
			decoded.user_id,
			decoded.workspace_id,
			decoded.session_id,
		)

		if (!resolved) {
			throw new AccessUnauthorizedException()
		}

		const profile = this.typed(resolved)

		// A session of another app is no session of this one: 401, so the
		// app signs in through its own client, as it does when one expires.
		if (refusesClient(this.options.audiences, audience, profile)) {
			throw new AccessUnauthorizedException()
		}

		// Before the profile is anyone's to read: a refused session never
		// becomes the request's user nor the context's actor.
		const isDenied =
			!isPublicRoute(context) &&
			!admitsAudience(this.options, audience, profile)

		if (isDenied) {
			throw new AccessAudienceDeniedException()
		}

		request.user = profile

		// Also published to the operation's context, so logs, audit columns
		// and traces see the actor without any of them being handed it.
		await publishProfileToContext(profile, {
			operator: isOperatorAudience(this.options.audiences, audience),
		})

		return profile
	}

	/** The profile with its ids validated once, so every route reads typed ids. */
	private typed(resolved: AccessProfile): AccessProfile {
		if (!this.options.profileSchema) {
			return resolved
		}

		try {
			return {
				...resolved,
				...this.options.profileSchema.parse(resolved),
			}
		} catch {
			throw new AccessUnauthorizedException()
		}
	}
}
