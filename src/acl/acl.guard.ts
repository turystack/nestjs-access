import {
	type CanActivate,
	type ExecutionContext,
	Inject,
	Injectable,
	Optional,
} from '@nestjs/common'
import { Reflector } from '@nestjs/core'

import { ACCESS_OPTIONS, ACL_KEY } from '@/access.constants.js'
import type {
	AccessAclMetadata,
	AccessOptions,
	AccessProfile,
} from '@/access.types.js'

import { aclPermissionFor } from './acl.keys.js'
import { actsForWholeOrganization, admitsWorkspace } from './acl.scope.js'
import { AccessService } from './acl.service.js'

import { isOptionalAuthRoute } from '@/auth/optional-auth.js'
import { AccessForbiddenException } from '@/exceptions/access-forbidden.exception.js'

/** The body field a write names its workspace by. */
const WORKSPACE_FIELD = 'workspace_id'

@Injectable()
export class AclGuard implements CanActivate {
	constructor(
		@Inject(Reflector)
		private readonly reflector: Reflector,
		@Inject(AccessService)
		private readonly accessService: AccessService,
		@Optional()
		@Inject(ACCESS_OPTIONS)
		private readonly options?: AccessOptions,
	) {}

	async canActivate(context: ExecutionContext): Promise<boolean> {
		const aclMetadata = this.reflector.getAllAndOverride<
			AccessAclMetadata | undefined
		>(ACL_KEY, [
			context.getHandler(),
			context.getClass(),
		])

		if (!aclMetadata) {
			return true
		}

		const request = context.switchToHttp().getRequest()
		const profile: AccessProfile = request.user

		// `AuthGuard` ran first and refused every credential that does not hold:
		// no profile here is a visitor, on a route that admits one.
		if (!profile) {
			return isOptionalAuthRoute(context)
		}

		// A `byQuery` route checks the key of the action the request names; a
		// value that names none is a 400 before any permission is read.
		const permission = aclPermissionFor(aclMetadata, request)
		const aclContext = aclMetadata.getContext?.(request)

		this.accessService.canPerformAction(profile, permission, aclContext)

		// After the key: a session without it still reads `access.forbidden`.
		const outsideOrganization =
			aclMetadata.requireOrganization === true &&
			(profile.organization_id ?? null) === null

		if (outsideOrganization) {
			throw (
				this.options?.organizationRequiredError?.() ??
				new AccessForbiddenException()
			)
		}

		const outsideWholeOrganization =
			aclMetadata.organizationWide === true &&
			!actsForWholeOrganization(profile)

		if (outsideWholeOrganization) {
			throw (
				this.options?.organizationWideRequiredError?.() ??
				new AccessForbiddenException()
			)
		}

		const outsideWorkspaces = !admitsWorkspace(
			profile,
			workspaceOfBody(request.body),
		)

		if (outsideWorkspaces) {
			throw (
				this.options?.workspaceOutOfScopeError?.() ??
				new AccessForbiddenException()
			)
		}

		return true
	}
}

/** The `workspace_id` a request body names, when it names one. */
function workspaceOfBody(body: unknown): string | undefined {
	const named =
		typeof body === 'object' && body !== null && WORKSPACE_FIELD in body
			? (body as Record<string, unknown>)[WORKSPACE_FIELD]
			: undefined

	return typeof named === 'string' ? named : undefined
}
