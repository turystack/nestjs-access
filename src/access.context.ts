import type { AccessProfile } from '@/access.types.js'

import { effectiveRoleOf } from '@/acl/acl.scope.js'

/** How the request authenticated, beyond the profile. */
export type AccessContextOptions = {
	/** The session acts as the platform's operator (an `operator` audience). */
	operator?: boolean
}

/** Publishes the authenticated profile into the operation's context. */
export type AccessContextPublisher = (
	profile: AccessProfile,
	options?: AccessContextOptions,
) => void

let publish: AccessContextPublisher | undefined
let resolved = false

/**
 * Resolves `ContextService.setActor` from `@turystack/nestjs-context`.
 *
 * Optional peer, imported lazily and cached: an application that does not
 * propagate context authenticates exactly the same, it just does not stamp the
 * actor on audited writes.
 */
async function resolvePublisher(): Promise<AccessContextPublisher | undefined> {
	if (resolved) {
		return publish
	}

	resolved = true

	try {
		const { getCurrentContext } = await import('@turystack/nestjs-context')

		publish = (profile, options = {}) => {
			const context = getCurrentContext()

			if (!context) {
				return
			}

			// Mutated rather than opened: the entrypoint already opened the scope
			// with the correlation id, and authentication only now knows who is
			// acting. Opening a new one here would sever the chain.
			//
			// `organizationId` and `tenantId` are keys of RequestActor and
			// RequestContext, owned by @turystack/nestjs-context — a foreign
			// contract, so the casing seam belongs on this side of the boundary.
			// A person acting for no organization has no tenant: the keys stay
			// absent rather than naming an empty one.
			const role = effectiveRoleOf(profile)

			context.actor = {
				id: profile.user_id,
				...(profile.organization_id === null
					? {}
					: {
							organizationId: profile.organization_id,
						}),
				...(profile.locale && {
					locale: profile.locale,
				}),
				// The workspace the session acts in confines a team reader to it;
				// without one, the workspaces the person holds a link in bound it.
				...(typeof profile.workspace_id === 'string' && {
					workspaceId: profile.workspace_id,
				}),
				...(profile.workspace_ids !== undefined && {
					workspaceIds: [
						...profile.workspace_ids,
					],
				}),
				// The role the session acts with, as the access check reads it.
				...(role !== undefined && {
					role: {
						name: role.name,
						permissionIds: [
							...role.permission_ids,
						],
						roleId: role.role_id,
					},
				}),
				// Who acted, for the audit trail and every event published after:
				// the session and the client come from the verified token, never
				// from what the request sends.
				...(profile.session_id && {
					sessionId: profile.session_id,
				}),
				...(profile.client && {
					client: profile.client,
				}),
				// absent is a user: only the operator is spelled out
				...(options.operator && {
					kind: 'operator',
				}),
			} as typeof context.actor

			if (profile.organization_id !== null) {
				context.tenantId = profile.organization_id
			}
		}
	} catch {
		publish = undefined
	}

	return publish
}

/**
 * Publishes the authenticated profile so downstream code — logging, auditing,
 * tracing — sees who is acting without receiving it as an argument.
 *
 * No-op outside a context scope, and when the context package is absent.
 */
export async function publishProfileToContext(
	profile: AccessProfile,
	options?: AccessContextOptions,
): Promise<void> {
	const publisher = await resolvePublisher()

	publisher?.(profile, options)
}

/** Test seam — forces the next call to resolve again. */
export function resetAccessContextPublisher(): void {
	publish = undefined
	resolved = false
}
