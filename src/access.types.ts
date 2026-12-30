import type { ModuleMetadata, Type } from '@nestjs/common'

export type AccessRole = {
	role_id: string
	name: string
	permission_ids: string[]
}

export type AccessWorkspaceRole = AccessRole & {
	workspace_id: string
}

/**
 * One central organization, N workspaces. A session acts in at most one
 * workspace (`workspace_id`), so the profile carries at most one role of each
 * kind:
 * - `organization_role` — the user's role in the organization as a whole
 *   (their link to the organization)
 * - `workspace_role` — the user's role in the workspace the session acts in
 *   (their link to that workspace)
 *
 * The session acts with one of them (`effectiveRoleOf`): `workspace_role` in a
 * workspace, `organization_role` without one. `organization_role` also says
 * the person may act on the organization itself (`organizationWide`).
 * `workspace_ids` lists the workspaces where the person holds a link: a
 * session of the whole organization reads their rows alone.
 *
 * `organization_id` is null for a person who acts for no organization — an
 * end customer, a member of none. Such a profile holds no role; what it may do
 * is `permission_ids`, the person's own grants, which no role holds and no
 * organization scopes. An operation they open checks the row is the person's.
 *
 * The ids are typed by `TIds`: a project that registers a `profileSchema`
 * hands the guard its own id types (`AccessProfile<z.output<typeof schema>>`),
 * and the controller reads `profile.user_id` already validated — no parse.
 */
export type AccessProfile<TIds extends AccessProfileIds = AccessProfileIds> =
	TIds & {
		organization_role?: AccessRole
		workspace_role?: AccessWorkspaceRole
		/** The workspaces of the organization where the person holds a live link. */
		workspace_ids?: readonly string[]
		/** Grants the person holds as themselves, in no role and no organization. */
		permission_ids?: string[]
		/**
		 * The OAuth client that sign-in was made through. An audience that names
		 * its `clients` refuses a profile without one of them.
		 */
		client?: string
		/**
		 * The person's preferred locale (`pt-br`), from their profile. Published
		 * as the context actor's `locale`: content reads in it when the request
		 * names none with `x-locale`.
		 */
		locale?: string
	}

/** The ids a profile carries — strings until a `profileSchema` types them. */
export type AccessProfileIds = {
	user_id: string
	organization_id: string | null
	/**
	 * The workspace the session acts in, inside `organization_id`. Null or
	 * absent: the session acts for the whole organization. A route reads it
	 * as the workspace the request acts in; the session acts there with
	 * `workspace_role` (`effectiveRoleOf`).
	 */
	workspace_id?: string | null
	/**
	 * The sign-in the request rides on, when the token was minted for one a
	 * session ledger keeps. Absent on a token minted without a session.
	 */
	session_id?: string
}

/**
 * The profile of a route declared with `@ACL(key, { requireOrganization: true })`:
 * the guard refused the request before the handler when the profile acts for
 * no organization, so `organization_id` is never null here.
 */
export type AccessOrganizationProfile<
	TProfile extends AccessProfile<AccessProfileIds> = AccessProfile,
> = TProfile & {
	organization_id: NonNullable<TProfile['organization_id']>
}

/**
 * Validates the ids of the profile the resolver built, once per request, before
 * any route reads it — a Zod object over `user_id`, `organization_id` and
 * `session_id` fits. What it returns is laid over the profile, so it may type
 * (brand, prefix) the ids; keys it strips stay as the resolver wrote them. A
 * profile it refuses (it throws) is no profile: `401 access.unauthorized`.
 */
export type AccessProfileSchema<
	TIds extends AccessProfileIds = AccessProfileIds,
> = {
	parse(profile: unknown): TIds
}

export type AccessPermissions = Record<string, string[]>

/**
 * One pending step that blocks the product until the person resolves it
 * (`organization_setup`, `accept_terms`) — the item of `required_actions`,
 * typed on the wire by `RequiredActionsSchema([steps], { id })` of
 * `@turystack/fields`, each kind a named model (`RequiredActionSchema`).
 */
export type AccessRequiredAction = {
	kind: string
} & Record<string, unknown>

/**
 * Optional second bridge to the project: what blocks this person right now.
 * Implement it beside the profile resolver and pass the class to
 * `AccessModule.register({ requiredActionsResolver })`.
 *
 * It is handed the profile the {@link AccessProfileResolver} already built, so
 * it can answer from what that read loaded — no second query on a request
 * with nothing pending. It runs at most once per request; the order of the
 * list is the order the person follows it (the client opens the first).
 */
export interface AccessRequiredActionsResolver {
	resolveRequiredActions(
		profile: AccessProfile,
	): Promise<readonly AccessRequiredAction[]>
}

/**
 * The single bridge between the access lib and your project: implement it in a
 * project-level ProfileResolverService (typically backed by a domain package's
 * repository) and pass the class to `AccessModule.register`.
 *
 * `workspaceId` is the workspace the token was minted for (absent on
 * organization-only tokens) — return the user's role for that workspace.
 * `sessionId` is the sign-in the token carries, when it carries one: a
 * resolver that keeps sessions returns `null` for one revoked or expired, and
 * the request is refused before the token's own expiry.
 */
export interface AccessProfileResolver {
	resolveProfile(
		userId: string,
		workspaceId?: string,
		sessionId?: string,
	): Promise<AccessProfile | null>
}

/**
 * Optional cross-check data extracted from the request. Anything provided is
 * matched against the ability conditions: a mismatched `organization_id` or
 * `workspace_id` fails the permission check.
 */
export type AccessAclContext = {
	organization_id?: string
	workspace_id?: string
}

/**
 * The keys of a route that serves several actions, chosen per request by a
 * query parameter — the first argument of `@ACL` in place of a fixed key.
 *
 * `GET products/{id}/impact?action=delete` previews what deleting does, so it
 * asks for the key that deleting asks for: the guard reads `byQuery` from the
 * query string and checks the key `keys` names for its value.
 *
 * @example
 * ```ts
 * @ACL({
 *   byQuery: 'action',
 *   keys: { delete: 'console:product.delete', update: 'console:product.update' },
 * })
 * ```
 */
export type AccessAclByQuery = {
	/** The query parameter whose value picks the key (`action`). */
	byQuery: string
	/** The key each accepted value asks for; any other value is a `400`. */
	keys: Readonly<Record<string, string>>
}

type AccessAclMetadataBase<T> = {
	/** Optional — organization-level routes usually need no request context. */
	getContext?: (request: T) => AccessAclContext
	/** The route acts inside the profile's organization — see {@link AccessAclOptions}. */
	requireOrganization?: boolean
	/** The route acts on the whole organization — see {@link AccessAclOptions}. */
	organizationWide?: boolean
}

/**
 * What `@ACL` stores under `ACL_KEY`. A fixed key keeps the original shape
 * (`permission: string`). A route declared with {@link AccessAclByQuery} also
 * stores `byQuery` and `keys`, and its `permission` lists every key it may
 * check, once each, in declaration order — so a reader of the route's keys
 * (the audience check, an architecture document) sees all of them.
 */
export type AccessAclMetadata<T = {}> = AccessAclMetadataBase<T> &
	(
		| {
				permission: string
		  }
		| ({
				permission: readonly string[]
		  } & AccessAclByQuery)
	)

/** The second argument of `@ACL(key, options)`. */
export type AccessAclOptions<T = {}> = {
	/** Cross-check ids read from the request — see {@link AccessAclContext}. */
	context?: (request: T) => AccessAclContext
	/**
	 * The route acts inside the organization the profile acts for: a profile
	 * that acts for none is refused after the key check, before the handler,
	 * with the error `organizationRequiredError` builds (default `403
	 * access.forbidden`). Its handler reads the profile as an
	 * {@link AccessOrganizationProfile}.
	 */
	requireOrganization?: boolean
	/**
	 * The route acts on the whole organization (its plan, its settings, its
	 * team across workspaces), not inside one workspace: after the key check,
	 * a profile without a link to the organization as a whole
	 * (`actsForWholeOrganization` false) is refused with the error
	 * `organizationWideRequiredError` builds (default `403
	 * access.forbidden`). Implies `requireOrganization`.
	 */
	organizationWide?: boolean
}

/**
 * A happy accident of the snake_case convention: OAuth 2.0 already names these
 * `access_token`, `refresh_token` and `expires_in` on the wire (RFC 6749 §5.1),
 * so the type now agrees with the specification it implements instead of
 * re-casing it on the way out.
 */
/**
 * What a token is minted for besides its subject. Argument names, so
 * camelCase; the claims they become read `workspace_id` and `session_id`.
 */
export type TokenOptions = {
	/** The sign-in a session ledger keeps for this token. */
	sessionId?: string
	/** The workspace the user selected; omit for an organization-wide token. */
	workspaceId?: string
}

export type TokenPair = {
	access_token: string
	refresh_token: string
	expires_in: number
}

/**
 * Where the guard looks for the access token.
 *
 * - `header` — `Authorization: Bearer <token>`. The default, and what a
 *   server-to-server client or a CLI sends.
 * - `cookie` — an httpOnly cookie. A browser session stored this way cannot be
 *   read by a script on the page, so XSS reaches no credential.
 * - `both` — the header first, then the cookie. One API serving a browser and a
 *   bearer client needs this; an explicit bearer wins over an ambient cookie.
 */
export type AccessTokenSource = 'both' | 'cookie' | 'header'

/**
 * What an audience's routes may check. The audience is the first segment of
 * its controllers' path — the `prefix` of `@Controller`, `api/v1/<audience>`.
 *
 * - `{ permissions: 'customer' }` — every `@ACL` of the audience names a key
 *   of that namespace (`customer:profile.read`). A namespace is a business
 *   capability, not an app: several audiences may share one, as a web app and
 *   a native app serving the same people do.
 * - `{ public: true }` — no route of the audience authenticates: no `@ACL`,
 *   no `@Auth()`. A provider's webhooks prove their origin by signature.
 *
 * On an audience with a namespace every route states `@ACL` or `@Public()`.
 */
export type AccessAudience =
	| {
			/**
			 * The OAuth clients whose sessions the audience serves — required,
			 * and never empty: a session signed in through another client, or a
			 * token with no session, is refused with `401 access.unauthorized`
			 * even when it holds the key — a console token is no management
			 * token, though both check `console:*` — so the app signs in
			 * through its own client again. A client with no OAuth registration
			 * yet may be named: nothing is served until it exists.
			 */
			clients: readonly string[]
			permissions: string
			/**
			 * The key every session needs to use the audience at all
			 * (`console:app.access`), of the namespace `permissions` declares.
			 * A session without it is refused with `403 access.audience_denied`
			 * on every route that authenticates, before any pending step; a
			 * `@Public()` route is not. Absent, the clients alone decide.
			 */
			access?: string
			/**
			 * A session on this audience acts as the platform's operator (the
			 * backoffice): the context's actor gets `kind: 'operator'`, and an
			 * audit trail records `actor_kind = 'operator'` instead of `user`.
			 * Default `false`.
			 */
			operator?: boolean
	  }
	| {
			public: true
	  }

/** Every audience the API serves, by its prefix. */
export type AccessAudiences = Record<string, AccessAudience>

export type AccessOptions = {
	secret: string
	permissions: AccessPermissions
	/**
	 * Declared, the module refuses to boot while a controller checks a key
	 * outside its audience's namespace, guards a public audience, or checks a
	 * key on an audience this record does not name. Absent, nothing is checked.
	 */
	audiences?: AccessAudiences
	accessExpiresIn?: string
	refreshExpiresIn?: string
	/** Default `header`, so an existing application keeps its behaviour. */
	tokenSource?: AccessTokenSource
	/** Name of the cookie carrying the access token. Default `session`. */
	cookieName?: string
	/**
	 * Name of the refresh cookie the OAuth server writes. Only an
	 * `@OptionalAuth()` route reads it, and only its presence: alone, it is an
	 * expired session and never a visitor. Default `refresh`.
	 */
	refreshCookieName?: string
	/**
	 * The access cookie is per client (`session_<client>`), as
	 * `@turystack/nestjs-oauth` writes it with `cookie.perClient`: the guard
	 * reads the cookie of the clients the request's audience serves. Default
	 * `false`.
	 */
	cookiePerClient?: boolean
	/**
	 * Validates and types the profile's ids once per request, right after the
	 * resolver — see {@link AccessProfileSchema}. Absent, the ids pass as the
	 * resolver wrote them.
	 */
	profileSchema?: AccessProfileSchema
	/**
	 * The error a route declared with `requireOrganization` throws for a profile
	 * that acts for no organization — the project's own catalogue code. Default
	 * `AccessForbiddenException` (`403 access.forbidden`).
	 */
	organizationRequiredError?: () => Error
	/**
	 * The error a guarded route throws when its body names a `workspace_id`
	 * the session may not write in (`admitsWorkspace`): one where the person
	 * holds a link while the session acts in another — the project's own
	 * catalogue code. A workspace without the person's link is never refused
	 * here: the operation answers its 404. Default
	 * `AccessForbiddenException` (`403 access.forbidden`).
	 */
	workspaceOutOfScopeError?: () => Error
	/**
	 * The error a route declared with `organizationWide` throws for a profile
	 * without a link to the organization as a whole — the project's own catalogue
	 * code. Default `AccessForbiddenException` (`403 access.forbidden`).
	 */
	organizationWideRequiredError?: () => Error
}

export type AccessModuleOptions = AccessOptions & {
	/**
	 * Class implementing {@link AccessProfileResolver}. Instantiated by the
	 * module via DI — its dependencies come from global lib modules or from
	 * `imports`.
	 */
	profileResolver: Type<AccessProfileResolver>
	/**
	 * Class implementing {@link AccessRequiredActionsResolver}. Registered, every
	 * authenticated route refuses with `403 access.required_action` while it
	 * reports a pending step, except the routes `@AllowRequiredActions` frees.
	 * Absent, nothing is checked. Instantiated via DI like `profileResolver`.
	 */
	requiredActionsResolver?: Type<AccessRequiredActionsResolver>
	/** Modules providing the resolver's dependencies, when they are not global. */
	imports?: ModuleMetadata['imports']
}

/**
 * Options returned by the `register((config) => ...)` factory form. `imports`
 * is excluded: the module structure is built before the `ConfigService`
 * exists, so in the factory form the resolver's dependencies must come from
 * global modules.
 */
export type AccessModuleFactoryOptions = Omit<AccessModuleOptions, 'imports'>
