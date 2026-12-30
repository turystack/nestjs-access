# Access

JWT authentication and CASL-based ACL for NestJS. One central organization, N workspaces: tokens are minted for at most one workspace, and each user has at most one organization role plus one role in the minted workspace. No config framework is assumed.

## Setup

Register the module **once** in the app root. Registration is global: guards and services are shared app-wide — domain packages just inject `AccessTokenService` / `AccessService`.

```ts
import { Injectable, Module } from '@nestjs/common'
import { ConfigModule, defineConfigSchema, envSchema } from '@turystack/nestjs-config'
import { AccessModule, type AccessPermissions, type AccessProfile, type AccessProfileResolver } from '@turystack/nestjs-access'
import { FindUserUseCase, type User } from '@repo/identity'

// the validated environment the factory form reads from...
export const configSchema = defineConfigSchema({
  ...envSchema('ACCESS_SECRET'),
})

declare module '@turystack/nestjs-config' {
  interface ConfigSchemaRegistry {
    schema: typeof configSchema
  }
}

// everything access needs lives here: the permission catalog...
const PERMISSIONS: AccessPermissions = {
  user: ['create', 'read', 'update', 'delete'],
  workspace: ['manage', 'create', 'read', 'update', 'delete'],
  organization: ['manage', 'read', 'update'],
}

// ...and the resolver — the single bridge to your domain packages
@Injectable()
class ProfileResolverService implements AccessProfileResolver {
  // project-level code reads a domain through its use-case, never its tables
  constructor(private readonly findUser: FindUserUseCase) {}

  // workspaceId = the workspace the token was minted for (absent on
  // organization-only tokens); sessionId = the sign-in a session ledger keeps
  // (the `session_id` claim) — answer null for one revoked or expired
  async resolveProfile(
    userId: string,
    workspaceId?: string,
    sessionId?: string,
  ): Promise<AccessProfile | null> {
    const user = await this.findUser.execute({ user_id: userId })
    return user ? this.toProfile(user, workspaceId) : null
  }

  // maps your domain user to the shape access expects
  private toProfile(user: User, workspaceId?: string): AccessProfile {
    const membership = workspaceId
      ? user.memberships.find((m) => m.workspace_id === workspaceId)
      : undefined

    return {
      user_id: user.user_id,
      organization_id: user.organization_id,
      organization_role: user.organization_role && {
        role_id: user.organization_role.role_id,
        name: user.organization_role.name,
        permission_ids: user.organization_role.permission_ids,
      },
      workspace_role: membership && {
        workspace_id: membership.workspace_id,
        role_id: membership.role.role_id,
        name: membership.role.name,
        permission_ids: membership.role.permission_ids,
      },
    }
  }
}

@Module({
  imports: [
    ConfigModule.register({ schema: configSchema }),
    AccessModule.register((config) => ({
      secret: config.get('ACCESS_SECRET'),
      permissions: PERMISSIONS,
      profileResolver: ProfileResolverService,
    })),
  ],
})
export class AppModule {}
```

`register` also accepts a plain options object; the `(config) => options` form injects the `ConfigService` from `@turystack/nestjs-config` at boot. `imports` is only available in the plain form — in the factory form the resolver's dependencies must come from global modules.

### AccessModuleOptions

| Property | Type | Required | Description |
|---|---|---|---|
| `secret` | `string` | Yes | HS256 secret for signing and verifying tokens |
| `permissions` | `Record<string, string[]>` | Yes | Actions per subject; the ACL engine expands `manage` into them |
| `profileResolver` | `Type<AccessProfileResolver>` | Yes | Class with `resolveProfile(userId)` — instantiated via DI |
| `requiredActionsResolver` | `Type<AccessRequiredActionsResolver>` | No | Class with `resolveRequiredActions(profile)` — what blocks the person right now; registered, authenticated routes refuse with `403 access.required_action` while it reports something (see *Required actions*) |
| `imports` | `ModuleMetadata['imports']` | No | Modules providing the resolver's dependencies, when not global |
| `tokenSource` | `'header' \| 'cookie' \| 'both'` | No | Where the guard reads the access token. Default `header` |
| `cookieName` | `string` | No | Cookie carrying the access token when `tokenSource` reads cookies. Default `session` |
| `cookiePerClient` | `boolean` | No | Read `<cookieName>_<client>` for the clients of the request's audience. Default `false` |
| `accessExpiresIn` | `string` | No | Access token TTL (`s/m/h/d` units). Default `15m` |
| `refreshExpiresIn` | `string` | No | Refresh token TTL. Default `7d` |
| `audiences` | `Record<string, { permissions: string; clients: string[]; access?: string } \| { public: true }>` | No | Every audience, its permission namespace, clients and access key, or that it is public — checked at boot and on each request (see *Audiences*) |
| `profileSchema` | `{ parse(profile: unknown): AccessProfileIds }` | No | Validates and types the profile's ids once per request, right after the resolver — a Zod object over `user_id`, `organization_id`, `session_id`. What it returns is laid over the profile; a profile it refuses is `401 access.unauthorized` (see *A typed profile*) |
| `organizationRequiredError` | `() => Error` | No | The error a route declared with `requireOrganization` throws for a profile that acts for no organization. Default `AccessForbiddenException` |

### A typed profile

The ids reach the guard as strings. Register a `profileSchema` and the guard
validates them once, before any route; the project names the profile type once
from the same schema, and every handler reads `profile.user_id` with no parse:

```ts
export const requestProfileSchema = z.object({
  organization_id: organizationIdSchema.nullable(),
  session_id: sessionIdSchema.optional(),
  user_id: userIdSchema,
})

export type RequestProfile = AccessProfile<z.output<typeof requestProfileSchema>>
export type OrganizationRequestProfile = AccessOrganizationProfile<RequestProfile>

AccessModule.register({
  // ...
  organizationRequiredError: () => new OutOfScopeError(),
  profileSchema: requestProfileSchema,
})
```

A route that acts inside the profile's organization says so on its `@ACL`; the
guard refuses a profile with no organization after the key check, and the
handler reads `organization_id` as never null:

```ts
@ACL('console:member.read', { requireOrganization: true })
list(@AuthenticatedProfile() profile: OrganizationRequestProfile) {
  return this.listMembers.execute({ organization_id: profile.organization_id })
}
```

The type and the declaration travel together: a handler typed
`AccessOrganizationProfile` sits under an `@ACL` with `requireOrganization`.

## Routes

```ts
import { ACL, Auth, AuthenticatedProfile, OptionalAuth, Public } from '@turystack/nestjs-access'
import type { AccessProfile } from '@turystack/nestjs-access'

@Controller()
class AppController {
  // authentication only
  @Auth()
  @Get('me')
  me(@AuthenticatedProfile() profile: AccessProfile) {
    return profile
  }

  // deliberately public — a declaration, it adds no guard
  @Public()
  @Post('sign-in')
  signIn() { ... }

  // a visitor or a signed-in person — `profile` is undefined for the visitor
  @OptionalAuth()
  @ACL('customer:event.read')
  @Get('events')
  events(@AuthenticatedProfile() profile: AccessProfile | undefined) { ... }

  // organization-level route (e.g. billing) — no context needed
  @ACL('billing:read')
  @Get('billing')
  billing() { ... }

  // workspace-level route — declare the workspace from the request
  @ACL('product:create', (request) => ({ workspace_id: request.params.workspaceId }))
  @Post('workspaces/:workspaceId/products')
  createProduct() { ... }

  // the same, in the options form — and a route that acts inside the organization
  @ACL('product:update', {
    context: (request) => ({ workspace_id: request.params.workspaceId }),
    requireOrganization: true,
  })
  @Patch('workspaces/:workspaceId/products/:productId')
  updateProduct() { ... }
}
```

### A route that serves visitors and signed-in people

`@OptionalAuth()` goes with `@ACL` or `@Auth()` and lets in the request that
carries no credential. What the request sends decides:

| The request | The answer |
| --- | --- |
| no credential | the handler runs, `@AuthenticatedProfile()` is `undefined`, no key is checked |
| a valid token without the key the audience's `access` names | `403 access.audience_denied`, never a visitor |
| a valid token | the same as without `@OptionalAuth()`: `@ACL`, the audience and the pending steps hold |
| an expired, invalid or revoked token, or one of another audience's client | `401 access.unauthorized`, never a visitor |

A bearer token and a cookie follow the same rule. The browser drops an expired
access cookie, so with a cookie source the refresh cookie on its own
(`refreshCookieName`, default `refresh`, per client with
`cookiePerClient`) also answers 401: the app refreshes the session and asks
again. With `cookiePerClient`, the cookie of another app of the same host is not
read, so that person is a visitor here.

The application refuses to boot when an `@OptionalAuth()` route has no guard, is
also `@Public()`, or sets `requireOrganization` or `organizationWide`.

### A route that serves several actions

An impact route previews what an action would do before anyone runs it —
`GET products/{product_id}/impact?action=update|delete|archive`. It asks for
the key **of the action it previews**, never the resource's read key: a person
who may not delete a product does not learn what deleting it would break. Its
`@ACL` takes a map instead of a fixed key, and the guard checks the key the
query names:

```ts
@ACL(
  {
    byQuery: 'action',
    keys: {
      archive: 'console:product.archive',
      delete: 'console:product.delete',
      update: 'console:product.update',
    },
  },
  { requireOrganization: true }, // the second argument is unchanged
)
@Route({
  method: 'GET',
  path: ':product_id/impact',
  parameters: { query: z.object({ action: z.enum(['archive', 'delete', 'update']) }) },
  // ...
})
impact(@Query('action') action: 'archive' | 'delete' | 'update') { ... }
```

| Request | Answer |
|---|---|
| `?action=delete`, holding `console:product.delete` | the handler runs |
| `?action=delete`, without it (even holding `update` and `read`) | `403 access.forbidden` |
| `?action=publish`, no `action`, `?action=a&action=b` | `400 validation.invalid_payload` |

- Guards run before pipes, so the guard reads the parameter before the route's
  query schema has. A value that names no key has no permission to check: the
  guard answers what the schema would for the same enum — `400` with
  `errors: [{ code: 'invalid_value', message: 'Invalid option: expected one of "archive"|"delete"|"update"', path: 'action' }]`
  (`AccessInvalidChoiceException`) — never a `403` that blames a permission.
  Keep the map's values and the query enum the same set.
- The value is matched exactly: case counts, and an inherited name
  (`constructor`, `__proto__`) is outside the map.
- The `400` lists the accepted values on purpose: it is the body the query
  enum answers, and the verbs are already public in the contract.
- The map is checked when the class is declared: no parameter, no key, or a
  blank key stops the boot. The module reads every controller's `@ACL` again
  at bootstrap — with or without `audiences` — so a map written by hand
  (`SetMetadata(ACL_KEY, …)`) that picks no key stops the boot too, never a
  request (`aclMapViolations(controller)`, `aclMapProblem(metadata)`).
- The metadata keeps `byQuery` and `keys`, and its `permission` lists every
  key once, in order. The audience check holds each key to the audience's
  namespace, and `aclPermissionsOf(metadata)` answers every key a route may
  check — the fixed one alone, or each key of the map — for a catalogue or a
  document of the routes.
- A fixed key is untouched: `@ACL('console:product.read')` stores and checks
  what it always did, whatever the query says.

How the check works — abilities are the **union** of the two roles:

- Organization grants are conditioned on `organization_id` and apply in a session of the whole organization (no `workspace_id`).
- A person's own grants (`permission_ids`) hold in no role and no organization: an end customer acting for none (`organization_id: null`) has only these, and the operation checks the row is theirs. A `manage` or an `all` among them is dropped.
- Workspace grants also carry the role's `workspace_id`: they match the workspace the session acts in (`profile.workspace_id`), or the one a route declares — never another workspace.
- `@ACL(key, { organizationWide: true })` marks a route that acts on the whole organization (its plan, its settings, its team across workspaces): after the key check, a profile without a link to the organization as a whole (`organization_role`) is refused with `organizationWideRequiredError()` (default `403 access.forbidden`). `actsForWholeOrganization(profile)` answers the same question for an operation that offers the action with its reason.
- A body that names `workspace_id` is checked after the key (`admitsWorkspace`): the guard throws `workspaceOutOfScopeError()` (default `403 access.forbidden`) only when it names a workspace where the person holds a link (`workspace_ids`) while the session acts in another. A workspace where the person holds no link — of their organization or of another — passes, and the operation answers its 404 through the reader, so the 403 never tells another tenant the workspace exists. A session of the whole organization and a profile of no organization are not bounded here; a workspace session whose profile lists no workspaces names only its own.
- A session acts with one role, `effectiveRoleOf(profile)`: in a workspace (`workspace_id`), the role held there (`workspace_role`), its grants conditioned on that workspace; without one, `organization_role`. A workspace session never falls back to the organization's role.
- The profile's `workspace_id` reaches the context as `actor.workspaceId`, its `workspace_ids` as `actor.workspaceIds` and the role it acts with as `actor.role`: `readerFromContext(context, 'team')` then carries `workspace_id` (the session's workspace) or `workspace_ids` (the linked ones, for a session of the whole organization), and every table with a `workspace_id` column shows those workspaces' rows and the rows of no workspace (`defineReaders`).
- `organization:manage` grants everything in the organization; `workspace:manage` grants everything within the role's workspace.

## Audiences and their permission namespace

A key is `<namespace>:<resource>.<action>`, and the guard reads the namespace as the CASL subject. A namespace is a business capability, not an app: a web app and a native app serving the same people share one. `audiences` declares every audience — the first segment of each of a controller's paths, the `prefix` of `@Controller` — with the namespace its routes check and the OAuth clients whose sessions it serves, or as public:

```ts
AccessModule.register((config) => ({
  secret: config.get('ACCESS_SECRET'),
  permissions: {},
  profileResolver: ProfileResolverService,
  audiences: {
    auth: { public: true },                                             // sign-in itself
    console: { access: 'console:app.access', clients: ['console'], permissions: 'console' },
    management: { clients: ['management_app'], permissions: 'console' }, // same keys, not the same sessions
    checkout: { clients: ['checkout'], permissions: 'customer' },
    member: { clients: ['member_app'], permissions: 'customer' },
    backoffice: { clients: ['backoffice'], permissions: 'backoffice', operator: true }, // the platform's operator
    webhooks: { public: true },                                         // providers: a signature, never a session
  },
}))
```

Declared, the application refuses to boot, naming each route, while a controller:

- serves an audience `audiences` does not declare — whatever its guards;
- on an audience with a namespace, has a route with neither `@ACL` nor `@Public()`, on the route or its class;
- checks a key outside its audience's namespace (`@ACL('backoffice:user.read')` under `member/`);
- authenticates on a public audience (`@ACL` or `@Auth()`, on the route or the class).

Routes a controller inherits are read, and a controller with several paths is held to each audience it serves. `@ACL` on a class is the key of every route without its own, for the check and for the guard.

`operator: true` marks the audience whose sessions act as the platform's operator (the backoffice). Authentication publishes who acts into the operation's context (`@turystack/nestjs-context`): the actor's `id`, `organizationId`, `locale`, the `sessionId` and `client` of the verified token, and `kind: 'operator'` on such an audience (absent elsewhere: a user). Every event published after carries them in its actor block (`@turystack/nestjs-events`), and an audit trail records `actor_kind` from it — never from what the request sends.

`clients` binds a token to its audience, and it is required on every audience with a namespace — one that names no client stops the boot. The resolver puts the client the sign-in was made through in `AccessProfile.client`, and the authentication guard answers `401 access.unauthorized` to a session of another client, or to a token with no session: the token is no session of this app, and the remedy is the app signing in through its own client, which it already does on a 401. A 403 would leave it on a "no permission" screen it cannot leave. A client with no OAuth registration yet may be named; nothing reaches the audience until it exists.

`access` names the key every session needs to use the audience at all, whatever it does there. A person may hold a valid session of the right client and still have no business in the app; without the key, every route that authenticates (`@ACL` or `@Auth()`) answers `403 access.audience_denied`:

- after the client: a session of another client is still `401`;
- before the pending steps: nobody is asked to finish a setup in an app that does not open for them;
- the key is read as `@ACL` reads one — the role the session acts with plus the person's own `permission_ids`, a `manage` expanded by the catalog in `permissions` — so in a workspace session the role held there must carry it;
- the refused session is neither `request.user` nor the actor of the operation's context;
- a `@Public()` route is never refused for it, and a visitor of an `@OptionalAuth()` route still passes; a session without the key is refused there too;
- a key outside the audience's namespace, or with no action, stops the boot. Absent, nothing is asked.

A sign-in asks the same question before it opens the session, with the profile it resolved and the module's options:

```ts
constructor(@Inject(ACCESS_OPTIONS) private readonly access: AccessOptions) {}

if (!admitsAudience(this.access, 'console', profile)) {
  throw new AccessAudienceDeniedException()
}
```

It answers for the key alone, and `true` for an audience that names none or is not declared.

The audience of a request is the segment right after the version (`/api/v1/<audience>/…`), never any segment of the path: a parameter that spells another audience does not move the request.

`cookiePerClient: true` reads the access cookie of the request audience's clients — `session_<client>` — as `@turystack/nestjs-oauth` writes it with `cookie.perClient`. Two apps of one API share its host; with one cookie, signing in to the second overwrote the first's session.

## Where the token comes from

By default the guard reads `Authorization: Bearer <token>`, which is what a
server-to-server client or a CLI sends.

A browser is the case that differs. A token the page can read is a token a
script on the page can exfiltrate, so a web session is better delivered as an
httpOnly cookie — unreadable by JavaScript, sent by the browser on its own.

```ts
AccessModule.register((config) => ({
  secret: config.get('ACCESS_SECRET'),
  permissions: PERMISSIONS,
  profileResolver: ProfileResolverService,
  tokenSource: 'cookie',   // 'header' (default) | 'cookie' | 'both'
  cookieName: 'session',   // default 'session'
}))
```

Use `both` when one API serves a browser and a bearer client: the header is read
first, so an explicit bearer always wins over an ambient cookie.

The cookie is read from `request.cookies` when a cookie parser populated it, and
from the raw `Cookie` header otherwise — authenticating never depends on a
middleware someone forgot to install.

## Tokens

```ts
import { AccessTokenService } from '@turystack/nestjs-access'

@Injectable()
class AuthFlowService {
  constructor(private readonly tokens: AccessTokenService) {}

  // tokens are minted for at most one workspace; switching workspaces
  // (or entering an organization-only page) issues new tokens
  async login(userId: string, workspaceId?: string) {
    // { access_token, refresh_token, expires_in }
    return this.tokens.issueTokens(userId, { workspaceId })
  }

  async refresh(refreshToken: string) {
    // throws AccessUnauthorizedException on any invalid/expired token
    const { user_id, workspace_id } = await this.tokens.verifyRefreshToken(refreshToken)
    return this.tokens.issueTokens(user_id, { workspaceId: workspace_id })
  }
}
```

`issueAccessToken(userId, { sessionId })` mints the access token alone, for a
caller that keeps the refresh credential itself — `@turystack/nestjs-oauth`
with a session ledger, whose refresh token is opaque. `sessionId` becomes the
`session_id` claim, which `AuthGuard` hands to `resolveProfile`.

`verifyAccessToken(token, secret)` (also `AccessTokenService.verifyAccessToken(token)`)
is the guard's own check, for code outside a request — a Lambda authorizer of
the realtime WebSocket, say: HS256 with the secret, a `user_id` claim, and it
returns `{ user_id, session_id?, workspace_id? }` or throws
`AccessUnauthorizedException`. A refresh token (the `rt` claim) is refused the
same way: it renews a session, it never opens a request. Whether the session still stands is the
profile resolver's to answer, as it is for a route:

```ts
const claims = await verifyAccessToken(token, secret)
const profile = await resolver.resolveProfile(claims.user_id, claims.workspace_id, claims.session_id)
```

## Required actions

A pending step can block the whole product until the person resolves it:
setting up the organization after sign-up, accepting new terms. The project
says what is pending; the guard refuses every other route while it is.

```ts
import {
  AccessModule,
  type AccessProfile,
  type AccessRequiredAction,
  type AccessRequiredActionsResolver,
} from '@turystack/nestjs-access'

// handed the profile the profile resolver already built: answer from what that
// read loaded, so a request with nothing pending costs no query of its own
@Injectable()
class RequiredActionsResolverService implements AccessRequiredActionsResolver {
  async resolveRequiredActions(profile: AccessProfile): Promise<AccessRequiredAction[]> {
    const pending: AccessRequiredAction[] = []

    if (!(profile as ConsoleProfile).accepted_terms) pending.push({ kind: 'accept_terms' })
    if (profile.organization_id === null) pending.push({ kind: 'organization_setup' })

    return pending // in the order the person follows them
  }
}

AccessModule.register((config) => ({
  secret: config.get('ACCESS_SECRET'),
  permissions: PERMISSIONS,
  profileResolver: ProfileResolverService,
  requiredActionsResolver: RequiredActionsResolverService,
}))
```

- `AuthGuard` (behind `@Auth()` and `@ACL`) asks the resolver **once per
  request** — the list is kept for the request, so a route that stacks `@Auth()`
  on its class and `@ACL` on its method, and the handler that reads it, never
  ask twice. Without `requiredActionsResolver` nothing is resolved nor checked.
- While the list is not empty, a route answers
  `403 { code: 'access.required_action', message, required_actions: [...] }`
  — `RequiredActionError` of `@turystack/exceptions`, with the **whole** list in
  its order, so the client opens the first step whatever route it hit. The
  check runs after authentication: a missing token is still `401`, and a
  resolver that throws fails the request as itself, never as a `401`.
- `@AllowRequiredActions()` frees a route (or a controller) whatever is
  pending — the profile read, the session, sign-out: what the person needs to
  see and to leave a blocked product.
- `@AllowRequiredActions('organization_setup')` frees the route that resolves
  that step, and only while **every** pending kind is among its kinds: with
  `accept_terms` also pending, the setup route is refused too, so the person
  follows the order the resolver returned. The handler's declaration wins over
  its controller's.
- `@RequiredActions()` injects the request's list (`[]` when nothing is
  pending), and `requiredActionsOf(request)` reads it outside a handler — so
  the profile read answers `required_actions` without asking again. The wire
  shape is `RequiredActionsSchema([steps], { id })` of `@turystack/fields`,
  each kind a named model; a response carries the key only while a step is
  pending, never as an empty list (`...(list.length > 0 ? { required_actions:
  list } : {})`).
- That list is the one from the **start** of the request. The route that
  resolves a step answers what is still pending by asking again after its
  write — `AccessRequiredActionsService.resolve(profile)`, which has no
  request cache — never with the injected list, which still holds the step
  it just resolved.
- Sign-in is `@Public()`, so no guard resolved anything there: the
  orchestrator that completes it injects `AccessRequiredActionsService` (or
  the `ACCESS_REQUIRED_ACTIONS_RESOLVER` token) and calls `resolve(profile)`
  with the profile it built, to answer `required_actions` in the sign-in
  response.
- A `@Public()` route is never refused for a pending step — on its own, or as
  a method of an `@Auth()` controller (where it still authenticates).
- Items the resolver answers without a string `kind` are dropped; an answer
  left with none refuses nothing.

```ts
@Controller({ path: 'profile', prefix: 'console' })
class ProfileController {
  @AllowRequiredActions()
  @ACL('console:profile.read')
  @Route({ method: 'GET', path: '' })
  getProfile(
    @AuthenticatedProfile() profile: AccessProfile,
    @RequiredActions() requiredActions: readonly AccessRequiredAction[],
  ) {
    return this.getProfileUseCase.execute({ user_id: profile.user_id, required_actions: requiredActions })
  }
}

// the route that resolves a step reads again after its write
@AllowRequiredActions('organization_setup')
@ACL('console:organization.setup')
async setUpOrganization(@AuthenticatedProfile() profile: AccessProfile, @Body() body: SetUpOrganizationBody) {
  const organization = await this.setUpOrganizationUseCase.execute({ ...body, user_id: profile.user_id })
  const signedIn = await this.profileResolver.resolveProfile(profile.user_id)

  const pending = await this.requiredActions.resolve(signedIn ?? profile)

  // the organization at the root of the answer; the key only while a step is pending
  return { ...organization, ...(pending.length > 0 ? { required_actions: pending } : {}) }
}
```

## Exceptions

| Exception | HTTP | `code` | When |
|---|---|---|---|
| `AccessUnauthorizedException` | 401 | `access.unauthorized` | Missing/invalid/expired token, unresolvable profile |
| `AccessForbiddenException` | 403 | `access.forbidden` | Permission check failed |
| `AccessAudienceDeniedException` | 403 | `access.audience_denied` | A session without the key the audience's `access` asks of everyone (see *Audiences and their permission namespace*) |
| `AccessInvalidChoiceException` (a `ValidationError`) | 400 | `validation.invalid_payload` | A `byQuery` route got a value its map does not name; `errors[]` in the body, as the query schema answers (see *A route that serves several actions*) |
| `RequiredActionError` (`@turystack/exceptions`) | 403 | `access.required_action` | A pending step blocks the route (see *Required actions*); `required_actions` in the body |

The first three are `AppError`s from `@turystack/exceptions` (`UnauthorizedError` /
`ForbiddenError`), not Nest `HttpException`s. The global `AppErrorTransform`
that `Server.create` (`@turystack/nestjs-server`) installs serializes them as
`{ status_code, code, message }` — e.g.
`{ "status_code": 401, "code": "access.unauthorized", "message": "Unauthorized." }`.
An app that skips `Server.create` must register `AppErrorTransform` itself:
Nest's default filter keeps the status but drops the `code`, and logs each
401/403 as an error. The static `code` lets a route list them in
`@Route({ responses: { exceptions: [AccessForbiddenException] } })`.

## Types

```ts
type AccessProfileIds = {
  user_id: string
  organization_id: string | null // null: acting for no organization (an end customer)
  session_id?: string // the sign-in the token rides on
}

// TIds: the project's own id types, from its `profileSchema`
type AccessProfile<TIds extends AccessProfileIds = AccessProfileIds> = TIds & {
  organization_role?: AccessRole // role in the organization as a whole
  workspace_role?: AccessWorkspaceRole // role in the workspace the session acts in (workspace_id)
  workspace_ids?: readonly string[] // workspaces where the person holds a live link
  permission_ids?: string[] // the person's own grants, in no role; `manage` and `all` are dropped
  client?: string
  locale?: string
}

// the profile of a route with `requireOrganization`: organization_id never null
type AccessOrganizationProfile<TProfile extends AccessProfile = AccessProfile> = TProfile & {
  organization_id: NonNullable<TProfile['organization_id']>
}

type AccessRole = {
  role_id: string
  name: string
  permission_ids: string[] // e.g. ['product:create', 'workspace:manage']
}

type AccessWorkspaceRole = AccessRole & { workspace_id: string }
```
