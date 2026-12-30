<div align="center">
  <a href="https://tury.dev"><img src="https://tury.dev/logo.svg" alt="Turystack" width="88" height="88" /></a>
  <h1>@turystack/nestjs-access</h1>
  <p>Authentication and permissions for NestJS: JWT sessions, guard decorators and access scoped by organization and workspace.</p>
  <p>
    <a href="https://www.npmjs.com/package/@turystack/nestjs-access"><img src="https://img.shields.io/npm/v/@turystack/nestjs-access" alt="npm version" /></a>
    <a href="https://github.com/turystack/nestjs-access/actions/workflows/typecheck.yml"><img src="https://github.com/turystack/nestjs-access/actions/workflows/typecheck.yml/badge.svg?branch=main" alt="Typecheck and Lint" /></a>
    <a href="https://github.com/turystack/nestjs-access/actions/workflows/tests.yml"><img src="https://github.com/turystack/nestjs-access/actions/workflows/tests.yml/badge.svg?branch=main" alt="Tests" /></a>
    <a href="https://github.com/turystack/nestjs-access/actions/workflows/build.yml"><img src="https://github.com/turystack/nestjs-access/actions/workflows/build.yml/badge.svg?branch=main" alt="Build" /></a>
    <a href="https://github.com/turystack/nestjs-access/actions/workflows/tests.yml"><img src="https://img.shields.io/badge/coverage-%E2%89%A585%25%20per%20file-brightgreen" alt="Coverage of at least 85% in every file" /></a>
    <a href="https://www.typescriptlang.org"><img src="https://img.shields.io/badge/TypeScript-3178C6?logo=typescript&amp;logoColor=white" alt="TypeScript" /></a>
    <a href="https://github.com/turystack/nestjs-access/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license" /></a>
  </p>
  <p>
    <a href="https://tury.dev/libs/nestjs-access">Documentation</a> ·
    <a href="https://www.npmjs.com/package/@turystack/nestjs-access">npm</a> ·
    <a href="https://github.com/turystack/nestjs-access/issues">Issues</a>
  </p>
</div>

## What it solves

Access control for NestJS: JWT authentication and CASL-based permissions with guard decorators and workspace/organization scoping.

- **Permission on the route:** `@ACL` names the key, and the guard checks the session for it.
- **Scopes:** a role in the organization, and another in each workspace.
- **Your own users:** one resolver connects the guard to the domain that keeps them.
- **Documented refusals:** with `@turystack/nestjs-server`, the OpenAPI document lists the 401 and the 403 a guard may answer.

## Installation

```bash
pnpm add @turystack/nestjs-access
```

### Peer dependencies

The host application provides these:

```bash
pnpm add @nestjs/common @nestjs/core @turystack/exceptions @turystack/nestjs-config @turystack/nestjs-context reflect-metadata
```

Optional — install only the ones whose feature you use:

```bash
pnpm add @turystack/nestjs-context
```

## Example

```ts
import { Controller, Get, Injectable, Module } from '@nestjs/common'
import {
  AccessModule,
  type AccessProfile,
  type AccessProfileResolver,
  ACL,
  AuthenticatedProfile,
} from '@turystack/nestjs-access'

@Injectable()
class ProfileResolver implements AccessProfileResolver {
  async resolveProfile(userId: string): Promise<AccessProfile | null> {
    return {
      organization_id: 'org_1',
      organization_role: {
        name: 'Owner',
        permission_ids: ['order:read'],
        role_id: 'rol_1',
      },
      user_id: userId,
    }
  }
}

@Controller('orders')
class OrderController {
  @ACL('order:read')
  @Get()
  list(@AuthenticatedProfile() profile: AccessProfile) {
    return { organization_id: profile.organization_id }
  }
}

@Module({
  controllers: [OrderController],
  imports: [
    AccessModule.register({
      permissions: { order: ['read', 'create'] },
      profileResolver: ProfileResolver,
      secret: process.env.ACCESS_SECRET!,
    }),
  ],
})
export class AppModule {}
```

## An impact route: the key of the action it previews

`GET products/{product_id}/impact?action=update|delete` shows what an action
would do before it runs, so it asks for the key of that action. `@ACL` takes a
map instead of a fixed key, and the guard checks the key the query names:

```ts
@ACL({
  byQuery: 'action',
  keys: {
    delete: 'console:product.delete',
    update: 'console:product.update',
  },
})
@Route({ method: 'GET', path: ':product_id/impact', /* query: action enum */ })
impact() { ... }
```

- `?action=delete` without `console:product.delete` → `403 access.forbidden`.
- A value missing or outside the map → `400 validation.invalid_payload`, the
  same body the query schema's enum answers (guards run before pipes).
- `@ACL('console:product.read')` with a fixed key works as before.

## What the guards answer is what the documents declare

`Server.create` reads the decorators of this package and publishes, on each
operation, what its guards may answer. Nobody lists them in `@Route`:

- `@ACL` → `401 access.unauthorized`, `403 access.forbidden`, and
  `403 access.required_action` when a `requiredActionsResolver` is registered
  and the route is not freed by `@AllowRequiredActions()`;
- `@Auth()` → `401 access.unauthorized`, and `access.required_action` as above
  unless the route is also `@Public()`;
- `requireOrganization` and `organizationWide` → also the project's own error,
  when `AccessModule` has one. The error for a workspace out of scope depends
  on the request's body, so the route lists it;
- `@Public()` alone → neither: no guard runs, so an invalid token is not read.

An audience with an `access` key also answers `403 access.audience_denied` on
every route that authenticates (see below). The documents do not derive that one:
a route that wants it published lists `AccessAudienceDeniedException`.

## The key that opens an audience

`access` names the key every session needs to use an audience at all. A person
with a valid session and no business in that app is refused on every route:

```ts
AccessModule.register({
  audiences: {
    console: {
      access: 'console:app.access',
      clients: ['console'],
      permissions: 'console',
    },
  },
  // ...
})
```

- Without the key → `403 access.audience_denied`, before any pending step. A
  session of another client is still `401 access.unauthorized`.
- The key comes from the same roles and grants `@ACL` reads, and must be of the
  audience's `permissions` namespace, or the application refuses to boot.
- `@Public()` routes and the visitors of `@OptionalAuth()` are not affected.
- A sign-in asks the same question before it opens a session:
  `admitsAudience(options, 'console', profile)`, with the options injected by
  `ACCESS_OPTIONS`.

## A route that serves visitors and signed-in people

`@OptionalAuth()`, with `@ACL` or `@Auth()`, lets in a request that carries no
credential: the handler gets `undefined` as the profile and no key is checked.
A valid token is checked as on any guarded route; an expired, invalid or revoked
one is `401 access.unauthorized`, never a visitor.

```ts
@OptionalAuth()
@ACL('customer:event.read')
@Route({ method: 'GET', path: 'events' })
list(@AuthenticatedProfile() profile: AccessProfile | undefined) { ... }
```

The project's contract derives the session, the permission and the pending step from the object given to
`AccessModule.register({ audiences })`: pass it to
`defineContract({ access })` of `@turystack/nestjs-server/contract`.

## Documentation

Options, API reference and examples:

**https://tury.dev/libs/nestjs-access**

## Development

```bash
pnpm install
pnpm typecheck
pnpm check
pnpm test
pnpm build
```

## License

[MIT](https://github.com/turystack/nestjs-access/blob/main/LICENSE) © Turystack
