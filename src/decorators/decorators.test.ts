import type { ExecutionContext } from '@nestjs/common'
import { Reflector } from '@nestjs/core'
import { describe, expect, it } from 'vitest'

import { ACL_KEY, PUBLIC_KEY } from '@/access.constants.js'
import type { AccessAclMetadata } from '@/access.types.js'

import { AclGuard } from '@/acl/acl.guard.js'
import { AuthGuard } from '@/auth/auth.guard.js'
import { ACL } from '@/decorators/acl.decorator.js'
import { Auth } from '@/decorators/auth.decorator.js'
import {
	Profile,
	profileFactory,
} from '@/decorators/authenticated-profile.decorator.js'
import { Public } from '@/decorators/public.decorator.js'

const getGuards = (target: object, propertyKey: string): unknown[] =>
	Reflect.getMetadata(
		'__guards__',
		Reflect.getOwnPropertyDescriptor(target, propertyKey)?.value ??
			Object.getOwnPropertyDescriptor(target, propertyKey)?.value,
	) ?? []

describe('decorators', () => {
	describe('@Auth', () => {
		it('should apply the AuthGuard', () => {
			class Controller {
				@Auth()
				handler() {}
			}

			const guards = getGuards(Controller.prototype, 'handler')
			expect(guards).toEqual([
				AuthGuard,
			])
		})
	})

	describe('@ACL', () => {
		it('should set the acl metadata and apply both guards', () => {
			const getContext = (request: {
				params: {
					workspaceId: string
				}
			}) => ({
				workspace_id: request.params.workspaceId,
			})

			class Controller {
				@ACL('user:read', getContext)
				handler() {}
			}

			const guards = getGuards(Controller.prototype, 'handler')
			expect(guards).toEqual([
				AuthGuard,
				AclGuard,
			])

			const reflector = new Reflector()
			const metadata = reflector.get<AccessAclMetadata>(
				ACL_KEY,
				Controller.prototype.handler,
			)
			expect(metadata.permission).toBe('user:read')
			expect(
				metadata.getContext?.({
					params: {
						workspaceId: 'ws-1',
					},
				}),
			).toEqual({
				workspace_id: 'ws-1',
			})
			expect(metadata).not.toHaveProperty('requireOrganization')
		})

		it('declares the organization requirement from the options form', () => {
			const getContext = (request: {
				params: {
					workspaceId: string
				}
			}) => ({
				workspace_id: request.params.workspaceId,
			})

			class Controller {
				@ACL('member:read', {
					requireOrganization: true,
				})
				handler() {}

				@ACL('member:update', {
					context: getContext,
					requireOrganization: true,
				})
				withContext() {}

				@ACL('organization:create', {})
				free() {}
			}

			const reflector = new Reflector()

			expect(getGuards(Controller.prototype, 'handler')).toEqual([
				AuthGuard,
				AclGuard,
			])
			expect(
				reflector.get<AccessAclMetadata>(ACL_KEY, Controller.prototype.handler),
			).toEqual({
				getContext: undefined,
				permission: 'member:read',
				requireOrganization: true,
			})
			expect(
				reflector.get<AccessAclMetadata>(
					ACL_KEY,
					Controller.prototype.withContext,
				),
			).toEqual({
				getContext,
				permission: 'member:update',
				requireOrganization: true,
			})
			expect(
				reflector.get<AccessAclMetadata>(ACL_KEY, Controller.prototype.free),
			).toEqual({
				getContext: undefined,
				permission: 'organization:create',
			})
		})
	})

	describe('@ACL with the key chosen by the query', () => {
		it('stores the parameter, the map and every key once, and applies both guards', () => {
			class Controller {
				@ACL(
					{
						byQuery: 'action',
						keys: {
							archive: 'console:product.delete',
							delete: 'console:product.delete',
							update: 'console:product.update',
						},
					},
					{
						requireOrganization: true,
					},
				)
				impact() {}
			}

			expect(getGuards(Controller.prototype, 'impact')).toEqual([
				AuthGuard,
				AclGuard,
			])
			expect(
				new Reflector().get<AccessAclMetadata>(
					ACL_KEY,
					Controller.prototype.impact,
				),
			).toEqual({
				byQuery: 'action',
				getContext: undefined,
				keys: {
					archive: 'console:product.delete',
					delete: 'console:product.delete',
					update: 'console:product.update',
				},
				permission: [
					'console:product.delete',
					'console:product.update',
				],
				requireOrganization: true,
			})
		})

		it('keeps its own copy of the map: a later change to the object does not move the route', () => {
			const keys: Record<string, string> = {
				delete: 'console:product.delete',
			}

			class Controller {
				@ACL({
					byQuery: 'action',
					keys,
				})
				impact() {}
			}

			keys.delete = 'console:product.read'
			keys.read = 'console:product.read'

			expect(
				new Reflector().get<AccessAclMetadata>(
					ACL_KEY,
					Controller.prototype.impact,
				),
			).toMatchObject({
				keys: {
					delete: 'console:product.delete',
				},
				permission: [
					'console:product.delete',
				],
			})
		})

		it.each([
			[
				'no query parameter',
				{
					byQuery: '',
					keys: {
						delete: 'console:product.delete',
					},
				},
				'[ACL] `byQuery` names no query parameter',
			],
			[
				'an empty map',
				{
					byQuery: 'action',
					keys: {},
				},
				'[ACL] the `action` map names no key',
			],
			[
				'a blank key',
				{
					byQuery: 'action',
					keys: {
						archive: '',
						delete: 'console:product.delete',
					},
				},
				'[ACL] the `action` map names no key for `archive`',
			],
		])(
			'refuses a map with %s when the class is declared',
			(_, map, message) => {
				expect(() => ACL(map)).toThrow(message)
			},
		)
	})

	describe('@Public', () => {
		it('should mark the route public and apply no guard', () => {
			class Controller {
				@Public()
				handler() {}
			}

			expect(getGuards(Controller.prototype, 'handler')).toEqual([])

			const reflector = new Reflector()
			expect(
				reflector.get<boolean>(PUBLIC_KEY, Controller.prototype.handler),
			).toBe(true)
		})
	})

	describe('@Profile', () => {
		it('should return request.user from the execution context', () => {
			const user = {
				user_id: 'u1',
			}
			const context = {
				switchToHttp: () => ({
					getRequest: () => ({
						user,
					}),
				}),
			} as unknown as ExecutionContext

			expect(profileFactory(undefined, context)).toBe(user)
			expect(typeof Profile).toBe('function')
		})
	})
})
