import { describe, expect, it } from 'vitest'

import type { AccessAclMetadata } from '@/access.types.js'

import {
	aclMapProblem,
	aclPermissionFor,
	aclPermissionsOf,
} from '@/acl/acl.keys.js'
import { AccessInvalidChoiceException } from '@/exceptions/access-invalid-choice.exception.js'

const impact: AccessAclMetadata = {
	byQuery: 'action',
	keys: {
		delete: 'console:product.delete',
		update: 'console:product.update',
	},
	permission: [
		'console:product.delete',
		'console:product.update',
	],
}

describe('aclPermissionsOf', () => {
	it('lists the fixed key alone', () => {
		expect(
			aclPermissionsOf({
				permission: 'console:product.read',
			}),
		).toEqual([
			'console:product.read',
		])
	})

	it('lists every key of a map, as a copy', () => {
		const keys = aclPermissionsOf(impact)

		expect(keys).toEqual([
			'console:product.delete',
			'console:product.update',
		])
		expect(keys).not.toBe(impact.permission)
	})

	it('reads metadata written by hand as found: no key, or only its string keys', () => {
		expect(aclPermissionsOf({} as AccessAclMetadata)).toEqual([])
		expect(
			aclPermissionsOf({
				permission: [
					'console:product.read',
					7,
				],
			} as unknown as AccessAclMetadata),
		).toEqual([
			'console:product.read',
		])
	})
})

describe('aclPermissionFor', () => {
	it('answers a fixed key whatever the query says', () => {
		expect(
			aclPermissionFor(
				{
					permission: 'console:product.read',
				},
				{
					query: {
						action: 'delete',
					},
				},
			),
		).toBe('console:product.read')
	})

	it('answers the key the query value names', () => {
		expect(
			aclPermissionFor(impact, {
				query: {
					action: 'update',
				},
			}),
		).toBe('console:product.update')
	})

	it('refuses a value the map does not name', () => {
		expect(() =>
			aclPermissionFor(impact, {
				query: {
					action: 'archive',
				},
			}),
		).toThrow(AccessInvalidChoiceException)
	})
})

describe('aclMapProblem', () => {
	it('has nothing to say about a fixed key, no metadata or a well-formed map', () => {
		expect(
			aclMapProblem({
				permission: 'console:product.read',
			}),
		).toBeUndefined()
		expect(aclMapProblem(undefined)).toBeUndefined()
		expect(aclMapProblem(impact)).toBeUndefined()
	})

	it.each([
		[
			{
				byQuery: 'action',
			},
			'the `action` map names no key',
		],
		[
			{
				byQuery: 'action',
				keys: [
					'console:product.delete',
				],
			},
			'the `action` map names no key',
		],
		[
			{
				byQuery: 'action',
				keys: 'console:product.delete',
			},
			'the `action` map names no key',
		],
		[
			{
				keys: {
					delete: 'console:product.delete',
				},
			},
			'`byQuery` names no query parameter',
		],
		[
			{
				byQuery: 'action',
				keys: {
					delete: 7,
				},
			},
			'the `action` map names no key for `delete`',
		],
	])('names what is wrong with %j', (metadata, problem) => {
		expect(aclMapProblem(metadata)).toBe(problem)
	})
})

describe('aclPermissionFor on a map written by hand', () => {
	it('throws a named configuration error, never a TypeError', () => {
		expect(() =>
			aclPermissionFor(
				{
					byQuery: 'action',
					permission: [],
				} as unknown as AccessAclMetadata,
				{
					query: {
						action: 'delete',
					},
				},
			),
		).toThrow('[ACL] the `action` map names no key')
	})
})
