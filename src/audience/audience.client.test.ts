import { describe, expect, it } from 'vitest'

import type { AccessOptions, AccessProfile } from '@/access.types.js'

import { admitsAudience, requestAudience } from '@/audience/audience.client.js'

const OPTIONS: Pick<AccessOptions, 'audiences' | 'permissions'> = {
	audiences: {
		auth: {
			public: true,
		},
		checkout: {
			clients: [
				'checkout',
			],
			permissions: 'customer',
		},
		console: {
			access: 'console:app.access',
			clients: [
				'console',
			],
			permissions: 'console',
		},
	},
	permissions: {},
}

const PERSON: AccessProfile = {
	organization_id: null,
	user_id: 'user-1',
}

describe('admitsAudience', () => {
	it('answers, before any session exists, whether the person holds the key the audience asks for', () => {
		expect(admitsAudience(OPTIONS, 'console', PERSON)).toBe(false)
		expect(
			admitsAudience(OPTIONS, 'console', {
				...PERSON,
				permission_ids: [
					'console:app.access',
				],
			}),
		).toBe(true)
	})

	it('admits everyone where no key is asked: none named, a public or undeclared audience', () => {
		expect(admitsAudience(OPTIONS, 'checkout', PERSON)).toBe(true)
		expect(admitsAudience(OPTIONS, 'auth', PERSON)).toBe(true)
		expect(admitsAudience(OPTIONS, 'partner', PERSON)).toBe(true)
		expect(admitsAudience(OPTIONS, undefined, PERSON)).toBe(true)
		expect(
			admitsAudience(
				{
					permissions: {},
				},
				'console',
				PERSON,
			),
		).toBe(true)
	})
})

describe('requestAudience', () => {
	const SERVED = [
		'console',
		'management',
	]

	// The router ignores case, so the audience does too: unread, it would skip the check of the client and of the key.
	it('reads the audience in whatever case the path spells it', () => {
		expect(requestAudience(SERVED, '/api/v1/CONSOLE/notifications')).toBe(
			'console',
		)
		expect(requestAudience(SERVED, '/api/V1/Management/items?a=1')).toBe(
			'management',
		)
	})
})
