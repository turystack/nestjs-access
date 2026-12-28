import { getCurrentContext, runWithContext } from '@turystack/nestjs-context'
import { afterEach, describe, expect, it } from 'vitest'

import {
	publishProfileToContext,
	resetAccessContextPublisher,
} from '@/access.context.js'

afterEach(() => {
	resetAccessContextPublisher()
})

describe('publishProfileToContext — locale', () => {
	it("publishes the person's locale on the actor", async () => {
		await runWithContext({}, async () => {
			await publishProfileToContext({
				locale: 'fr',
				organization_id: null,
				user_id: 'user-1',
			})

			expect(getCurrentContext()?.actor).toEqual({
				id: 'user-1',
				locale: 'fr',
			})
		})
	})

	it('leaves the key out when the profile has no locale', async () => {
		await runWithContext({}, async () => {
			await publishProfileToContext({
				organization_id: null,
				user_id: 'user-1',
			})

			expect(getCurrentContext()?.actor).not.toHaveProperty('locale')
		})
	})
})
