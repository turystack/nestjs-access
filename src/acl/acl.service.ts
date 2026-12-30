import { Inject, Injectable } from '@nestjs/common'

import { ACCESS_OPTIONS } from '@/access.constants.js'
import type {
	AccessAclContext,
	AccessOptions,
	AccessProfile,
} from '@/access.types.js'

import { holdsPermission } from './acl.abilities.js'

import { AccessForbiddenException } from '@/exceptions/access-forbidden.exception.js'

@Injectable()
export class AccessService {
	constructor(
		@Inject(ACCESS_OPTIONS)
		private readonly options: AccessOptions,
	) {}

	public canPerformAction(
		user: AccessProfile,
		permission: string,
		context?: AccessAclContext,
	) {
		const authorized = holdsPermission(
			user,
			permission,
			this.options.permissions,
			context,
		)

		if (!authorized) {
			throw new AccessForbiddenException()
		}
	}
}
