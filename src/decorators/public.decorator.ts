import { SetMetadata } from '@nestjs/common'

import { PUBLIC_KEY } from '@/access.constants.js'

/**
 * Declares a route deliberately public. It adds no guard: it records the
 * decision, so an unguarded route reads as chosen rather than forgotten.
 */
export const Public = () => SetMetadata(PUBLIC_KEY, true)
