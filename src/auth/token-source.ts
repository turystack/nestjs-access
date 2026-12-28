import type { AccessOptions, AccessTokenSource } from '@/access.types.js'

export const DEFAULT_COOKIE_NAME = 'session'
export const DEFAULT_REFRESH_COOKIE_NAME = 'refresh'

/**
 * Reads one cookie from a request.
 *
 * `request.cookies` is only populated when the application installed a cookie
 * parser, and a guard that silently authorizes nobody because a middleware is
 * missing is the worst kind of failure — it looks like a wrong password. So the
 * raw `Cookie` header is parsed as a fallback, and no consumer is forced to add
 * a dependency to authenticate.
 */
export function readCookie(
	request: {
		cookies?: Record<string, string | undefined>
		headers?: Record<string, string | string[] | undefined>
	},
	name: string,
): string | undefined {
	const parsed = request.cookies?.[name]

	if (parsed) {
		return parsed
	}

	const header = request.headers?.cookie

	if (typeof header !== 'string') {
		return undefined
	}

	for (const part of header.split(';')) {
		const separator = part.indexOf('=')

		if (separator === -1) {
			continue
		}

		const partName = part.slice(0, separator).trim()

		if (partName !== name) {
			continue
		}

		const value = part.slice(separator + 1).trim()

		return value.length > 0 ? decoded(value) : undefined
	}

	return undefined
}

/** A value no encoder wrote stays as it came: the token check refuses it with 401. */
function decoded(value: string): string {
	try {
		return decodeURIComponent(value)
	} catch {
		return value
	}
}

function readHeaderToken(request: {
	headers?: Record<string, string | string[] | undefined>
}): string | undefined {
	const authorization = request.headers?.authorization

	if (typeof authorization !== 'string') {
		return undefined
	}

	const [accessToken] = authorization.split(' ').reverse()

	return accessToken || undefined
}

/**
 * Where the access token comes from, per the module's configuration.
 *
 * A browser session delivered as an httpOnly cookie is unreadable by
 * JavaScript, which is the point: the token cannot be exfiltrated by a script
 * on the page. A server-to-server client has no cookie jar to rely on and sends
 * `Authorization: Bearer`. `both` exists because one API commonly serves both,
 * and it reads the header first so an explicit bearer always wins over an
 * ambient cookie.
 */
export function readAccessToken(
	request: {
		cookies?: Record<string, string | undefined>
		headers?: Record<string, string | string[] | undefined>
	},
	options: Pick<
		AccessOptions,
		'cookieName' | 'cookiePerClient' | 'tokenSource'
	>,
	clients: readonly string[] = [],
): string | undefined {
	const source: AccessTokenSource = options.tokenSource ?? 'header'
	const cookieName = options.cookieName ?? DEFAULT_COOKIE_NAME
	const perClient = options.cookiePerClient === true && clients.length > 0
	const fromCookie = () =>
		perClient
			? clients
					.map((client) => readCookie(request, `${cookieName}_${client}`))
					.find((token) => token !== undefined)
			: readCookie(request, cookieName)

	if (source === 'header') {
		return readHeaderToken(request)
	}

	if (source === 'cookie') {
		return fromCookie()
	}

	return readHeaderToken(request) ?? fromCookie()
}

/**
 * Whether a request with no access token still belongs to someone signed in,
 * so an `@OptionalAuth()` route refuses it instead of serving a visitor:
 *
 * - an `Authorization` header that holds no token;
 * - a refresh cookie on its own. The browser drops the access cookie the moment
 *   it expires, so what an expired session sends is the refresh cookie alone.
 */
export function carriesSession(
	request: {
		cookies?: Record<string, string | undefined>
		headers?: Record<string, string | string[] | undefined>
	},
	options: Pick<
		AccessOptions,
		'cookiePerClient' | 'refreshCookieName' | 'tokenSource'
	>,
	clients: readonly string[] = [],
): boolean {
	const source: AccessTokenSource = options.tokenSource ?? 'header'
	const sendsHeader = source !== 'cookie' && !!request.headers?.authorization

	if (sendsHeader || source === 'header') {
		return sendsHeader
	}

	const name = options.refreshCookieName ?? DEFAULT_REFRESH_COOKIE_NAME
	const names =
		options.cookiePerClient === true && clients.length > 0
			? clients.map((client) => `${name}_${client}`)
			: [
					name,
				]

	return names.some((cookie) => readCookie(request, cookie) !== undefined)
}
