import { CsrfService } from '../services/csrf/CsrfService';
import { SPACE_PREVIEW_COOKIE_NAME } from './spacePreviewToken';
import { getPreviewDomain, getProtocolForHost, isSeparatePreviewDomain } from './urls';

/**
 * Preview responses carry HTML/JS authored by the generated app (i.e. by the
 * requesting user and the model). Path-based previews are served from the
 * preview domain, which falls back to `CUSTOM_DOMAIN` when
 * `CUSTOM_PREVIEW_DOMAIN` is unset, so by default a preview shares its browser
 * origin with the SPA and the cookie-authenticated `/api/*` surface. Without a
 * policy on the response, app script would run with the viewer's platform
 * authority: authenticated `fetch('/api/...')`, platform `localStorage`, and
 * `window.top` access from the editor iframe.
 *
 * We therefore force the preview document into a CSP sandbox. Omitting
 * `allow-same-origin` puts the document in an opaque origin, which severs it
 * from the platform origin's cookies, storage and DOM regardless of the
 * configured domain. When a genuinely separate preview domain is configured the
 * document already has its own origin, so `allow-same-origin` is granted there
 * and apps keep cookies/storage.
 *
 * `allow-top-navigation` and `allow-popups-to-escape-sandbox` are deliberately
 * never granted: both would let app code reach an unsandboxed, platform-origin
 * browsing context.
 */
const PREVIEW_SANDBOX_TOKENS = [
	'allow-scripts',
	'allow-forms',
	'allow-modals',
	'allow-popups',
	'allow-downloads',
	'allow-pointer-lock',
	'allow-orientation-lock',
	'allow-presentation',
] as const;

/**
 * Response headers a generated app must not control, because they would
 * override the isolation policy we apply (or frame-bust the editor).
 */
const OVERRIDDEN_PREVIEW_HEADERS = [
	'Content-Security-Policy',
	'Content-Security-Policy-Report-Only',
	'Cross-Origin-Opener-Policy',
	'X-Frame-Options',
] as const;

/**
 * Platform cookies that must never reach generated app code. The preview cookie
 * is consumed by the platform before forwarding, and the auth/CSRF cookies
 * belong to the viewer's platform session: app code (server-side inside the
 * Worker Loader worker, or client-side) has no legitimate use for them.
 */
const PLATFORM_COOKIE_NAMES = [
	'accessToken',
	'auth_token',
	'jwt',
	CsrfService.COOKIE_NAME,
	SPACE_PREVIEW_COOKIE_NAME,
] as const;

function platformOrigins(env: Env): string[] {
	return [env.CUSTOM_DOMAIN, getPreviewDomain(env)]
		.filter((host): host is string => !!host && host.trim() !== '')
		.map((host) => `${getProtocolForHost(host)}://${host}`);
}

/**
 * Build the `Content-Security-Policy` forced onto every preview response.
 * `frame-ancestors` keeps the preview embeddable only by the platform editor
 * (and by the preview domain itself), so a third-party site cannot frame a
 * preview and clickjack it.
 */
export function buildPreviewContentSecurityPolicy(env: Env): string {
	const sandboxTokens = [...PREVIEW_SANDBOX_TOKENS];
	if (isSeparatePreviewDomain(env)) {
		sandboxTokens.push('allow-same-origin');
	}
	const frameAncestors = ["'self'", ...platformOrigins(env), 'http://localhost:*', 'https://localhost:*'];
	return [`sandbox ${sandboxTokens.join(' ')}`, `frame-ancestors ${[...new Set(frameAncestors)].join(' ')}`].join('; ');
}

function isWebSocketResponse(response: Response): boolean {
	return response.status === 101 || response.headers.get('Upgrade')?.toLowerCase() === 'websocket';
}

/**
 * Apply origin isolation to a generated app's preview response: drop any
 * policy headers the app tried to set and force the sandbox CSP plus
 * opener/sniffing protections.
 */
export function applyPreviewIsolationHeaders(env: Env, response: Response): Response {
	// Upgrade responses have no body and immutable headers, and a WebSocket is
	// not a document, so no document policy applies.
	if (isWebSocketResponse(response)) {
		return response;
	}

	const headers = new Headers(response.headers);
	for (const name of OVERRIDDEN_PREVIEW_HEADERS) {
		headers.delete(name);
	}
	headers.set('Content-Security-Policy', buildPreviewContentSecurityPolicy(env));
	headers.set('Cross-Origin-Opener-Policy', 'same-origin');
	headers.set('X-Content-Type-Options', 'nosniff');

	return new Response(response.body, {
		status: response.status,
		statusText: response.statusText,
		headers,
	});
}

/**
 * Value for the `Cookie` header forwarded to a preview, with every platform
 * cookie removed. Pairs are forwarded verbatim (values may legitimately contain
 * `=`, so they are never re-encoded). Returns `null` when nothing is left.
 */
export function filterPlatformCookies(cookieHeader: string): string | null {
	const platformNames: readonly string[] = PLATFORM_COOKIE_NAMES;
	const forwarded = cookieHeader
		.split(';')
		.map((pair) => pair.trim())
		.filter((pair) => pair !== '')
		.filter((pair) => !platformNames.includes(pair.slice(0, pair.indexOf('=')).trim()));
	return forwarded.length > 0 ? forwarded.join('; ') : null;
}

/**
 * Strip platform cookies from a request before it is handed to generated app
 * code, so the app cannot read the viewer's session server-side either.
 */
export function stripPlatformCookies(request: Request): Request {
	const cookieHeader = request.headers.get('Cookie');
	if (!cookieHeader) return request;

	const forwarded = filterPlatformCookies(cookieHeader);
	if (forwarded === cookieHeader) return request;

	const headers = new Headers(request.headers);
	if (forwarded === null) {
		headers.delete('Cookie');
	} else {
		headers.set('Cookie', forwarded);
	}
	return new Request(request, { headers });
}
