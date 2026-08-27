import { isDev } from './envs';
import { getPreviewDomain, isLocalHost } from './urls';

export interface ScreenshotTargetValidation {
	allowed: boolean;
	reason?: string;
}

/** Hostname suffixes that never point at a public preview. */
const BLOCKED_HOST_SUFFIXES = ['.local', '.localhost', '.internal', '.home.arpa'];

/** Tunnel domain used for previews when running in dev/tunnel mode. */
const TUNNEL_DOMAIN = 'trycloudflare.com';

const IPV4_PATTERN = /^\d{1,3}(\.\d{1,3}){3}$/;

function isIpLiteral(hostname: string): boolean {
	return IPV4_PATTERN.test(hostname) || hostname.includes(':');
}

/**
 * Preview hosts are always subdomains of the deployment's domains
 * (`<port>-<instance>.<preview domain>`, `b-<agent>-<token>.<preview domain>`).
 * The apex domain itself is the platform origin and is only reachable through
 * an exact agent preview prefix, so it is deliberately not matched here.
 */
function isSubdomainOf(hostname: string, domain: string): boolean {
	const bare = domain.split(':')[0].toLowerCase();
	if (!bare) return false;
	return hostname.endsWith(`.${bare}`);
}

/**
 * Origin plus path prefix a target must sit under to count as an exact
 * agent-scoped preview match. Query and fragment are dropped so a signed
 * preview token in the reference URL does not have to be reproduced.
 */
function toPrefix(url: string): string | null {
	try {
		const parsed = new URL(url);
		return `${parsed.origin}${parsed.pathname}`;
	} catch {
		return null;
	}
}

/**
 * Validate a screenshot target before it is handed to Cloudflare Browser
 * Rendering with the platform's account-level API token.
 *
 * A target is accepted only when it is one of the deployment's own preview
 * surfaces: the agent's own preview URL (origin + path prefix), a host under
 * the configured preview/custom domain, or, in dev/tunnel mode, loopback and
 * cloudflared tunnel hosts. Everything else (arbitrary hosts, IP literals,
 * non-http(s) schemes, embedded credentials) is rejected so the renderer
 * cannot be used as a fetch proxy against third-party or internal targets.
 */
export function validateScreenshotTarget(
	rawUrl: string,
	env: Env,
	agentPreviewUrls: string[] = [],
): ScreenshotTargetValidation {
	let parsed: URL;
	try {
		parsed = new URL(rawUrl);
	} catch {
		return { allowed: false, reason: 'Screenshot URL is not a valid absolute URL' };
	}

	if (parsed.username || parsed.password) {
		return { allowed: false, reason: 'Screenshot URL must not contain credentials' };
	}

	const hostname = parsed.hostname.toLowerCase();
	const devMode = isDev(env) || Boolean(env.USE_TUNNEL_FOR_PREVIEW);
	const loopback = isLocalHost(hostname);

	if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && devMode && loopback)) {
		return { allowed: false, reason: 'Screenshot URL must use https' };
	}

	if (loopback) {
		return devMode
			? { allowed: true }
			: { allowed: false, reason: 'Screenshot target host is not an allowed preview host' };
	}

	if (isIpLiteral(hostname)) {
		return { allowed: false, reason: 'Screenshot target host is not an allowed preview host' };
	}

	if (BLOCKED_HOST_SUFFIXES.some((suffix) => hostname.endsWith(suffix)) || !hostname.includes('.')) {
		return { allowed: false, reason: 'Screenshot target host is not an allowed preview host' };
	}

	const target = `${parsed.origin}${parsed.pathname}`;
	for (const previewUrl of agentPreviewUrls) {
		const prefix = toPrefix(previewUrl);
		if (prefix && target.startsWith(prefix)) {
			return { allowed: true };
		}
	}

	const allowedDomains = [getPreviewDomain(env), env.CUSTOM_DOMAIN].filter(
		(domain): domain is string => typeof domain === 'string' && domain.trim() !== '',
	);
	if (allowedDomains.some((domain) => isSubdomainOf(hostname, domain))) {
		return { allowed: true };
	}

	if (devMode && isSubdomainOf(hostname, TUNNEL_DOMAIN)) {
		return { allowed: true };
	}

	return { allowed: false, reason: 'Screenshot target host is not an allowed preview host' };
}
