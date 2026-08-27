import { describe, expect, it } from 'vitest';
import {
	applyPreviewIsolationHeaders,
	buildPreviewContentSecurityPolicy,
	filterPlatformCookies,
} from './previewIsolation';

type PreviewEnv = Pick<Env, 'CUSTOM_DOMAIN' | 'CUSTOM_PREVIEW_DOMAIN'>;

const sameOriginEnvs = [
	{
		CUSTOM_DOMAIN: 'app.example.com',
		CUSTOM_PREVIEW_DOMAIN: '',
	},
	{
		CUSTOM_DOMAIN: 'app.example.com',
		CUSTOM_PREVIEW_DOMAIN: 'app.example.com',
	},
	{
		CUSTOM_DOMAIN: 'app.example.com',
	},
] as const;

const sameOriginEnv = sameOriginEnvs[0] as PreviewEnv;

describe('buildPreviewContentSecurityPolicy', () => {
	it('sandboxes same-origin previews without same-origin access', () => {
		for (const env of sameOriginEnvs) {
			const csp = buildPreviewContentSecurityPolicy(env as unknown as Env);

			expect(csp).toContain('sandbox');
			expect(csp).not.toContain('allow-same-origin');
			expect(csp).not.toContain('allow-top-navigation');
			expect(csp).not.toContain('allow-popups-to-escape-sandbox');
		}
	});

	it('allows same-origin access on a separate preview domain', () => {
		const csp = buildPreviewContentSecurityPolicy({
			CUSTOM_DOMAIN: 'app.example.com',
			CUSTOM_PREVIEW_DOMAIN: 'preview.example.com',
		} as Env);

		expect(csp).toContain('sandbox');
		expect(csp).toContain('allow-same-origin');
	});

	it('allows framing by the platform origin', () => {
		const csp = buildPreviewContentSecurityPolicy(sameOriginEnv as Env);

		expect(csp).toContain("frame-ancestors 'self' https://app.example.com");
	});
});

describe('applyPreviewIsolationHeaders', () => {
	it('overrides app security headers while preserving the response', async () => {
		const response = new Response('preview body', {
			status: 201,
			headers: {
				'Content-Security-Policy': 'default-src *',
				'Content-Security-Policy-Report-Only': 'default-src *',
				'Cross-Origin-Opener-Policy': 'unsafe-none',
				'X-Frame-Options': 'ALLOWALL',
				'X-App-Header': 'preserved',
			},
		});

		const isolated = applyPreviewIsolationHeaders(sameOriginEnv as Env, response);

		expect(isolated.status).toBe(201);
		expect(await isolated.text()).toBe('preview body');
		expect(isolated.headers.get('Content-Security-Policy')).toBe(
			buildPreviewContentSecurityPolicy(sameOriginEnv as Env),
		);
		expect(isolated.headers.get('Content-Security-Policy-Report-Only')).toBeNull();
		expect(isolated.headers.get('Cross-Origin-Opener-Policy')).toBe('same-origin');
		expect(isolated.headers.get('X-Frame-Options')).toBeNull();
		expect(isolated.headers.get('X-App-Header')).toBe('preserved');
	});

	it('returns WebSocket upgrade responses unchanged', () => {
		const response = new Response('upgrade', {
			headers: { Upgrade: 'websocket' },
		});

		expect(applyPreviewIsolationHeaders(sameOriginEnv as Env, response)).toBe(response);
	});
});

describe('filterPlatformCookies', () => {
	it('removes platform cookies and keeps app cookies', () => {
		const filtered = filterPlatformCookies(
			'accessToken=a; auth_token=b; jwt=c; csrf-token=d; __space_preview=e; app_cookie=hello%20world',
		);

		expect(filtered).toBe('app_cookie=hello%20world');
	});

	it('forwards app cookie values verbatim, including padded base64', () => {
		expect(filterPlatformCookies('accessToken=a; app_state=eyJhIjoxfQ==')).toBe('app_state=eyJhIjoxfQ==');
	});

	it('returns null when no cookies remain', () => {
		expect(
			filterPlatformCookies(
				'accessToken=a; auth_token=b; jwt=c; csrf-token=d; __space_preview=e',
			),
		).toBeNull();
	});
});
