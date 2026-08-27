import { describe, expect, it } from 'vitest';
import { validateScreenshotTarget } from './screenshot-target';

function makeEnv(overrides: Record<string, unknown> = {}): Env {
	return {
		ENVIRONMENT: 'production',
		CUSTOM_DOMAIN: 'app.example.com',
		CUSTOM_PREVIEW_DOMAIN: '',
		USE_TUNNEL_FOR_PREVIEW: '',
		...overrides,
	} as unknown as Env;
}

describe('validateScreenshotTarget', () => {
	it('rejects an attacker-controlled host', () => {
		const result = validateScreenshotTarget('https://attacker.example.com/', makeEnv());

		expect(result.allowed).toBe(false);
	});

	it('rejects a cloud metadata IP address in non-dev mode', () => {
		const result = validateScreenshotTarget(
			'http://169.254.169.254/latest/meta-data/',
			makeEnv(),
		);

		expect(result.allowed).toBe(false);
	});

	it('rejects a loopback IP address in non-dev mode', () => {
		const result = validateScreenshotTarget('https://127.0.0.1/', makeEnv());

		expect(result.allowed).toBe(false);
	});

	it('rejects non-HTTP(S) URLs', () => {
		const result = validateScreenshotTarget('file:///etc/passwd', makeEnv());

		expect(result.allowed).toBe(false);
	});

	it('rejects URLs with embedded credentials', () => {
		const result = validateScreenshotTarget(
			'https://user:pass@preview.example.com/',
			makeEnv({ CUSTOM_PREVIEW_DOMAIN: 'preview.example.com' }),
		);

		expect(result.allowed).toBe(false);
	});

	it('allows a host under the configured preview domain', () => {
		const result = validateScreenshotTarget(
			'https://8080-i-abc.preview.example.com/',
			makeEnv({ CUSTOM_PREVIEW_DOMAIN: 'preview.example.com' }),
		);

		expect(result.allowed).toBe(true);
	});

	it('allows a URL under the agent preview path prefix', () => {
		const agentPreviewUrl =
			'https://app.example.com/space/agent1/preview/main/?t=tok';
		const result = validateScreenshotTarget(
			agentPreviewUrl,
			makeEnv(),
			[agentPreviewUrl],
		);

		expect(result.allowed).toBe(true);
	});

	it('rejects a different space preview path', () => {
		const result = validateScreenshotTarget(
			'https://app.example.com/space/other/preview/main/',
			makeEnv(),
			['https://app.example.com/space/agent1/preview/main/?t=tok'],
		);

		expect(result.allowed).toBe(false);
	});

	it('allows loopback targets in dev mode', () => {
		const result = validateScreenshotTarget(
			'http://127.0.0.1:5173/',
			makeEnv({ ENVIRONMENT: 'dev' }),
		);

		expect(result.allowed).toBe(true);
	});

	it('allows loopback targets when tunnel preview mode is enabled', () => {
		const result = validateScreenshotTarget(
			'http://localhost:5173/',
			makeEnv({ USE_TUNNEL_FOR_PREVIEW: 'true' }),
		);

		expect(result.allowed).toBe(true);
	});
});
