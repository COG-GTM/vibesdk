/**
 * Sandbox policy for generated app previews.
 * Shared between the preview iframe (`sandbox` attribute) and the worker's
 * preview responses (`Content-Security-Policy: sandbox ...`).
 *
 * `allow-same-origin` is deliberately absent: when no separate
 * CUSTOM_PREVIEW_DOMAIN is configured, previews are served from the platform's
 * own origin, and generated app code must never run with platform-origin
 * privileges (session cookies, localStorage, credentialed `/api/*` calls).
 */
export const PREVIEW_SANDBOX_TOKENS = [
	'allow-scripts',
	'allow-forms',
	'allow-modals',
	'allow-popups',
	'allow-pointer-lock',
	'allow-orientation-lock',
	'allow-presentation',
] as const;

/** Value for an iframe's `sandbox` attribute. */
export const PREVIEW_SANDBOX_ATTRIBUTE = PREVIEW_SANDBOX_TOKENS.join(' ');

/**
 * `Content-Security-Policy` value that puts a preview document into an opaque
 * origin regardless of how it is embedded (or opened directly).
 */
export const PREVIEW_SANDBOX_CSP = `sandbox ${PREVIEW_SANDBOX_ATTRIBUTE}`;
