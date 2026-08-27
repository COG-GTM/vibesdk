import { describe, expect, it } from 'vitest';
import { parse } from 'jsonc-parser';
import {
	isFileModifiable,
	normalizeFilePath,
	setJsoncTopLevelName,
} from './utils';

describe('normalizeFilePath', () => {
	it.each([
		['./wrangler.jsonc', 'wrangler.jsonc'],
		['/wrangler.jsonc', 'wrangler.jsonc'],
		['a/../wrangler.jsonc', 'wrangler.jsonc'],
		['foo//bar', 'foo/bar'],
		['..\\wrangler.jsonc', 'wrangler.jsonc'],
		['../../etc/passwd', 'etc/passwd'],
	])('normalizes %s', (path, expected) => {
		expect(normalizeFilePath(path)).toBe(expected);
	});
});

describe('isFileModifiable', () => {
	it.each([
		'wrangler.jsonc',
		'./wrangler.jsonc',
		'/wrangler.jsonc',
		'a/../wrangler.jsonc',
		'..\\wrangler.jsonc',
	])('rejects %s', (path) => {
		expect(
			isFileModifiable(path, new Set(['./wrangler.jsonc'])).allowed,
		).toBe(false);
	});

	it('allows unrelated paths', () => {
		expect(
			isFileModifiable('src/wrangler.jsonc.ts', ['wrangler.jsonc'])
				.allowed,
		).toBe(true);
		expect(
			isFileModifiable('src/config.ts', ['wrangler.jsonc']).allowed,
		).toBe(true);
	});

	it('allows files when protected paths are unavailable', () => {
		expect(isFileModifiable('src/config.ts', undefined).allowed).toBe(true);
		expect(isFileModifiable('src/config.ts', null).allowed).toBe(true);
	});
});

describe('setJsoncTopLevelName', () => {
	it('updates only the top-level name in JSONC', () => {
		const content = `{
			"settings": {
				"name": "decoy"
			},
			"name":
				"original",
			// keep this comment
			"compatibility_date": "2024-01-01",
		}`;
		const updated = setJsoncTopLevelName(content, 'forced-name');
		const parsed = parse(updated) as {
			name: string;
			settings: { name: string };
		};

		expect(parsed.name).toBe('forced-name');
		expect(parsed.settings.name).toBe('decoy');
	});
});
