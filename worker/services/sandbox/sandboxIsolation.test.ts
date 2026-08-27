import { describe, expect, it } from 'vitest';
import {
    AllocationStrategy,
    assertSafeInstanceId,
    getInstanceDirectory,
    parseMaxSandboxInstances,
    resolveInstancePath,
    resolveSandboxContainerId,
    shellQuote,
} from './sandboxIsolation';

describe('resolveSandboxContainerId', () => {
    const manyToOne = {
        allocationStrategy: AllocationStrategy.MANY_TO_ONE,
        maxSandboxInstances: '10',
    };

    it('uses the session id when not pooling', () => {
        expect(resolveSandboxContainerId({
            sessionId: 'session-1',
            userId: 'user-1',
            allocationStrategy: AllocationStrategy.ONE_TO_ONE,
            maxSandboxInstances: '10',
        })).toBe('session-1');
    });

    it('never places two users in the same container', () => {
        const containers = new Map<string, Set<string>>();
        for (let user = 0; user < 200; user++) {
            for (let session = 0; session < 20; session++) {
                const userId = `user-${user}`;
                const containerId = resolveSandboxContainerId({
                    ...manyToOne,
                    sessionId: `session-${user}-${session}`,
                    userId,
                });
                const owners = containers.get(containerId) ?? new Set<string>();
                owners.add(userId);
                containers.set(containerId, owners);
            }
        }
        for (const owners of containers.values()) {
            expect(owners.size).toBe(1);
        }
    });

    it('bounds the number of containers per user', () => {
        const containers = new Set<string>();
        for (let session = 0; session < 100; session++) {
            containers.add(resolveSandboxContainerId({
                ...manyToOne,
                sessionId: `session-${session}`,
                userId: 'user-1',
            }));
        }
        expect(containers.size).toBeLessThanOrEqual(10);
        expect(containers.size).toBeGreaterThan(1);
    });

    it('is deterministic for the same user and session', () => {
        const args = { ...manyToOne, sessionId: 'session-abc', userId: 'user-abc' };
        expect(resolveSandboxContainerId(args)).toBe(resolveSandboxContainerId(args));
    });

    it('falls back to a dedicated container when the tenant is unknown', () => {
        expect(resolveSandboxContainerId({ ...manyToOne, sessionId: 'session-1', userId: undefined })).toBe('session-1');
        expect(resolveSandboxContainerId({ ...manyToOne, sessionId: 'session-1', userId: '  ' })).toBe('session-1');
    });

    it('encodes tenant ids that are unsafe for container ids without colliding', () => {
        const first = resolveSandboxContainerId({ ...manyToOne, sessionId: 's', userId: 'user/../other' });
        const second = resolveSandboxContainerId({ ...manyToOne, sessionId: 's', userId: 'user/../another' });
        expect(first).not.toBe(second);
        expect(first).toMatch(/^container-pool-h-[0-9a-f]+-\d+$/);
    });
});

describe('parseMaxSandboxInstances', () => {
    it('defaults to 10 for missing or invalid values', () => {
        expect(parseMaxSandboxInstances(undefined)).toBe(10);
        expect(parseMaxSandboxInstances('')).toBe(10);
        expect(parseMaxSandboxInstances('abc')).toBe(10);
        expect(parseMaxSandboxInstances('0')).toBe(10);
        expect(parseMaxSandboxInstances('-5')).toBe(10);
    });

    it('parses positive values', () => {
        expect(parseMaxSandboxInstances('25')).toBe(25);
    });
});

describe('resolveInstancePath', () => {
    it('resolves project relative paths inside the instance directory', () => {
        expect(resolveInstancePath('i-abc', 'src/index.ts')).toBe('/workspace/i-abc/src/index.ts');
        expect(resolveInstancePath('i-abc', './src/../src/app.tsx')).toBe('/workspace/i-abc/src/app.tsx');
    });

    it('rejects paths that escape the instance directory', () => {
        expect(() => resolveInstancePath('i-abc', '../i-victim/.dev.vars')).toThrow();
        expect(() => resolveInstancePath('i-abc', 'src/../../i-victim/.dev.vars')).toThrow();
        expect(() => resolveInstancePath('i-abc', '/workspace/i-victim/.dev.vars')).toThrow();
        expect(() => resolveInstancePath('i-abc', 'C:\\workspace\\i-victim')).toThrow();
        expect(() => resolveInstancePath('i-abc', '..\\i-victim\\.dev.vars')).toThrow();
        expect(() => resolveInstancePath('i-abc', 'src/index\0.ts')).toThrow();
        expect(() => resolveInstancePath('i-abc', '')).toThrow();
        expect(() => resolveInstancePath('i-abc', '.')).toThrow();
    });

    it('rejects instance ids that are not plain directory names', () => {
        expect(() => resolveInstancePath('../etc', 'passwd')).toThrow();
        expect(() => assertSafeInstanceId('i-abc/../i-victim')).toThrow();
        expect(() => assertSafeInstanceId('..')).toThrow();
        expect(() => assertSafeInstanceId('i-abc; rm -rf /')).toThrow();
        expect(getInstanceDirectory('i-abc')).toBe('/workspace/i-abc');
    });
});

describe('shellQuote', () => {
    it('neutralises shell metacharacters', () => {
        expect(shellQuote('src/app.ts')).toBe(`'src/app.ts'`);
        expect(shellQuote(`a'$(id)b`)).toBe(`'a'\\''$(id)b'`);
    });
});
