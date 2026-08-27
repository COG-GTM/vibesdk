/**
 * Tenant isolation primitives for sandbox containers.
 *
 * Containers are never shared between users: pooling only ever groups sessions
 * that belong to the same tenant, and every filesystem path handed to a
 * container is confined to the instance directory it belongs to.
 */

export enum AllocationStrategy {
    MANY_TO_ONE = 'many_to_one',
    ONE_TO_ONE = 'one_to_one',
}

export const WORKSPACE_ROOT = '/workspace';

const DEFAULT_MAX_SANDBOX_INSTANCES = 10;

/**
 * Ids that can be embedded verbatim in a container id or a filesystem path
 */
const SAFE_ID = /^[A-Za-z0-9_.-]{1,128}$/;

/**
 * Injective encoding of a tenant id into a container id segment.
 * Ids outside the safe charset are hex encoded so that two distinct tenants can
 * never map onto the same container.
 */
function tenantSegment(userId: string): string {
    if (SAFE_ID.test(userId)) {
        return `u-${userId}`;
    }
    let hex = '';
    for (const byte of new TextEncoder().encode(userId)) {
        hex += byte.toString(16).padStart(2, '0');
    }
    return `h-${hex}`;
}

function hashToPoolIndex(sessionId: string, maxInstances: number): number {
    let hash = 0;
    for (let i = 0; i < sessionId.length; i++) {
        hash = (hash << 5) - hash + sessionId.charCodeAt(i);
        hash = hash & hash;
    }
    return Math.abs(hash) % maxInstances;
}

export function parseMaxSandboxInstances(rawValue: string | undefined): number {
    const parsed = Number(rawValue);
    if (!Number.isFinite(parsed) || parsed < 1) {
        return DEFAULT_MAX_SANDBOX_INSTANCES;
    }
    return Math.floor(parsed);
}

/**
 * Resolve the container a session runs in.
 *
 * Under `many_to_one` a tenant's sessions are distributed over that tenant's own
 * pool of at most `maxInstances` containers. Sessions of different tenants never
 * land in the same container, so no instance directory (and no `.dev.vars`) is
 * ever readable by another user's app. Without a tenant id the session gets a
 * dedicated container rather than an unowned shared one.
 */
export function resolveSandboxContainerId(params: {
    sessionId: string;
    userId: string | undefined;
    allocationStrategy: string | undefined;
    maxSandboxInstances: string | undefined;
}): string {
    const { sessionId, userId, allocationStrategy, maxSandboxInstances } = params;
    if (allocationStrategy !== AllocationStrategy.MANY_TO_ONE) {
        return sessionId;
    }
    if (!userId || userId.trim().length === 0) {
        return sessionId;
    }
    const poolIndex = hashToPoolIndex(sessionId, parseMaxSandboxInstances(maxSandboxInstances));
    return `container-pool-${tenantSegment(userId.trim())}-${poolIndex}`;
}

/**
 * Instance ids are used as directory names and in shell commands
 */
export function assertSafeInstanceId(instanceId: string): string {
    if (!SAFE_ID.test(instanceId) || instanceId === '.' || instanceId === '..') {
        throw new Error(`Invalid instance id: ${instanceId}`);
    }
    return instanceId;
}

export function getInstanceDirectory(instanceId: string): string {
    return `${WORKSPACE_ROOT}/${assertSafeInstanceId(instanceId)}`;
}

function normalizeRelativePath(relativePath: string): string {
    const segments: string[] = [];
    for (const segment of relativePath.split('/')) {
        if (segment === '' || segment === '.') {
            continue;
        }
        if (segment === '..') {
            if (segments.length === 0) {
                throw new Error(`Path escapes the instance directory: ${relativePath}`);
            }
            segments.pop();
            continue;
        }
        segments.push(segment);
    }
    if (segments.length === 0) {
        throw new Error(`Empty file path: ${relativePath}`);
    }
    return segments.join('/');
}

/**
 * Resolve a project relative path to an absolute path that is guaranteed to stay
 * inside the instance directory. Absolute paths, `..` traversal and NUL bytes
 * are rejected instead of silently reaching a sibling tenant's files.
 */
export function resolveInstancePath(instanceId: string, relativePath: string): string {
    if (typeof relativePath !== 'string' || relativePath.length === 0) {
        throw new Error('File path is required');
    }
    if (relativePath.includes('\0')) {
        throw new Error(`Invalid file path: ${relativePath}`);
    }
    if (relativePath.startsWith('/') || /^[A-Za-z]:[\\/]/.test(relativePath)) {
        throw new Error(`Absolute file paths are not allowed: ${relativePath}`);
    }
    if (relativePath.includes('\\')) {
        throw new Error(`Backslashes are not allowed in file paths: ${relativePath}`);
    }
    return `${getInstanceDirectory(instanceId)}/${normalizeRelativePath(relativePath)}`;
}

/**
 * Single quote a value for safe interpolation into a shell command
 */
export function shellQuote(value: string): string {
    return `'${value.replace(/'/g, `'\\''`)}'`;
}
