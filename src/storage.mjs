/**
 * Forge KVS (@forge/kvs) storage adapter with automatic zero-dependency
 * in-memory fallback for local development, MCP server execution, CLI audits,
 * and automated test runs outside Atlassian Cloud.
 */

import { createSeedState } from './data/fixtures.mjs';

const STATE_KEY = 'regulens:workspace:v1';

let cachedKvs = undefined;
let memoryState = null;

async function resolveForgeKvs() {
  if (cachedKvs !== undefined) return cachedKvs;
  if (process.env.REGULENS_USE_MEMORY_STORE === '1') {
    cachedKvs = null;
    return null;
  }
  try {
    const mod = await import('@forge/kvs');
    cachedKvs = mod.kvs || mod.default || null;
  } catch {
    cachedKvs = null;
  }
  return cachedKvs;
}

export function createMemoryStore(initialState) {
  let state = initialState ? structuredClone(initialState) : createSeedState();
  return {
    backend: 'memory',
    async load() {
      return state;
    },
    async save(nextState) {
      state = nextState;
      return state;
    },
    async reset() {
      state = createSeedState();
      return state;
    },
  };
}

export async function loadWorkspaceState() {
  const kvs = await resolveForgeKvs();
  if (kvs && typeof kvs.get === 'function') {
    const stored = await kvs.get(STATE_KEY);
    if (stored && Array.isArray(stored.sops) && Array.isArray(stored.capas) && Array.isArray(stored.ledger)) {
      return stored;
    }
    const seed = createSeedState();
    await kvs.set(STATE_KEY, seed);
    return seed;
  }
  if (!memoryState) {
    memoryState = createSeedState();
  }
  return memoryState;
}

export async function saveWorkspaceState(state) {
  const kvs = await resolveForgeKvs();
  if (kvs && typeof kvs.set === 'function') {
    await kvs.set(STATE_KEY, state);
    return { backend: 'forge-kvs' };
  }
  memoryState = state;
  return { backend: 'memory' };
}

export async function resetWorkspaceState() {
  const seed = createSeedState();
  await saveWorkspaceState(seed);
  return seed;
}

export async function getStorageBackendName() {
  const kvs = await resolveForgeKvs();
  return kvs ? 'forge-kvs' : 'memory-fallback';
}
