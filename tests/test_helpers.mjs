/**
 * Shared async determinacy helpers for Node JS unit tests.
 */

const NATIVE_SET_TIMEOUT = globalThis.setTimeout.bind(globalThis);

/**
 * Flush pending microtask turns and yield once to the macrotask queue without
 * depending on mocked `globalThis.setTimeout`.
 * @param {number} [turns]
 * @returns {Promise<void>}
 */
export async function flushMicrotasks(turns = 4) {
  for (let i = 0; i < turns; i += 1) {
    await Promise.resolve();
  }
  await new Promise((resolve) => NATIVE_SET_TIMEOUT(resolve, 0));
}

/**
 * Poll `predicate()` until it returns a truthy value or `timeoutMs` elapses.
 * @param {() => unknown} predicate
 * @param {{timeoutMs?: number, intervalMs?: number, message?: string}} [opts]
 * @returns {Promise<any>}
 */
export async function waitForCondition(
  predicate,
  { timeoutMs = 1500, intervalMs = 5, message = "Timed out waiting for condition" } = {}
) {
  const deadline = Date.now() + timeoutMs;
  let lastError = null;
  while (Date.now() < deadline) {
    try {
      const value = await predicate();
      if (value) return value;
      lastError = null;
    } catch (error) {
      lastError = error;
    }
    await new Promise((resolve) => NATIVE_SET_TIMEOUT(resolve, intervalMs));
  }
  if (lastError) throw lastError;
  throw new Error(message);
}
