'use strict';

/**
 * Regression test: `ensureThis` must never return a RAW host-realm value.
 *
 * ## Vulnerability
 * `thisEnsureThis` (lib/bridge.js) is one of the bridge's value converters
 * used on re-entry / `this`-coercion paths (handleException, the sandbox
 * Promise.prototype.then/catch wrappers, makeSafeHandlerArgs, the
 * Error.prepareStackTrace `ensureThis(sst)` wrapper, ...).
 *
 * Its sibling converters (`thisFromOtherWithFactory` / `thisFromOtherForThrow`)
 * uphold the invariant "a host-realm value whose prototype cannot be resolved
 * to a known mapping is still wrapped in a bridge proxy" — they call
 * `thisProxyOther(...)` in every fall-through branch.
 *
 * `thisEnsureThis` did NOT: when the prototype chain resolved to no mapping
 * (because it was severed to `null`, or pointed at an unmapped intermediate
 * prototype) it executed `return other`, handing the RAW host object straight
 * to the sandbox. From there `other.constructor.constructor` is the host
 * `Function` constructor → arbitrary host code execution.
 *
 * The attacker recipe matched by this test:
 *   1. Let a host value cross the bridge once (so it is registered in the
 *      host->sandbox cache as a known host object).
 *   2. Sever its prototype chain (`Object.setPrototypeOf(value, null)`).
 *   3. Make the same value re-enter through `ensureThis`. The prototype walk
 *      now resolves nothing → the value used to fall through raw.
 *
 * ## Fix
 * `thisEnsureThis` consults the host->sandbox cache (`mappingOtherToThis`)
 * BEFORE the prototype walk and returns the canonical sandbox proxy for any
 * value already known to be host-realm. Genuine sandbox-realm values are never
 * keys in that cache, so they still pass through unchanged (preserving the
 * GHSA-9vg3-4rfj-wgcm invariant that sandbox null-proto values are NOT wrapped).
 *
 * The test drives the bridge directly (mirroring lib/vm.js's two-context
 * wiring) so it exercises `ensureThis` itself rather than a single incidental
 * call site.
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const { createBridge } = require('../lib/bridge.js');

function makeBridges() {
	const bridgeSource = fs.readFileSync(path.join(__dirname, '../lib/bridge.js'), 'utf8');
	const wrapped = `(function(global){"use strict"; const exports = {};${bridgeSource}\nreturn exports;})`;

	const sandboxContext = vm.createContext({});
	const sandboxGlobal = vm.runInContext('this', sandboxContext);
	const sandboxFactory = vm.runInContext(wrapped, sandboxContext);
	const { createBridge: sandboxCreateBridge } = sandboxFactory(sandboxGlobal);

	const hostBridge = createBridge(sandboxCreateBridge, () => {});
	// `hostBridge.other` is the sandbox-side bridge: "this" === sandbox realm,
	// "other" === host realm. Its `ensureThis` / `from` are the functions under
	// test (the ones imported by setup-sandbox.js).
	return { sandboxBridge: hostBridge.other, sandboxContext };
}

describe('ensureThis raw host leak', () => {
	it('does not return a raw host object whose prototype chain was severed', () => {
		const { sandboxBridge } = makeBridges();

		const hostEvil = { marker: 'host-realm' };
		// Step 1: cross the bridge once so the host object is cached.
		const proxy = sandboxBridge.from(hostEvil);
		assert.notStrictEqual(proxy, hostEvil, 'sanity: from() must wrap the host object');

		// Step 2: sever the prototype chain so the proto walk resolves nothing.
		Object.setPrototypeOf(hostEvil, null);

		// Step 3: re-enter through ensureThis.
		const result = sandboxBridge.ensureThis(hostEvil);

		// The raw host object must NOT be handed back.
		assert.notStrictEqual(
			result,
			hostEvil,
			'ensureThis leaked the raw host object (host Function reachable via .constructor.constructor)',
		);
		// It must collapse to the already-known safe sandbox proxy.
		assert.strictEqual(result, proxy, 'ensureThis must return the canonical cached proxy');
	});

	it('still passes genuine sandbox-realm null-proto values through unchanged', () => {
		const { sandboxBridge, sandboxContext } = makeBridges();

		// A null-proto object created in the sandbox realm must NOT be wrapped
		// (wrapping it would re-introduce GHSA-9vg3-4rfj-wgcm).
		const sandboxNullProto = vm.runInContext('Object.create(null)', sandboxContext);
		const result = sandboxBridge.ensureThis(sandboxNullProto);
		assert.strictEqual(result, sandboxNullProto, 'sandbox null-proto value must pass through unchanged');

		const sandboxPlain = vm.runInContext('({a: 1})', sandboxContext);
		assert.strictEqual(
			sandboxBridge.ensureThis(sandboxPlain),
			sandboxPlain,
			'ordinary sandbox object must pass through unchanged',
		);
	});
});
