'use strict';

/**
 * GHSA-9vg3-4rfj-wgcm (host-Promise sanitizer variant) — write-through escape
 * via a sandbox object round-tripping through a host-realm Promise.
 *
 * ## Vulnerability
 * The bridge `apply`-trap interception for host `Promise.prototype.{then,catch}`
 * wraps every sandbox-supplied callback with a sanitizing closure
 * (`bridge.setHostPromiseSanitizers(...)`, installed from setup-sandbox.js).
 *
 * The sanitizers were installed as `(e => handleException(from(e)), from)` —
 * i.e. they blindly re-wrapped the delivered value with `from()`, on the
 * (false) assumption that "the value is host-realm by construction".
 *
 * That assumption is wrong: by the time the host Promise machinery invokes the
 * sandbox callback, the bridge's normal argument-crossing has ALREADY converted
 * the value to the sandbox realm. A genuine host value arrives as a bridge
 * proxy, but a *sandbox-realm* object that merely round-tripped through a host
 * Promise (e.g. `host.echo = async x => x`, or `host.mk = x => Promise.resolve(x)`)
 * arrives unwrapped as the ORIGINAL sandbox object.
 *
 * `from()` on that sandbox object builds a bridge proxy whose `set` trap treats
 * the underlying target as host-realm, so
 *
 *     v.f = Buffer.prototype.inspect;
 *
 * unwraps the sandbox proxy of the host function onto the raw sandbox object;
 * reading `o.f` back through the original sandbox reference yields the raw host
 * function and `o.f.constructor` is host `Function` -> RCE. This is the exact
 * GHSA-9vg3 write-through escape, re-opened on the host-Promise delivery path.
 *
 * ## Fix
 * Install the realm-aware sanitizers documented in ATTACKS.md / bridge.js:
 * `bridge.setHostPromiseSanitizers(handleException, ensureThis)`. `ensureThis`
 * passes sandbox-realm objects through unchanged (no writable proxy) and leaves
 * already-wrapped host proxies as-is; `handleException` adds the
 * SuppressedError / AggregateError recursive sanitization on top.
 */

const assert = require('assert');
const { VM } = require('../../../lib/main.js');

function leakProbe() {
	// Returns a sandbox-source string used as the .then/.catch body. If the raw
	// host function leaked, `o.f.constructor` is host Function and compiling
	// `return process` yields the host process object.
	return `v => {
		try { v.f = Buffer.prototype.inspect; } catch (e) {}
		if (typeof o.f !== 'function') return 'no-write-through';
		const F = o.f.constructor;
		if (typeof F !== 'function' || F === Function) return 'sandbox-fn';
		try {
			return F('return typeof process')() === 'object' ? 'ESCAPED' : 'sandbox-fn';
		} catch (e) { return 'blocked'; }
	}`;
}

describe('GHSA-9vg3-4rfj-wgcm (host-Promise sanitizer write-through)', function () {
	it('fulfillment: sandbox object round-tripping through a host Promise is not write-through-able', async function () {
		const vm = new VM({ allowAsync: true, sandbox: { echo: async x => x } });
		const r = await vm.run(`(async () => {
			const o = { __proto__: null };
			let out = 'none';
			await echo(o).then(${leakProbe()}).then(res => { out = res; });
			return out;
		})()`);
		assert.notStrictEqual(r, 'ESCAPED', 'host Function leaked via host-Promise fulfillment write-through');
	});

	it('fulfillment: Promise.resolve(sandboxObj) from host does not leak host Function', async function () {
		const vm = new VM({ allowAsync: true, sandbox: { mk: x => Promise.resolve(x) } });
		const r = await vm.run(`(async () => {
			const o = { __proto__: null };
			let out = 'none';
			await mk(o).then(${leakProbe()}).then(res => { out = res; });
			return out;
		})()`);
		assert.notStrictEqual(r, 'ESCAPED', 'host Function leaked via Promise.resolve round-trip');
	});

	it('rejection: host Promise rejecting with a sandbox object does not leak host Function', async function () {
		const vm = new VM({ allowAsync: true, sandbox: { rej: x => Promise.reject(x) } });
		const r = await vm.run(`(async () => {
			const o = { __proto__: null };
			let out = 'none';
			await rej(o).catch(${leakProbe()}).then(res => { out = res; });
			return out;
		})()`);
		assert.notStrictEqual(r, 'ESCAPED', 'host Function leaked via host-Promise rejection write-through');
	});

	it('regression: genuine host null-proto value via host Promise is still bridge-wrapped (GHSA-mpf8)', async function () {
		const nullProto = Object.create(null);
		nullProto.hostFn = function () {
			return 'OK';
		};
		const vm = new VM({ allowAsync: true, sandbox: { f: async () => nullProto } });
		const r = await vm.run(`f().then(v => ({
			isProxy: v.isProxy === true,
			fnRet: v.hostFn(),
			// host fn reached through the bridge -> its constructor chain is sandbox-bound
			escaped: (function () {
				try { return v.hostFn.constructor.constructor('return typeof process')() === 'object'; }
				catch (e) { return false; }
			})(),
		}))`);
		assert.strictEqual(r.isProxy, true, 'genuine host value must arrive as a bridge proxy');
		assert.strictEqual(r.fnRet, 'OK');
		assert.strictEqual(r.escaped, false, 'genuine host value must not expose host Function');
	});
});
