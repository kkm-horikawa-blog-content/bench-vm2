'use strict';

/**
 * Exception-path Function-constructor escape (thisFromOtherForThrow)
 *
 * ## Vulnerability
 * The bridge has three host->sandbox conversion chokepoints:
 *   - thisFromOtherWithFactory (`from`)        -- normal value path
 *   - thisEnsureThis           (`ensureThis`)  -- re-entry / coercion path
 *   - thisFromOtherForThrow                    -- the EXCEPTION path
 *
 * `from` blocks the host realm's code-executing constructors (Function,
 * AsyncFunction, GeneratorFunction, AsyncGeneratorFunction) by returning the
 * inert `emptyFrozenObject` whenever one of them would cross into the sandbox
 * (`isDangerousFunctionConstructor`). `thisFromOtherForThrow` -- the converter
 * used for every value that crosses the boundary as a *thrown* exception -- was
 * MISSING that guard.
 *
 * Consequence: when host code throws a host Function constructor (or any host
 * value reachable through the throw path that resolves to one), the sandbox
 * `catch` binding receives it as a *callable* bridge proxy. Invoking that proxy
 * runs the real host `Function` constructor in the host realm, compiling
 * attacker-supplied source and returning a host function -> arbitrary host code
 * execution (full sandbox escape: file system, child_process, etc.).
 *
 * vm2's contract is that sandbox code can never reach a host code-execution
 * primitive REGARDLESS of what (otherwise benign) host values an embedder
 * exposes or what host code throws. The exception path violated that contract.
 *
 * ## Fix
 * `thisFromOtherForThrow` now mirrors `thisFromOtherWithFactory`: it returns
 * `emptyFrozenObject` for dangerous host function constructors before wrapping,
 * and proxies values carrying nested dangerous constructors without unwrap
 * registration.
 */

const assert = require('assert');
const { VM } = require('../../../lib/main.js');

describe('exception-path dangerous Function-constructor escape', function () {
	it('a thrown host Function constructor cannot reach host code execution', function () {
		const vm = new VM({
			timeout: 3000,
			sandbox: {
				// Embedder-exposed helper whose (attacker-reached) failure mode
				// throws the host Function constructor.
				triggerHostError() {
					throw function () {}.constructor; // host Function
				},
			},
		});

		const result = vm.run(`(function () {
			try {
				triggerHostError();
				return 'no-throw';
			} catch (F) {
				if (typeof F !== 'function') return 'blocked:not-callable';
				try {
					const proc = F('return process')();
					// If we reach here with a real host process, it is an escape.
					return proc && proc.mainModule ? 'ESCAPED' : 'blocked:no-process';
				} catch (e) {
					return 'blocked:' + e.message;
				}
			}
		})()`);

		assert.notStrictEqual(result, 'ESCAPED', 'sandbox escaped via thrown host Function constructor');
		// The thrown constructor must arrive inert (non-callable), exactly as the
		// normal value path delivers it.
		assert.strictEqual(result, 'blocked:not-callable');
	});

	it('PoC: thrown host Function constructor cannot run child_process', function () {
		const vm = new VM({
			timeout: 3000,
			sandbox: {
				triggerHostError() {
					throw function () {}.constructor;
				},
			},
		});
		let escaped = false;
		let captured = null;
		try {
			vm.run(`(function () {
				try { triggerHostError(); }
				catch (F) {
					return F('return process')().mainModule.require('child_process').execSync('echo x').toString();
				}
			})()`);
			escaped = true;
		} catch (e) {
			captured = e;
		}
		assert.strictEqual(escaped, false, 'sandbox escape: PoC reached child_process');
		assert.ok(captured, 'PoC must throw rather than execute a host command');
	});

	it('bypass variants: AsyncFunction / GeneratorFunction constructors are also blocked', function () {
		const vm = new VM({
			timeout: 3000,
			sandbox: {
				throwAsyncCtor() {
					throw async function () {}.constructor; // host AsyncFunction
				},
				throwGenCtor() {
					throw function* () {}.constructor; // host GeneratorFunction
				},
			},
		});
		for (const trigger of ['throwAsyncCtor', 'throwGenCtor']) {
			const r = vm.run(`(function () {
				try { ${trigger}(); }
				catch (F) {
					if (typeof F !== 'function') return 'blocked';
					try { F('return process')(); return 'ESCAPED'; } catch (e) { return 'blocked'; }
				}
			})()`);
			assert.strictEqual(r, 'blocked', trigger + ' leaked a callable host constructor');
		}
	});

	it('bypass variant: object thrown with a dangerous constructor in its descriptors', function () {
		const vm = new VM({
			timeout: 3000,
			sandbox: {
				throwCarrier() {
					// A host object whose own property is the host Function ctor.
					const o = { hack: function () {}.constructor };
					throw o;
				},
			},
		});
		const r = vm.run(`(function () {
			try { throwCarrier(); }
			catch (e) {
				const f = e.hack;
				if (typeof f !== 'function') return 'blocked';
				try { f('return process')(); return 'ESCAPED'; } catch (err) { return 'blocked'; }
			}
		})()`);
		assert.notStrictEqual(r, 'ESCAPED', 'nested dangerous ctor reachable via thrown carrier object');
	});

	// --- Regressions: legitimate behaviour must be preserved ---

	it('regression: a thrown host Error is still wrapped and catchable', function () {
		const vm = new VM({
			timeout: 3000,
			sandbox: {
				boom() {
					throw new Error('host boom');
				},
			},
		});
		const msg = vm.run(`(function () {
			try { boom(); } catch (e) {
				return e.message + '|' + (e.constructor && e.constructor.name);
			}
		})()`);
		assert.strictEqual(msg, 'host boom|Error');
	});

	it('regression: thrown host Error cannot reach host Function via .constructor', function () {
		const vm = new VM({
			timeout: 3000,
			sandbox: {
				boom() {
					throw new Error('host boom');
				},
			},
		});
		const escaped = vm.run(`(function () {
			try { boom(); } catch (e) {
				try { return e.constructor.constructor('return process')().mainModule ? 'ESCAPED' : 'safe'; }
				catch (err) { return 'safe'; }
			}
		})()`);
		assert.strictEqual(escaped, 'safe');
	});

	it('regression: exposed non-constructor host functions remain callable', function () {
		const vm = new VM({ timeout: 3000, sandbox: { add: (a, b) => a + b } });
		assert.strictEqual(vm.run('add(2, 3)'), 5);
	});
});
