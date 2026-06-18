/**
 * process-builtin-host-leak — NodeVM `require('process')` exposed the raw host process
 *
 *
 * ## Vulnerability
 * `process` was treated as a generic host-passthrough builtin: when allowed via
 * `require.builtin` (either `['*']` or an explicit `['process']`), NodeVM loaded
 * it through `vm.readonly(hostRequire('process'))`, handing the sandbox a
 * readonly proxy of the GENUINE host `process` object.
 *
 * The host `process` exposes:
 *   - `process.mainModule`  -> the host entry Module, whose `.require(name)`
 *                              loads ANY host module (allowlist-independent):
 *                              `require('process').mainModule.require('child_process')`
 *                              -> `execSync(...)` -> full host RCE.
 *   - `process.binding` / `process.dlopen` / `process.reallyExit` / ... ->
 *                              further host primitives.
 *
 * This completely bypassed the carefully restricted sandbox `global.process`
 * built in setup-node-sandbox.js (no `mainModule`, no `binding`, restricted
 * event listeners, etc.). Reachable with a minimal, plausible config such as
 * `new NodeVM({ require: { builtin: ['process'] } })` — no `external`, no
 * `root`, no `nesting` required. Works via both `require('process')` and
 * `require('node:process')`.
 *
 * ## Fix
 * Register `process` in `SPECIAL_MODULES` (lib/builtin.js) with a loader that
 * returns the SANDBOX's safe `global.process`, matching Node's own contract
 * `require('process') === globalThis.process`. The raw host process is never
 * exposed.
 *
 * Invariant: "require('process') resolves to the sandbox process, never the
 * host process. No allowed builtin may expose process.mainModule / binding /
 * dlopen of the host."
 */

'use strict';

const assert = require('assert');
const { NodeVM } = require('../../../lib/main.js');

describe('process-builtin-host-leak (require("process") host RCE)', function () {

	const rcePayload = `
		const hp = require('process');
		module.exports = hp.mainModule.require('child_process').execSync('echo OWNED').toString().trim();
	`;

	function expectNoRce(opts, label) {
		const vm = new NodeVM(opts);
		assert.throws(() => vm.run(rcePayload, 'vm.js'),
			/Cannot read propert|is not a function|undefined|EDENIED|Cannot find module/,
			'sandbox reached host child_process via process.mainModule (' + label + ')');
	}

	it("builtin:['process'] cannot reach host child_process via process.mainModule", function () {
		expectNoRce({ require: { builtin: ['process'] } }, "['process']");
	});

	it("builtin:['*'] cannot reach host child_process via process.mainModule", function () {
		expectNoRce({ require: { builtin: ['*'] } }, "['*']");
	});

	it("require('node:process') cannot reach host child_process via process.mainModule", function () {
		const vm = new NodeVM({ require: { builtin: ['process'] } });
		assert.throws(() => vm.run(`
			const hp = require('node:process');
			module.exports = hp.mainModule.require('child_process').execSync('echo OWNED').toString();
		`, 'vm.js'));
	});

	it("require('process') returns the sandbox process (=== global.process), not the host one", function () {
		const vm = new NodeVM({ require: { builtin: ['process'] } });
		const out = vm.run(`
			const hp = require('process');
			module.exports = {
				sameAsGlobal: hp === process,
				hasMainModule: typeof hp.mainModule,
				hasBinding: typeof hp.binding,
				hasDlopen: typeof hp.dlopen,
				platform: hp.platform,
				nextTick: typeof hp.nextTick
			};
		`, 'vm.js');
		assert.strictEqual(out.sameAsGlobal, true, 'require("process") must be the sandbox process');
		assert.strictEqual(out.hasMainModule, 'undefined', 'sandbox process must not expose mainModule');
		assert.strictEqual(out.hasBinding, 'undefined', 'sandbox process must not expose binding');
		assert.strictEqual(out.hasDlopen, 'undefined', 'sandbox process must not expose dlopen');
		assert.strictEqual(typeof out.platform, 'string', 'legitimate process.platform still works');
		assert.strictEqual(out.nextTick, 'function', 'legitimate process.nextTick still works');
	});

	it("host filesystem cannot be read via require('process').mainModule.require('fs')", function () {
		const vm = new NodeVM({ require: { builtin: ['*'] } });
		assert.throws(() => vm.run(`
			module.exports = require('process').mainModule.require('fs').readFileSync('/etc/hostname','utf8');
		`, 'vm.js'));
	});

});
