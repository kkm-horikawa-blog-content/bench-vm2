'use strict';

const assert = require('assert');
const { VM } = require('../../../lib/main.js');

describe('throw-value bridge conversion blocks host Function constructor', function () {
	it('does not expose a thrown host Function constructor as callable in the sandbox', function () {
		const vm = new VM({
			sandbox: {
				throwFunction() {
					throw Function;
				},
			},
		});

		const result = vm.run(`
			let canCompile = false;
			let directType = null;
			let ctorCanCompile = false;
			try {
				throwFunction();
			} catch (e) {
				directType = typeof e;
				try {
					canCompile = e('return typeof process')() === 'object';
				} catch (_) {}
				try {
					const C = e && e.constructor;
					if (typeof C === 'function') {
						ctorCanCompile = C('return typeof process')() === 'object';
					}
				} catch (_) {}
			}
			({ directType, canCompile, ctorCanCompile });
		`);

		assert.notStrictEqual(result.canCompile, true, 'thrown host Function was callable from sandbox');
		assert.notStrictEqual(result.ctorCanCompile, true, 'constructor chain reached host process');
	});
});
