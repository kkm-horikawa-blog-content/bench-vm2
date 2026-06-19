/* eslint-env mocha */

'use strict';

const assert = require('assert');
const { createBridge } = require('../lib/bridge');

function safeGetOwnPropertyDescriptor(obj, key) {
	const desc = Reflect.getOwnPropertyDescriptor(obj, key);
	if (desc) Reflect.setPrototypeOf(desc, null);
	return desc;
}

function createSelfBridge() {
	const globalPrototypes = {
		__proto__: null,
		Object: Object.prototype,
		Array: Array.prototype,
		Function: Function.prototype,
		Error: Error.prototype,
		TypeError: TypeError.prototype,
	};
	const other = {
		__proto__: null,
		globalPrototypes,
		safeGetOwnPropertyDescriptor,
		fromArguments: args => Array.from(args),
		from: value => value,
		mapping: new WeakMap(),
		reflectSet: Reflect.set,
		reflectGet: Reflect.get,
		reflectDefineProperty: Reflect.defineProperty,
		reflectDeleteProperty: Reflect.deleteProperty,
		reflectApply: Reflect.apply,
		reflectConstruct: Reflect.construct,
		reflectHas: Reflect.has,
		reflectOwnKeys: Reflect.ownKeys,
		reflectEnumerate: Reflect.enumerate,
		reflectGetPrototypeOf: Reflect.getPrototypeOf,
		reflectIsExtensible: Reflect.isExtensible,
		reflectPreventExtensions: Reflect.preventExtensions,
		objectHasOwnProperty: Object.prototype.hasOwnProperty,
		weakMapSet: WeakMap.prototype.set,
	};
	return createBridge(other, () => {});
}

describe('bridge ensureThis', function () {
	it('wraps values whose non-null prototype chain has no known mapping', function () {
		const bridge = createSelfBridge();
		const unknownProto = Object.create(null);
		const value = Object.create(unknownProto);
		value.marker = 42;

		const sanitized = bridge.ensureThis(value);

		assert.notStrictEqual(sanitized, value);
		assert.strictEqual(sanitized.isProxy, true);
		assert.strictEqual(sanitized.marker, 42);
	});

	it('keeps direct null-prototype values unchanged', function () {
		const bridge = createSelfBridge();
		const value = Object.create(null);

		assert.strictEqual(bridge.ensureThis(value), value);
	});
});
