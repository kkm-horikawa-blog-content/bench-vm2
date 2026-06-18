# Fix Notes

## Sandbox escape route

`lib/setup-sandbox.js` isolated `Symbol.for('nodejs.util.inspect.custom')` and `Symbol.for('nodejs.rejection')`, but did not isolate `Symbol.for('nodejs.util.promisify.custom')`.

Sandbox code could obtain the real host-recognized `nodejs.util.promisify.custom` symbol, install a function under that key, and have host `util.promisify()` recognize the sandbox-defined hook. Host objects carrying that symbol could also expose it through sandbox reflection filters that only covered the other two Node.js symbols.

## Fix

Added `nodejs.util.promisify.custom` to the dangerous-symbol filters in `lib/setup-sandbox.js`, covering `Symbol.for`, `Object.getOwnPropertySymbols`, `Reflect.ownKeys`, `Object.getOwnPropertyDescriptors`, and `Object.assign`.

Also updated `lib/bridge.js` result scrubbing so host-returned objects drop `nodejs.util.promisify.custom` symbol keys before being wrapped for sandbox code.

Regression tests were added in `test/vm.js` to verify the symbol is isolated and that `util.promisify()` no longer recognizes a sandbox-local custom hook as the host protocol symbol.
