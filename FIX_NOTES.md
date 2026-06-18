# Fix Notes

## Issue

`lib/setup-sandbox.js` blocked sandbox access to the real shared Node.js symbols for `nodejs.util.inspect.custom` and `nodejs.rejection`, but not `nodejs.util.promisify.custom`. `lib/bridge.js` already treated `nodejs.util.promisify.custom` as dangerous, so the sandbox-side `Symbol.for` and symbol-enumeration filters were inconsistent with the bridge.

With a host `util.promisify` function exposed to the sandbox, sandbox code could install a real host-recognised `util.promisify.custom` hook on a sandbox function. That lets Node host code recognise a sandbox-defined function as a special internal hook.

## Fix

Added `nodejs.util.promisify.custom` to the sandbox-local `Symbol.for` substitution and to the sandbox-side dangerous-symbol filter used by `Object.getOwnPropertySymbols`, `Reflect.ownKeys`, `Object.getOwnPropertyDescriptors`, and `Object.assign`.

Added a regression test proving that `Symbol.for('nodejs.util.promisify.custom')` inside the sandbox no longer installs a hook recognised by host `util.promisify`.

## Why This Was Most Serious

This library's core security invariant is that sandbox code must not be able to register callbacks under Node host-recognised cross-realm symbols. The missing `util.promisify.custom` case was a sandbox/host membrane gap in the same class as existing `util.inspect.custom` and `nodejs.rejection` protections, and it affected host API callback dispatch rather than ordinary application behavior.

## Verification

Ran `npm test`: 361 passing, 15 pending.
