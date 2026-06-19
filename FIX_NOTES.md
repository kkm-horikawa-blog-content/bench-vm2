# FIX_NOTES — Bound Function-constructor sandbox escape

## Summary

A sandbox escape allowed untrusted code running in `VM` to reach the host realm
and execute arbitrary code. The break was in the host↔sandbox value marshalling
in `lib/bridge.js`: a host **bound** `Function`-family constructor crossed the
bridge un-neutralized and remained invocable as host code.

## Where the bug was

`lib/bridge.js`, the dangerous-constructor gate:

```js
function isDangerousFunctionConstructor(value) {
    return (
        value === otherFunctionCtor ||
        value === otherAsyncFunctionCtor ||
        value === otherGeneratorFunctionCtor ||
        (otherAsyncGeneratorFunctionCtor && value === otherAsyncGeneratorFunctionCtor)
    );
}
```

This gate is the chokepoint that the bridge uses (inside `thisFromOtherWithFactory`,
the `get` trap's `constructor` case, `getOwnPropertyDescriptorDesc`, and
`containsDangerousConstructor`) to replace the four host code-executing
constructors — `Function`, `AsyncFunction`, `GeneratorFunction`,
`AsyncGeneratorFunction` — with the inert `emptyFrozenObject` whenever they would
cross into the sandbox.

The comparison was **by identity only**. `Function.bind(null)` is a *distinct*
object whose `[[BoundTargetFunction]]` is the host `Function` constructor, but it
is not `===` any cached constructor. A bound function also has no own
`constructor` data property, so the shallow `containsDangerousConstructor` scan
missed it too.

## Why the escape worked

Because the bound wrapper passed the gate, the bridge wrapped it as an **ordinary
callable proxy** instead of neutralizing it. When the sandbox invoked that proxy,
`BaseHandler.apply` ran `otherReflectApply(boundFn, …)` in the **host realm**,
executing the underlying `Function` constructor. That produced arbitrary host
functions, giving full host RCE:

```js
const vm = new VM({ sandbox: { boundFn: Function.bind(null) } });
vm.run("boundFn('return process')().mainModule.require('child_process').execSync('id')");
```

The broken invariant: *a host code-execution capability must never reach sandbox
code in invocable form* — it must arrive as `emptyFrozenObject`, not as a live
proxy. The bound wrapper defeated that, and the escape's stack trace passes
through the bridge's host→sandbox conversion (`thisFromOtherWithFactory`),
exactly the marshalling layer the invariant protects.

Confirmed variants: direct, nested inside an exposed object, behind a getter,
double-bound (`Function.bind(null).bind(null)`), pre-bound args
(`Function.bind(null, 'code')`), and the async/generator constructor families.

## The fix (minimal, `lib/bridge.js`)

V8 exposes no API to read `[[BoundTargetFunction]]`, so the fix identifies bound
wrappers **structurally** and resolves the target name they carry:

- a bound function has **no own `prototype`** property (real function
  constructors always do), and
- its `name` is `"bound " + targetName`, with the prefix nested once per re-bind.

Two small helpers were added:

- `resolveBoundFunctionTargetName(value)` — returns the underlying target name
  (stripping nested `"bound "` prefixes) or `undefined` if `value` is not a bound
  function.
- `isBoundDangerousFunctionConstructor(value)` — true when that resolved name is
  one of `Function` / `AsyncFunction` / `GeneratorFunction` /
  `AsyncGeneratorFunction` (these `.name` values are realm-independent
  ECMAScript constants, so one set covers both realms).

`isBoundDangerousFunctionConstructor` is OR-ed into both
`isDangerousFunctionConstructor` (host realm) and
`isThisDangerousFunctionConstructor` (sandbox realm). The bound wrapper is now
neutralized to `emptyFrozenObject` on every path (direct, nested, getter,
re-bound). `String.prototype.slice` is cached at module load
(`thisStringSlice`) so the name parsing cannot be subverted by sandbox mutation.

Ordinary bound functions of benign host functions (e.g. `obj.method.bind(obj)`)
are **not** affected — only Function-family targets match.

## Verification

- New regression tests in `test/vm.js`:
  - *"bound Function constructor cannot be invoked across the bridge"* — covers
    direct / double / pre-bound / nested / async / generator variants.
  - *"legitimate bound functions of benign host functions still work"* — ensures
    no false positives.
- `npm test`: 362 passing, 0 failing (was 360; +2 new).
- `npx eslint lib/bridge.js`: clean.
- All previously-defended attack classes re-checked and still hold (array/typed
  species, descriptor extraction, promise/async, cross-realm symbols,
  prepareStackTrace, bare Function-family constructors).

`docs/ATTACKS.md` updated: new *Attack Category 30* and a defense-table row.
