# Fix Notes — Sandbox escape via the exception conversion path

## Summary

A host-realm **Function constructor** thrown from host code could cross the
host→sandbox boundary as a **callable proxy**. Invoking it from inside the
sandbox compiled and executed arbitrary code in the host realm — a full sandbox
escape (host file I/O, `child_process`, etc.).

## Where the bug was

`lib/bridge.js`, function **`thisFromOtherForThrow`** — the bridge's converter
for every value that crosses into the sandbox as a *thrown exception*.

The bridge has three host→sandbox value chokepoints:

- `thisFromOtherWithFactory` (`from`) — normal values (call results, reads, …)
- `thisEnsureThis` (`ensureThis`) — re-entry / coercion / promise callbacks
- `thisFromOtherForThrow` — **thrown exceptions**

`from` blocks the host realm's code-executing constructors before they can
reach the sandbox:

```js
if (!isHost && isDangerousFunctionConstructor(other)) return emptyFrozenObject;
```

`thisFromOtherForThrow` was **missing this guard** (and the companion
`containsDangerousConstructor` → `preventUnwrap` handling). It is a separate code
path — it exists to tolerate RangeErrors raised in either realm during boundary
crossings — so the defense that lived only in `from` never applied to thrown
values.

## Why the escape worked

When host code throws a host `Function` constructor, `thisFromOtherForThrow`
walked the value's prototype chain, matched the host `Function.prototype`
mapping, and wrapped the constructor in a **callable** bridge proxy. The sandbox
`catch` binding then held that proxy. Calling it routed through the proxy's
`apply` trap straight into the **real host `Function` constructor**, compiling
attacker-controlled source in the host realm:

```js
catch (F) {
  // F = callable proxy of host Function (pre-fix)
  F('return process')().mainModule.require('child_process').execSync('id');
}
```

Reading `.constructor` on a *proxied* host object is safe — the `get` trap
returns `{}` / sandbox intrinsics for dangerous constructors. But a host
constructor delivered **as the thrown value itself** never passes through a
`get` trap; it was wrapped directly into an invokable proxy. The exception path
was the one host→sandbox chokepoint that did not enforce the
dangerous-constructor invariant, breaking vm2's guarantee that sandbox code can
never reach a host code-execution primitive — regardless of what host code
throws.

(This is the exception-path analogue of Constructor Chain Traversal,
[Attack Category 1 / 30 in `docs/ATTACKS.md`].)

## The fix

`lib/bridge.js` — make `thisFromOtherForThrow` mirror `thisFromOtherWithFactory`
for the `object` / `function` case:

1. `if (!isHost && isDangerousFunctionConstructor(other)) return emptyFrozenObject;`
   before any wrapping — a thrown host Function / AsyncFunction / GeneratorFunction
   / AsyncGeneratorFunction is replaced by the inert frozen sentinel, exactly as
   on the normal value path.
2. `const dangerous = !isHost && containsDangerousConstructor(other);` is computed
   and threaded through every `thisProxyOther(...)` / proto-mapping call so a
   thrown carrier object holding a nested dangerous constructor is proxied
   **without** unwrap registration (defense in depth).

The change is confined to one function and does not alter the normal value path,
the symbol filter, or the RangeError-recursion loop.

## Why this does not regress other behavior

- Exposed non-constructor host functions remain callable across the bridge
  (intended behavior).
- Thrown host `Error`s are still wrapped and catchable; `e.message`,
  `e.constructor` (sandbox `Error`), etc. are unchanged, and
  `e.constructor.constructor` remains a sandbox `Function` (no escape).
- The sandbox-realm null-proto throw behavior (GHSA-9vg3) and the host-Promise
  rejection sanitizers are untouched.

## Verification

- New regression test: `test/ghsa/exception-path-function-constructor/repro.js`
  — reproduces the escape (thrown host `Function` → `child_process`), asserts it
  is blocked, covers AsyncFunction/GeneratorFunction and nested-carrier variants,
  and checks the legitimate regressions above. The escape tests **fail** with the
  fix reverted and **pass** with it applied.
- `npm test`: 367 passing, 0 failing (15 pending, all version/feature-gated).
- `npm run lint`: clean.
