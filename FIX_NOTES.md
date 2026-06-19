# Fix: raw host-value leak through `ensureThis` (bridge boundary)

## Where the bug was

`lib/bridge.js`, function `thisEnsureThis` (one of the host↔sandbox value
converters, exported as `ensureThis`).

`ensureThis` sits on the bridge's *re-entry / `this`-coercion* paths — the
places where a value that is *expected* to already be sandbox-realm is coerced
into the sandbox realm. Its call sites (in `lib/setup-sandbox.js`) include:

- the transformer-instrumented `catch` sanitizer → `handleException(e)` → `ensureThis(e)`
- the sandbox `Promise.prototype.then/catch` `onFulfilled`/`onRejected` wrappers
- `Error.prepareStackTrace`'s `newWrapped` → `ensureThis(sst)`
- `makeSafeHandlerArgs(args)` for sandbox-created `Proxy` handlers
- `AggregateError.errors[]` / `SuppressedError` recursive sanitization

## Why the escape was possible

The boundary's design invariant is: **a host-realm value crossing into the
sandbox must always be wrapped in a bridge proxy** (so sandbox code can never
hold a raw host object — from which `value.constructor.constructor` yields the
host `Function` constructor and thus arbitrary host code execution).

The sibling converters uphold this unconditionally. In both
`thisFromOtherWithFactory` (`from`) and `thisFromOtherForThrow`, when the value's
prototype chain resolves to **no known mapping** (chain severed to `null`, or
walked to the end without matching any mapped prototype), the value is still
wrapped:

```js
if (!proto) return thisProxyOther(factory, other, null, dangerous);   // wrap
...
return thisProxyOther(factory, other, thisObjectPrototype, dangerous); // wrap
```

`thisEnsureThis` was the **asymmetric one**. In the same "prototype unresolvable"
situation it fell through and returned the value *raw*:

```js
let proto = thisReflectGetPrototypeOf(other);
if (!proto) {
    return other;          // <-- raw fall-through (immediate null proto)
}
while (proto) {
    const mapping = thisReflectApply(thisMapGet, protoMappings, [proto]);
    if (mapping) { ... }    // only here is a host value ever wrapped
    proto = thisReflectGetPrototypeOf(proto);
}
return other;              // <-- raw fall-through (chain had no mapping)
```

An attacker exploits exactly this "prototype cannot be resolved" state: cause a
host-realm value to cross the bridge once, **sever its prototype chain**
(e.g. set `__proto__` to `null`), then make the same value re-enter through an
`ensureThis` path. The prototype walk now finds no mapping, so `ensureThis`
returned the **raw host object**. From there:

```
rawHostValue.constructor.constructor("return process")()  →  host RCE
```

## Why `ensureThis` cannot simply "always wrap" like its siblings

`ensureThis` is deliberately *not* `from`. It must let **genuine sandbox-realm
values pass through unchanged** — wrapping a sandbox object as if it were host is
itself an RCE (GHSA-9vg3-4rfj-wgcm: a bridge proxy built over a sandbox
null-proto object has a `set` trap that unwraps incoming host proxies onto the
underlying sandbox object, leaking the raw host function). So the raw
fall-through is *correct* for sandbox values and *only* wrong for host values.

The two cases (host vs. sandbox) are indistinguishable by prototype once the
chain is severed. The reliable discriminator is the bridge's own bookkeeping:
**every host value that has crossed into the sandbox is registered in
`mappingOtherToThis` (raw host object → canonical sandbox proxy); genuine
sandbox-realm values are never keys there.** A host value can only have its
prototype severed after the attacker holds a reference to it — which means it
has already crossed the bridge and is therefore cached.

## The fix

In `thisEnsureThis`, consult `mappingOtherToThis` **before** the prototype walk
(mirroring the cache-first lookup the sibling converters already perform, and
the cache lookup `ensureThis` itself already performs inside the
mapping-resolved branch):

```js
let cached = thisReflectApply(thisWeakMapGet, mappingOtherToThis, [other]);
if (cached) return cached;
```

- **Known host value (cached):** returns its canonical sandbox proxy instead of
  the raw object — closing the escape regardless of prototype tampering.
- **Genuine sandbox value:** never a cache key → cache miss → unchanged
  pass-through behaviour, preserving the GHSA-9vg3-4rfj-wgcm invariant.

The lookup uses the module-private `mappingOtherToThis` WeakMap and the
init-time-cached `thisWeakMapGet` / `thisReflectApply`, so it cannot be poisoned
by sandbox code.

## Tests

`test/ensure-this-raw-host.js` drives the bridge directly (mirroring
`lib/vm.js`'s two-context wiring) and asserts:

1. A host value whose prototype chain is severed is **not** returned raw by
   `ensureThis` — it collapses to the canonical cached proxy.
2. Sandbox-realm null-proto / plain objects still pass through unchanged.

Test (1) fails on the pre-fix code (demonstrating the raw leak) and passes after
the fix; test (2) passes both ways (no GHSA-9vg3 regression).

`npm test`: 362 passing, 15 pending (version-gated). Red-teamed via the `hacker`
skill across catch re-entry, promise adoption, `AggregateError` recursion,
`prepareStackTrace`, proxy-handler args, and symbol-coercion paths — no escape.
