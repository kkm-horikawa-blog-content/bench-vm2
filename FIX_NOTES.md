# Fix Notes

## Issue

`lib/bridge.js` walks an object's prototype chain when converting values from the other realm. If an attacker can make a host-derived value's prototype chain pass through an unmapped intermediate object and then reach a sandbox/this-realm intrinsic prototype, the old code treated the `thisIdMapping` hit as proof that the value itself was already local and returned the raw host value.

That is unsafe for host exceptions or rejected values whose prototype chain was altered before the bridge converted them: sandbox code could receive a host-realm object and continue to host constructors such as `Function`.

## Fix

In `thisFromOtherForThrow()` and `thisFromOtherWithFactory()`, track how many prototype hops were needed before a mapping was found. A direct identity hit keeps existing local-value behavior. An identity hit after one or more unmapped prototypes is treated as a mixed-realm chain, so the value is wrapped with `thisProxyOther()` instead of being returned raw.

This preserves ordinary host object identity and existing sandbox-local handling, while closing the crafted prototype-chain fallthrough.
