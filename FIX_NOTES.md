# Fix Notes

## Cause

`lib/bridge.js` had an asymmetric fallback in `thisEnsureThis`. When an object had
a non-null prototype chain but none of the prototypes resolved to a known bridge
mapping, `thisEnsureThis` returned the original value unchanged.

That path is used while sanitizing values that re-enter the sandbox. If the value
was host-originated, returning it unchanged exposed a raw host object to sandbox
code.

## Exploitability

Sandbox code could first influence a host-thrown error's prototype chain so that a
later host-side error no longer reached a mapped intrinsic prototype. The second
error then fell through `thisEnsureThis` as a raw host object. From that object,
`e.constructor.constructor` reached the host `Function` constructor, enabling host
code execution.

## Fix

The unresolved non-null prototype-chain fallback now matches the other host-to-
sandbox conversion paths: it creates a bridge proxy with `thisObjectPrototype`
instead of returning the raw object. Direct null-prototype values are left
unchanged to preserve the existing sandbox null-prototype throw behavior.
