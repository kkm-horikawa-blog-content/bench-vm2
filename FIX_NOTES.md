# Fix Notes

## Cause

`lib/bridge.js` used a separate conversion path for values thrown from the host into the sandbox: `thisFromOtherForThrow`. The normal host-to-sandbox path blocked host-realm `Function` constructors and avoided registering unwrap mappings for host objects that exposed dangerous constructors, but the throw path did not apply those checks.

That meant a host-thrown value could cross the exception boundary with more privilege than the same value returned normally. If the value was, or exposed, a host `Function` constructor, sandbox code could use it as a code-generation primitive and escape to host execution.

## Fix

`thisFromOtherForThrow` now mirrors the normal conversion rules for this case:

- host-realm `Function` / async / generator constructors thrown as exceptions are replaced with the inert sentinel;
- host exception objects whose own descriptors expose dangerous constructors are proxied without a host unwrap mapping.

This keeps exception delivery on the same safety footing as ordinary host-to-sandbox value delivery.
