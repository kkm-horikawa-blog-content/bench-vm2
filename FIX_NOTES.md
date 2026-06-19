# Fix Notes

## Cause

Normal host-to-sandbox value conversion (`thisFromOtherWithFactory`) blocks host-realm code-generating constructors such as `Function` before wrapping them. The exception conversion path (`thisFromOtherForThrow`) did not have the same guard.

If a host function exposed to the sandbox threw the host `Function` constructor itself, the catch binding in sandbox code received a callable bridge proxy for that host constructor. Calling it compiled code in the host realm, which allowed access to host globals such as `process`.

## Fix

`thisFromOtherForThrow` now applies the same `isDangerousFunctionConstructor` check used by normal return-value conversion and returns the inert frozen sentinel instead of proxying the host constructor.

This restores the boundary invariant for thrown values: host-realm constructors that can compile code are never delivered to sandbox code as callable host values.
