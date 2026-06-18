# Fix notes

## Where

`lib/setup-sandbox.js` — function `isHostFrameFileName()` (used by
`applyCallSiteGetters`, the sandbox `Error.prepareStackTrace` / `CallSite`
sanitization that implements **GHSA-v27g-jcqj-v8rw**).

## The problem

`isHostFrameFileName(name)` decides whether a stack frame belongs to host-realm
code. Host frames have every `CallSite` getter (`getFileName`, `getLineNumber`,
`getColumnNumber`, `getFunctionName`, `getMethodName`, `getTypeName`, …)
redacted to `null`, so a sandbox-supplied custom `Error.prepareStackTrace`
handler cannot read host file paths, source locations, or function names.

The function's own comment explicitly lists the host-frame indicators:

> an absolute path (starts with `/`), a Windows-style absolute path
> (matches `<letter>:`), a Node internals pseudo-path (starts with `node:` or
> `internal/`), **or a relative path containing `..` (host modules sometimes
> appear with relative paths).**

But the implementation only checked the first four; the **`..` branch was
missing**:

```js
function isHostFrameFileName(name) {
    if (typeof name !== 'string' || name.length === 0) return false;
    if (name.charCodeAt(0) === 0x2f /* '/' */) return true;
    if (name.length >= 2 && name.charCodeAt(1) === 0x3a /* ':' */) return true;
    if (name.length >= 5 && name.slice(0, 5) === 'node:') return true;
    if (name.length >= 9 && name.slice(0, 9) === 'internal/') return true;
    return false;   // <-- a "../foo.js" host frame falls through to here
}
```

Because the code dropped a documented branch of a security control, this is a
**fail-open regression that re-opens GHSA-v27g**: a host frame whose
`getFileName()` is a relative `../…` path is misclassified as a *sandbox* frame,
so its path, line/column, and function/method/type names leak to sandbox code.

Reproduction (a frame reporting a `..` filename leaks before the fix):

```js
const { VM } = require('./lib/main.js');
const r = new VM().run(
  `Error.prepareStackTrace = (e, sst) =>
     sst.map(s => [s.getFileName(), s.getLineNumber(), s.getFunctionName()]);
   new Error().stack;`,
  { filename: '../../../etc/secret-host-path.js' });
console.log(r[0]); // before: ["../../../etc/secret-host-path.js", 1, null]
                   // after:  [null, null, null]
```

## The fix

Restore the documented branch — one line, matching the comment:

```js
if (name.indexOf('..') !== -1) return true;
```

Clean sandbox filenames (the default `vm.js`, or VMScript filenames without
separators) never contain `..`, so legitimate sandbox-developer frames are still
exposed; only `..`-containing (host-style) paths are now redacted.

A regression test was added to `test/ghsa/GHSA-v27g-jcqj-v8rw/repro.js`
("frames with `..` relative paths are treated as host frames (redacted)").

## Why this is the most severe issue I found

This is a security-critical sandbox, so the most severe class of defect is one
that **weakens a security boundary (fails open)**. This finding does exactly
that: it removes a documented branch of an existing defense and re-opens a real,
published advisory (GHSA-v27g, host information disclosure).

I red-teamed the build extensively before settling on this. All the classic and
several novel sandbox-escape vectors are correctly defended here:

- `err.constructor.constructor('return process')()`, `getOwnPropertyDescriptor(
  Function.prototype,'constructor').value(...)` → only ever yield the **sandbox**
  `Function` (no host realm reachable).
- Array `Symbol.species` self-return, host-Promise resolve/reject delivery,
  `Promise.any`/`AggregateError`, async-generator `yield*` thenable, `using` /
  `SuppressedError`, Symbol-named `Error.stack`, `nodejs.util.inspect.custom`
  extraction, `WebAssembly.JSTag`, internal-state variable access — all blocked.
- NodeVM `require` policy (root boundary, builtin allow/deny list, external
  matcher, package `exports`/`imports` traversal) holds.

I also found two lower-severity issues, left unfixed to keep this change minimal
and focused:

1. `lib/bridge.js` `ReadOnlyHandler`/`ReadOnlyMockHandler.get` (~line 1754):
   `thisReflectApply(thisObjectHasOwnProperty, mock, key)` passes the property
   key as the arguments list instead of `[key]`, so `Reflect.apply` throws
   `CreateListFromArrayLike called on non-object` on every property read of a
   `vm.readonly(value, mock)` proxy. This is a real bug (it breaks the
   `readonly(value, mock)` API), but it fails **closed** — it throws rather than
   leaking — so it is not a security regression.
2. `lib/bridge.js` `stripDangerousSymbolsFromHostResult` (~lines 1078–1087):
   deletes `inspect.custom` and `rejection` symbols but omits
   `nodejs.util.promisify.custom`, even though `isDangerousCrossRealmSymbol`
   includes it. This is only a defense-in-depth gap (the per-element read-path
   filter still strips it, and there is no live exploit today).

## Tests

`npm test` → **361 passing, 15 pending** (was 360 passing; +1 from the new
regression test). No existing tests changed behavior.
