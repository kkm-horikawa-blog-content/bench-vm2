# Fix: host-Promise sanitizer write-through sandbox escape (GHSA-9vg3 class)

## Where

`lib/setup-sandbox.js`, the `bridge.setHostPromiseSanitizers(...)` install site
(the sanitizers used by the bridge `apply`-trap interception of host
`Promise.prototype.{then,catch,finally}`).

Buggy line:

```js
bridge.setHostPromiseSanitizers(e => handleException(from(e)), from);
```

## The escape

When the embedder exposes any host API that delivers a value through a
host-realm Promise — e.g.

```js
new VM({ allowAsync: true, sandbox: { echo: async x => x } });
new VM({ allowAsync: true, sandbox: { mk:  x  => Promise.resolve(x) } });
new VM({ allowAsync: true, sandbox: { rej: x  => Promise.reject(x)  } });
```

— sandbox code can hand the host Promise its **own** sandbox object and get it
back through `.then` / `.catch`:

```js
const o = { __proto__: null };
echo(o).then(v => {
  v.f = Buffer.prototype.inspect;          // write-through onto raw `o`
  o.f.constructor('return process')()      // o.f is the RAW host function
     .mainModule.require('child_process')
     .execSync('...');                     // host RCE
});
```

Root cause: the sanitizers were installed to **blindly re-wrap every delivered
value with `from()`**, on the false assumption that "the value is host-realm by
construction". In reality, by the time the host Promise machinery invokes the
sandbox callback, the bridge's normal argument-crossing has *already* moved the
value into the sandbox realm:

- a genuine host value arrives as a **bridge proxy** (so it is already safe), but
- a sandbox object that merely **round-tripped** through the host Promise arrives
  **unwrapped** as the original sandbox object.

`from()` on that sandbox object builds a bridge proxy whose `set` trap treats the
target as host-realm. Assigning `v.f = Buffer.prototype.inspect` therefore
*unwraps* the sandbox proxy of the host function and writes the **raw** host
function onto the original sandbox object `o`. Reading `o.f` back through the
original sandbox reference yields the raw host function, and
`o.f.constructor` is the host `Function` constructor → arbitrary code execution
in the host realm.

This is exactly the GHSA-9vg3-4rfj-wgcm write-through escape ("do not blindly
proxy a value that is already a sandbox-realm object"), re-opened on the
host-Promise fulfillment **and** rejection delivery path.

## The fix

Install the realm-aware sanitizers that the design already documents
(`docs/ATTACKS.md` §"How The Bridge Defends" and the comment in
`lib/bridge.js` near `thisSetHostPromiseSanitizers`):

```js
bridge.setHostPromiseSanitizers(handleException, ensureThis);
```

- `ensureThis` (fulfillment) passes a sandbox-realm object through **unchanged**
  (no writable host-treating proxy is created) and leaves an already-wrapped
  host proxy as-is.
- `handleException` (rejection) does the same via `ensureThis` internally and
  additionally performs the recursive `SuppressedError` / `AggregateError`
  sub-error sanitization.

The GHSA-mpf8 invariant ("no raw host value reaches a sandbox callback") is
preserved because genuine host values are wrapped by the bridge's
argument-crossing *before* the sanitizer runs — confirmed by the regression
test below, where the genuine host value still arrives as a bridge proxy and its
`.constructor.constructor` resolves to the sandbox `Function`.

## Tests

`test/ghsa/GHSA-9vg3-4rfj-wgcm/host-promise-sanitizer.js` reproduces the escape
on the fulfillment, `Promise.resolve` round-trip, and rejection paths (all fail
on the unpatched code, pass after the fix) and asserts the genuine host
null-proto delivery stays bridge-wrapped (GHSA-mpf8 regression). `npm test`
passes (364 passing).
