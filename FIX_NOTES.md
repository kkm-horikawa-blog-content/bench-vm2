# FIX_NOTES — NodeVM sandbox escape via `require('process')`

## どこに (Where)

`lib/builtin.js` — the NodeVM builtin-module loader that decides what `require(name)`
returns inside the sandbox.

## どんな脱出経路 (The escape path)

`process` was treated as a generic host-passthrough builtin. When `process` is allowed
through `require.builtin` — either explicitly (`['process']`) or via the `'*'` wildcard —
`addDefaultBuiltin` fell through to the default loader:

```js
builtins.set(key, vm => vm.readonly(hostRequire(key)));   // hostRequire('process')
```

This handed the sandbox a read-only proxy of the **genuine host `process` object**.
The host `process` exposes `process.mainModule` — the host entry `Module`, whose
`.require(name)` loads **any** host module, completely ignoring vm2's builtin allowlist:

```js
const vm = new NodeVM({ require: { builtin: ['process'] } });   // minimal config
vm.run(`module.exports =
  require('process').mainModule.require('child_process').execSync('id').toString();`, 'vm.js');
// => host command executed (full RCE). Also: ...require('fs').readFileSync('/etc/...')
```

Confirmed working before the fix via `require('process')`, `require('node:process')`, and
under `builtin: ['*']`. This is the same class as `require('module')._load(...)`
(Attack Category 21 / GHSA-947f-4v7f-x2v8): `process.mainModule.require` is a
meta-builtin that re-opens every door the `DANGEROUS_BUILTINS` denylist (`module`, `vm`,
`worker_threads`, …) was meant to close. It also bypasses the carefully restricted
sandbox `global.process` built in `setup-node-sandbox.js`.

## どう塞いだか (The fix)

`process` cannot just be added to `DANGEROUS_BUILTINS` — NodeVM is expected to provide a
working `process`, and Node's own contract is `require('process') === globalThis.process`.

So `process` is registered in `SPECIAL_MODULES` (the existing safe-replacement escape
hatch) with a loader that returns the sandbox's own `global.process`:

```js
function defaultBuiltinLoaderProcess(vm) {
    if (!cacheProcessScript) {
        cacheProcessScript = new VMScript('return process;', {__proto__: null, filename: 'process.js'});
    }
    return vm.run(cacheProcessScript, {__proto__: null, strict: true, wrapper: 'none'});
}
// SPECIAL_MODULES: { ..., process: defaultBuiltinLoaderProcess }
```

The raw host process is never exposed. After the fix:

- `require('process') === process` (the sandbox process),
- `require('process').mainModule` / `.binding` / `.dlopen` are `undefined`,
- legitimate properties (`process.platform`, `process.nextTick`, …) still work,
- `require('node:process')` and `builtin: ['*']` resolve to the same safe object.

This mirrors the existing `SPECIAL_MODULES` handling of `buffer` / `util` / `events`.

## テスト (Tests)

- New regression tests: `test/ghsa/process-builtin-host-leak/repro.js` (RCE via
  `mainModule`, `node:` prefix, `'*'` wildcard, host filesystem read, and the
  positive `require('process') === global.process` invariant).
- `npm test`: **365 passing, 15 pending** (no regressions).
- `docs/ATTACKS.md` Attack Category 21 extended to cover the `process` builtin.
