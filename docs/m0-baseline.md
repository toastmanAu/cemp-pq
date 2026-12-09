# M0 baseline report

Date: 2026-12-09. Branch `feat/v2-baseline` from `main` @ `e6aa36579bb8ed9d9bdc023148f91859b30c9fe1`. This matches the tree inspected by the handoff, so there are no differences to reconcile, and the working tree was clean before branching.

## Environment
- Node v22.22.0, npm 11.12.0, Linux x86_64 (Ubuntu, kernel 6.8).
- `package-lock.json` sha256 `67657d90d11fd4fbe49431f04e1be611c02b03ece91b44fd276c2219fe4f3455`.

| Package | Resolved | Integrity |
|---|---|---|
| @noble/post-quantum | 0.2.1 | sha512-ImgfMp9notXSEocz464o1AefYfFWEkkszKMGO+ZiTn73yIBFeNyEHKQUMS+SheJwSNymldSts6YyVcQDjcnVVg== |
| @noble/hashes | 1.8.0 | sha512-jCs9ldd7NwzpgXDIf6P3+NrHh9/sD6CQdxHyjQI+h/6rDNo88ypBxxz45UDuZHz9r3tNz7N/VInSVoVdtXEI4A== |
| @ckb-ccc/core | 1.12.5 | sha512-iJxv/R9O2xrcyOpZZbfxMlokl6rI9o7iz+4wdB4L0kqW8nEuXgsTqJxJgpM2uECBUlOfRZb7ljpW/7i6CBs4eQ== |

`npm audit`: 6 issues (1 high, 1 moderate, 4 low), all transitive through `@ckb-ccc/core`. They are `ws` 8.x (uninitialised memory / DoS; non-breaking fix available) and `elliptic` (via `@joyid/ckb` → `ckb-sdk-utils`; no fix without a CCC downgrade). No PQ crypto dependency is affected. Revisit when CCC is bumped for V2.

## Test results
| Command | Result | Notes |
|---|---|---|
| `npm ci` | ok | |
| `npm test` (original) | exit 0, ~1.1 s | `test.js` 1 round trip; `test-builder.js` **hits public testnet RPC** |
| `npm run test:legacy` (new) | 14/14 pass, offline | `test/legacy/v1-regression.test.js` |

Weaknesses in the existing tests, left unchanged in M0 and noted for the refactor:
- `test-builder.js` Phase 0 catches **every** error and prints ✔, so it cannot fail. Phase 1 logs unexpected errors but still exits 0. It passed today only because the mock secp lock `args 0x1234…` happens to hold testnet funds. Network-dependent and effectively vacuous.
- `test.js` keygen uses a constant seed (`fill(0x01)`). Fine for a test, but it is the same pattern that made the live keys public (see v1-exposure.md).

## Regression suite added
14 tests pin V1 behaviour before the legacy move, including:
- byte-exact reproduction of the **on-chain** profile cell;
- decryption of the **on-chain** message;
- signer args equal to the on-chain lock;
- deps equal to the deps of the committed txs;
- `ckbBlake2b("")` equal to the CKB consensus empty hash (independent oracle);
- pinned pointer, envelope, witness and signing-digest vectors;
- four `V1 KNOWN DEFECT` characterisations (HIGH-1 digest ignores witnesses, non-strict parser, empty notification data).

Mutation probes. Each mutation was applied to the source, the suite run, and the source restored with `git checkout`:

| Mutation | Test(s) turned red |
|---|---|
| KDF personalisation, encrypt side only | 9 (round trip) |
| KDF personalisation, both sides | 1 (on-chain decrypt), 13 — the round trip stays green, so only the chain fixture catches a symmetric change |
| signing DOMAIN | 11 |
| profile meta offset +1 | 2 |
| signer args algo_id | 3 |

## Credentials vs test seeds
No private key material, mnemonic, or `.env` exists in the repo. **However, the funded testnet identity is derived from public constant seeds**, so it is not a credential at all (details in `docs/v1-exposure.md`). There is nothing to separate out; the operator should treat the address as burned.

## ML-DSA digest vs ckb-mldsa-lock v1 warning
V1 signs `blake2b_256(personal='ckb-default-hash', 'CKB-MLDSA-LOCK' ‖ tx_hash)` via `ml_dsa65.sign(sk, msg, ctx='CKB-MLDSA-LOCK')` (noble 0.2 secret-key-first API). `tx_hash` excludes witnesses, so this is exactly the HIGH-1 gap documented in `~/ckb-mldsa-lock` README (@7dc89c7, lines 108 and 435). The test `V1 KNOWN DEFECT (HIGH-1)` proves that two transactions differing only in witnesses produce the same signing digest. The lock is Type-ID deployed (`0x8984f423…310d`, dep `0xba4a6560…:0`) and its owner key is lost, so it is frozen. V2 must not use it (confirmed in the handoff).

## Additional source findings beyond the handoff's review
- `MLDSASigner.signOnlyTransaction` overwrites `witnesses[0]` unconditionally, even when the signer's lock group starts at a later index. Already in the handoff.
- `buildSendMessageTx` adds the ML-DSA dep itself and `prepareTransaction` adds it again; CCC dedups, so this is harmless.
- `fetchRecipientProfile` reads the first Type-ID cell under the lock with no bounds checks on offsets. Already in the handoff.
- `CEMP_PQ_PROFILE_CODE_HASH` is an unused placeholder `0x…01`.

## Next
M1 HQC-5 spike is running in parallel (`~/ecms/hqc5-spike`, separate directory). Before the legacy move (`src/legacy/`), this suite must stay green unchanged.
