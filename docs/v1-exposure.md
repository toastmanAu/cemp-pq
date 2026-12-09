# V1 exposure inventory (gate H6)

Status: M0, 2026-12-09. Testnet only. Everything below was verified read-only (RPC reads plus local decryption); no transaction was broadcast.

## Summary
V1 ciphertext is already harvested: every V1 message cell is permanently archived by every CKB node. V1 protection is a single ML-KEM-768 encapsulation to one long-lived recipient key, with no PSK and no forward secrecy. Nothing in V2 can re-protect it. On top of that, **the V1 live-test identities in this repo were never secret**: they derive from constant seeds committed in `live-test.js`.

## Finding 1 — the live-test keys are public (CONFIRMED)
- `live-test.js` derives the ML-DSA wallet key from `new Uint8Array(32).fill(0x07)` and the ML-KEM profile key from `new Uint8Array(64).fill(0x07)`.
- Using only those public seeds, the on-chain message from tx `0x224eee0549fac21f063bd5d971bb0eb779da8d5c7125e95825cd784f3c579a7d` (block 21246737) decrypts to `"CKB PQC is Live!"`. The test `on-chain V1 message decrypts…` reproduces this offline.
- The lock `args 0x01020200a76293ab…6eec3c` (V1 ML-DSA lock `0x8984f423…310d`) held **90,875.99961509 testnet CKB** on 2026-12-09. Anyone can derive the key and spend it.
- Impact: testnet only, synthetic content, no real-value loss. It does mean that anything ever sent to that profile, by anyone, is readable by everyone now, independent of any future quantum break.
- Action for the operator, not taken by the agent: treat the address as burned. Move the CKB out if you want to keep it, and never send to this profile. Any future test fixture key must be clearly marked as public, and no funded or live identity may be derived from a constant seed.

## Finding 2 — V1 protocol exposure (by design, cannot be fixed retroactively)
| Property | V1 | Consequence under HNDL |
|---|---|---|
| KEM | ML-KEM-768 only | A break of ML-KEM alone reveals every V1 message |
| Recipient key | one long-lived key in the profile cell | Theft of that key at any future time reveals every message sent to it |
| Key derivation | `blake2b(ss, personal='CEMP-PQ-SYM-KEY_')` | No transcript or context binding |
| AEAD | AES-256-GCM, random 96-bit nonce, **no AAD** | Ciphertext not bound to sender, recipient or chain |
| Length | unpadded | Every plaintext length is public forever |
| Sender auth | ML-DSA lock signing `blake2b('CKB-MLDSA-LOCK' ‖ tx_hash)` | HIGH-1: witnesses are not covered (pinned by a regression test) |
| Lock upgradeability | Type-ID deployment, owner key lost (per `ckb-mldsa-lock` README) | Code can never be patched; frozen with HIGH-1 |

## Inventory
Known V1 cells from this repo's live test (fixture `test/legacy/fixtures/v1-testnet-livetest.json`):
- Profile cell `0x765d3d90…e7ed:0`, 3183 B data, 3325 CKB, Type ID `00545950455f4944` type.
- Message cell `0x224eee05…9a7d:0`, 1160 B, 1237 CKB; notification `…:1`, 77 CKB with **empty data**.

Not yet inventoried: V1 cells created by other consumers (chain-pay, wyltek-wallet CEMP paths, common-knowledge-direct/cemp-sync). Those use different code paths and must be inventoried separately before any migration claim is made.

## Offered migration (opt-in, never automatic) — to implement in the legacy module
1. Decrypt the user's own V1 history locally into the encrypted V2 vault.
2. Show what this does and does not change. It removes the risk of the V1 KEM key being stolen later. It does **not** remove the risk of a mathematical break, because the ciphertext stays on chain.
3. Only after explicit confirmation, destroy the V1 ML-KEM secret key. Old messages can then be read only from the vault copy.
4. Never send in V1 again, and never present V1 history as protected by V2.
