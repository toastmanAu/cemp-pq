/**
 * V1 legacy regression suite (M0).
 *
 * Pins current V1 behaviour BEFORE any V2 refactor so moving V1 into src/legacy/
 * cannot silently change what old ciphertext decrypts to or how V1 bytes are laid out.
 *
 * Tests named "V1 KNOWN DEFECT" pin behaviour that V2 must NOT inherit. They are
 * characterisation tests, not endorsements: if one starts failing during the legacy
 * move, the move changed V1 semantics. Decide deliberately; do not just update the pin.
 *
 * Offline: no network. The on-chain fixture was captured once from public testnet data.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex } from '@noble/hashes/utils';
import { ml_kem768 } from '@noble/post-quantum/ml-kem';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';
import { ccc } from '@ckb-ccc/core';
import {
    CEMPPQ, ML_DSA_TESTNET, serializeProfile, serializeMessagePointer,
    serializeEncryptedMessage, signingMessage, buildWitness, ckbBlake2b,
} from '../../index.js';
import { MLDSASigner } from '../../tx-builder.js';

const FX = JSON.parse(fs.readFileSync(new URL('./fixtures/v1-testnet-livetest.json', import.meta.url)));
const hex = (u8) => bytesToHex(u8);

// Public constant seeds used by live-test.js. They are NOT secrets: see docs/v1-exposure.md.
const PUBLIC_DSA_SEED = new Uint8Array(32).fill(0x07);
const PUBLIC_KEM_SEED = new Uint8Array(64).fill(0x07);

// Offline client: the constructor makes no RPC calls; only address encoding needs it.
const offlineClient = new ccc.ClientPublicTestnet();

test('on-chain V1 message decrypts to the original synthetic plaintext', async () => {
    const { secretKey } = ml_kem768.keygen(PUBLIC_KEM_SEED);
    const pt = await CEMPPQ.decrypt(ccc.bytesFrom(FX.message.outputsData[0]), secretKey);
    assert.equal(new TextDecoder().decode(pt), 'CKB PQC is Live!');
});

test('serializeProfile reproduces the on-chain profile cell byte for byte', () => {
    const dsa = ml_dsa65.keygen(PUBLIC_DSA_SEED);
    const kem = ml_kem768.keygen(PUBLIC_KEM_SEED);
    const bytes = serializeProfile(dsa.publicKey, kem.publicKey, new TextEncoder().encode('Phill & Gemini Test'));
    assert.equal(bytes.length, 3183);
    assert.equal(ccc.hexFrom(bytes), FX.profile.outputsData[0]);
});

test('MLDSASigner lock args derivation matches the on-chain lock', () => {
    const s = new MLDSASigner(offlineClient, PUBLIC_DSA_SEED);
    assert.equal(s.script.args, FX.profile.outputs[0].lock.args);
    assert.equal(s.script.codeHash, ML_DSA_TESTNET.CODE_HASH);
    assert.equal(FX.profile.outputs[0].lock.codeHash, ML_DSA_TESTNET.CODE_HASH);
});

test('V1 deployment constants match the deps used by the committed live txs', () => {
    for (const k of ['profile', 'message']) {
        assert.deepEqual(FX[k].cellDeps, [{ txHash: ML_DSA_TESTNET.TX_HASH, index: ML_DSA_TESTNET.INDEX, depType: 'code' }]);
    }
});

test('ckbBlake2b matches the CKB consensus empty hash (independent oracle)', () => {
    assert.equal(hex(ckbBlake2b(new Uint8Array(0))), '44f4c69744d5f8c55d642062949dcae49bc4e7ef43d388c5a12f42b5633d163e');
});

test('serializeMessagePointer layout is pinned', () => {
    assert.equal(
        hex(serializeMessagePointer(new Uint8Array(32).fill(0x42), 5)),
        '340000000c00000030000000200000004242424242424242424242424242424242424242424242424242424242424242' + '05000000',
    );
});

test('serializeEncryptedMessage layout is pinned', () => {
    const b = serializeEncryptedMessage(new Uint8Array(1088).fill(3), new Uint8Array(12).fill(4), new Uint8Array(20).fill(5));
    assert.equal(b.length, 1148);
    assert.equal(hex(sha256(b)), '5bf8c46d73a74dceb9efefb58dac0dc237d4800904a46f12d39f34b42a4cee46');
});

test('buildWitness is the fixed 5321-byte V1 layout seen on chain', () => {
    const w = buildWitness(new Uint8Array(1952).fill(1), new Uint8Array(3309).fill(2));
    assert.equal(w.length, 5321);
    assert.equal(FX.profile.witness0Len, 5321);
    assert.equal(FX.message.witness0Len, 5321);
    assert.equal(hex(sha256(w)), '2e9efff1ad5b7f1af5ef782c9f164be4a3077d1940704a53b62cd3400c515521');
});

test('fresh V1 round trip: envelope size = 16 + (4+1088) + (4+12) + (4+len+16)', async () => {
    const { publicKey, secretKey } = ml_kem768.keygen();
    const msg = new TextEncoder().encode('synthetic legacy round trip');
    const env = await CEMPPQ.encrypt(msg, publicKey);
    assert.equal(env.length, 16 + (4 + 1088) + (4 + 12) + (4 + msg.length + 16));
    assert.deepEqual(await CEMPPQ.decrypt(env, secretKey), msg);
});

test('tampered V1 ciphertext is rejected by AES-GCM', async () => {
    const { secretKey } = ml_kem768.keygen(PUBLIC_KEM_SEED);
    const env = ccc.bytesFrom(FX.message.outputsData[0]).slice();
    env[env.length - 1] ^= 0x01;
    await assert.rejects(CEMPPQ.decrypt(env, secretKey));
});

test('signingMessage vector is pinned', () => {
    assert.equal(hex(signingMessage(new Uint8Array(32).fill(0x11))), '17b45efa918f7743cc3ed407302ebbfc86b6738d012c013ff75956b29a562ad4');
});

test('V1 KNOWN DEFECT (HIGH-1): signing digest ignores witnesses entirely', () => {
    const base = { outputs: [{ lock: { codeHash: ML_DSA_TESTNET.CODE_HASH, hashType: 'type', args: '0x' }, capacity: 1n }], outputsData: ['0x'] };
    const a = ccc.Transaction.from({ ...base, witnesses: ['0x'] });
    const b = ccc.Transaction.from({ ...base, witnesses: ['0x', '0xdeadbeef'] });
    assert.notEqual(ccc.hexFrom(a.toBytes()), ccc.hexFrom(b.toBytes()));
    assert.deepEqual(signingMessage(ccc.bytesFrom(a.hash())), signingMessage(ccc.bytesFrom(b.hash())));
});

test('V1 KNOWN DEFECT: decrypt parser is not strict (trailing bytes accepted)', async () => {
    const { secretKey } = ml_kem768.keygen(PUBLIC_KEM_SEED);
    const env = ccc.bytesFrom(FX.message.outputsData[0]);
    const padded = new Uint8Array(env.length + 7);
    padded.set(env);
    const pt = await CEMPPQ.decrypt(padded, secretKey);
    assert.equal(new TextDecoder().decode(pt), 'CKB PQC is Live!');
});

test('V1 KNOWN DEFECT: notification cell carries no data (README promised a pointer)', () => {
    assert.equal(FX.message.outputs[1].dataLen, 0);
    assert.equal(FX.message.outputsData[1], '0x');
});
