// --- «مامی»: this device — its id and the key every catalog is sealed to ---------------------------------
//
// The original app (i60.m5826K) names a device by hashing Android's per-app id:
//
//     deviceId = "dv1_" + base64url_nopad( SHA-256( "YAMYAM-DEVICE-ID-V1\0" + package + "\0" + lower(android_id) ) )
//
// android_id must look like [0-9a-fA-F]{16,64} and must not be the old emulator constant 9774d56d682e549c;
// the package must look like [A-Za-z0-9_.]{3,200}. Windows has no android_id, so one is made here once —
// eight random bytes as 16 hex digits, the shape Android 8+ gives — and kept, so the server keeps seeing
// the same device. The server cannot tell it from a phone's: it only ever sees the hash.
//
// The RSA-3072 key pair is what the catalog is sealed to (w00: the request carries
// recipientPublicKey = base64url(SPKI DER) and recipientKeyHash = base64url(SHA-256(SPKI DER)), both
// without padding). The key is made once and kept with the id; losing it only means asking again.
//
// RSA-3072 generation takes a second or more: it runs on the thread pool (async), never on the main
// thread — server.js lives in Electron's main process.

'use strict';

const crypto = require('crypto');
const store = require('./store');

const PACKAGE = 'com.yamyam.vpn';
const FILE = 'identity.json';
const RSA_BITS = 3072;
const BAD_ANDROID_ID = '9774d56d682e549c';

const b64u = (buf) => Buffer.from(buf).toString('base64url');

/** i60.m5826K, byte for byte. */
function deviceIdFor(androidId, packageName = PACKAGE) {
    if (typeof androidId !== 'string' || !/^[0-9a-fA-F]{16,64}$/.test(androidId) || androidId.toLowerCase() === BAD_ANDROID_ID) {
        throw new Error('android id has the wrong shape');
    }
    if (typeof packageName !== 'string' || !/^[A-Za-z0-9_.]{3,200}$/.test(packageName)) throw new Error('package name has the wrong shape');
    const seed = 'YAMYAM-DEVICE-ID-V1\u0000' + packageName + '\u0000' + androidId.toLowerCase();
    return 'dv1_' + b64u(crypto.createHash('sha256').update(Buffer.from(seed, 'utf8')).digest());
}

function newAndroidId() {
    for (;;) {
        const id = crypto.randomBytes(8).toString('hex');
        if (id !== BAD_ANDROID_ID) return id;
    }
}

/** What a catalog request says about the key (w00's two strings). */
function describePublicKey(publicKey) {
    const der = publicKey.export({ type: 'spki', format: 'der' });
    return {
        recipientPublicKey: b64u(der),
        recipientKeyHash: b64u(crypto.createHash('sha256').update(der).digest()),
    };
}

function generateRsa() {
    return new Promise((resolve, reject) => {
        crypto.generateKeyPair('rsa', { modulusLength: RSA_BITS, publicExponent: 0x10001 }, (err, publicKey, privateKey) => {
            if (err) reject(err); else resolve({ publicKey, privateKey });
        });
    });
}

/** A saved record → live keys, or null when anything about it is off (then a fresh one is made). */
function materialize(rec) {
    try {
        if (!rec || rec.v !== 1 || typeof rec.privateKey !== 'string') return null;
        if (deviceIdFor(rec.androidId) !== rec.deviceId) return null;
        const privateKey = crypto.createPrivateKey({ key: rec.privateKey, format: 'pem' });
        if (privateKey.asymmetricKeyType !== 'rsa' || privateKey.asymmetricKeyDetails.modulusLength !== RSA_BITS) return null;
        const publicKey = crypto.createPublicKey(privateKey);
        return Object.assign({
            deviceId: rec.deviceId, androidId: rec.androidId, createdAt: rec.createdAt || 0, keyCreatedAt: rec.keyCreatedAt || rec.createdAt || 0,
            privateKey, publicKey,
        }, describePublicKey(publicKey));
    } catch (e) {
        return null;
    }
}

let cache = null;
let pending = null;

/**
 * The device, made on first use. `{ create:false }` → null when none is saved yet.
 * @returns {Promise<{ deviceId, androidId, privateKey, publicKey, recipientPublicKey, recipientKeyHash, createdAt, keyCreatedAt }|null>}
 */
function load({ create = true } = {}) {
    if (cache) return Promise.resolve(cache);
    if (pending) return pending;
    pending = (async () => {
        const saved = materialize(store.readJson(FILE, null));
        if (saved) return (cache = saved);
        if (!create) return null;
        const androidId = newAndroidId();
        const { privateKey } = await generateRsa();
        const now = Date.now();
        const rec = {
            v: 1, androidId, deviceId: deviceIdFor(androidId), createdAt: now, keyCreatedAt: now,
            privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }),
        };
        store.writeJson(FILE, rec);
        return (cache = materialize(rec));
    })().finally(() => { pending = null; });
    return pending;
}

/**
 * A one-off recipient key for one catalog request. The original app makes a new pair for every request
 * and every retry (i10.java:595-660, r00.m8837b), so nothing ties two catalogs to one key.
 */
async function freshRecipient() {
    const { privateKey, publicKey } = await generateRsa();
    return Object.assign({ privateKey, publicKey }, describePublicKey(publicKey));
}

/** A new key pair for the same device (the id stays). */
async function rotateKey() {
    const cur = await load();
    const { privateKey } = await generateRsa();
    const rec = {
        v: 1, androidId: cur.androidId, deviceId: cur.deviceId, createdAt: cur.createdAt, keyCreatedAt: Date.now(),
        privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    };
    store.writeJson(FILE, rec);
    cache = materialize(rec);
    return cache;
}

/** Forget this device entirely: the next load() is a new device with a new key. */
function forget() {
    cache = null;
    try { require('fs').unlinkSync(store.file(FILE)); } catch (e) { /* none saved */ }
}

module.exports = { PACKAGE, RSA_BITS, deviceIdFor, newAndroidId, describePublicKey, load, freshRecipient, rotateKey, forget, _reset: () => { cache = null; pending = null; } };
