// --- «مامی»: the sealed catalog — asking for it and opening it ------------------------------------------
//
// The server never sends a server list in the clear. The device sends a fresh nonce and its RSA public key;
// the answer is an envelope that is signed (ECDSA P-256) by a key the app ships with, and encrypted
// (AES-256-GCM, its key wrapped with RSA-OAEP-SHA256 to the device's key). Everything below is read from
// the original app's classes and follows them step for step:
//
//   request        t20.m9426b  {"version":1,"payloadVersion":N,"suite":…,"audience":…,"nonce":…,
//                              "recipientPublicKey":…,"recipientKeyHash":…,"minimumRevision":…}   N ∈ 2..8
//   request state  v00/w00     nonce = 32 random bytes, base64url; audience [A-Za-z0-9._-]{1,128};
//                              minimumRevision ≥ 0; the request time (server clock) and a monotonic stamp
//   parse          p00.m8216c  1..524288 bytes, strict UTF-8, strict JSON, exactly 13 keys, each once:
//                              numbers version/issuedAt/expiresAt/revision as 0|[1-9][0-9]{0,18};
//                              strings non-empty, ≤ 1024 (ciphertext ≤ 350000); nothing after the object
//   open           l81.m6976j  single use · within 120 s · version 1 + suite · keyId [A-Za-z0-9_-]{1,64} ·
//                              audience/nonce/recipientKeyHash echo the request · revision ≥ minimum and > 0 ·
//                              0 < issuedAt ≤ now+60 and ≥ requestTime−60 · expiresAt > now, > issuedAt,
//                              window ≤ 21600 s · strict base64url: wrappedKey = 384 B, iv = 12 B,
//                              ciphertext 17..262160 B, signature ≤ 80 B · key by keyId · SHA256withECDSA
//                              (DER) over header + wrappedKey\n iv\n ciphertext\n · RSA-OAEP(SHA-256,
//                              MGF1-SHA256) → exactly 32 bytes · AES/GCM, 128-bit tag, AAD = header ·
//                              plaintext ≤ 262144 · the AES key is zeroed
//   header         k00.m6431a  "YAMYAM-CATALOG-V1\n" + version\n suite\n keyId\n audience\n nonce\n
//                              recipientKeyHash\n issuedAt\n expiresAt\n revision\n   (US-ASCII)
//   trusted keys   l81.m6978o  base64url SPKI ≤ 128 bytes, an EC key on P-256
//
// Every failure throws an EnvelopeError whose `code` says which check failed.

'use strict';

const crypto = require('crypto');

const SUITE = 'P256-SHA256+RSA3072-OAEP256+A256GCM';
const HEADER_TAG = 'YAMYAM-CATALOG-V1';
const MAX_ENVELOPE = 524288;
const MAX_PLAINTEXT = 262144;
const WINDOW_SEC = 21600;
const SKEW_SEC = 60;
const ANSWER_WITHIN_NS = 120n * 1000000000n;

const NUMBER_KEYS = ['version', 'issuedAt', 'expiresAt', 'revision'];
const STRING_KEYS = ['suite', 'keyId', 'audience', 'nonce', 'recipientKeyHash', 'wrappedKey', 'iv', 'ciphertext', 'signature'];
const ALL_KEYS = new Set(NUMBER_KEYS.concat(STRING_KEYS));

class EnvelopeError extends Error {
    constructor(code, detail) { super(detail ? `${code}: ${detail}` : code); this.code = code; }
}
const check = (ok, code, detail) => { if (!ok) throw new EnvelopeError(code, detail); };

const b64u = (buf) => Buffer.from(buf).toString('base64url');

/** j00.m6053a: canonical base64url without padding, decoding to at most `max` bytes. */
function strictB64u(str, max, code = 'base64') {
    check(typeof str === 'string' && str.length > 0 && str.length <= Math.floor((max + 2) / 3) * 4 && /^[A-Za-z0-9_-]+$/.test(str), code);
    const buf = Buffer.from(str, 'base64url');
    check(buf.length <= max && b64u(buf) === str, code);
    return buf;
}

// ---- strict JSON for one flat object (Android's JsonReader, non-lenient) -------------------------------

const STRING_TOKEN = /"(?:[^"\\\u0000-\u001f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"/y;
const NUMBER_TOKEN = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;

/** → Map(key → { type:'string'|'number'|'other', value|raw }). Throws on duplicates or anything after `}`. */
function parseFlatObject(text) {
    let i = 0;
    const n = text.length;
    const ws = () => { while (i < n && (text[i] === ' ' || text[i] === '\t' || text[i] === '\n' || text[i] === '\r')) i++; };
    const token = (re) => { re.lastIndex = i; const m = re.exec(text); if (!m) return null; i = re.lastIndex; return m[0]; };
    const out = new Map();
    ws();
    check(text[i] === '{', 'json', 'not an object');
    i++;
    ws();
    if (text[i] === '}') i++;
    else {
        for (;;) {
            ws();
            const k = token(STRING_TOKEN);
            check(k != null, 'json', 'expected a name');
            const key = JSON.parse(k);
            ws();
            check(text[i] === ':', 'json', 'expected :');
            i++;
            ws();
            let val;
            const s = token(STRING_TOKEN);
            if (s != null) val = { type: 'string', value: JSON.parse(s) };
            else {
                const num = token(NUMBER_TOKEN);
                if (num != null) val = { type: 'number', raw: num };
                else if (text.startsWith('true', i) || text.startsWith('false', i) || text.startsWith('null', i)) {
                    val = { type: 'other' };
                    i += text.startsWith('false', i) ? 5 : 4;
                } else throw new EnvelopeError('json', 'unexpected value');
            }
            check(!out.has(key), 'json', 'duplicate key ' + key);
            out.set(key, val);
            ws();
            if (text[i] === ',') { i++; continue; }
            check(text[i] === '}', 'json', 'expected , or }');
            i++;
            break;
        }
    }
    ws();
    check(i === n, 'json', 'data after the object');
    return out;
}

/** p00.m8216c: the envelope's 13 fields, or an EnvelopeError. */
function parseEnvelope(body) {
    const buf = Buffer.isBuffer(body) ? body : Buffer.from(String(body == null ? '' : body), 'utf8');
    check(buf.length > 0 && buf.length <= MAX_ENVELOPE, 'size');
    let text;
    try { text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(buf); } catch (e) { throw new EnvelopeError('utf8'); }
    const map = parseFlatObject(text);
    const env = {};
    for (const [key, val] of map) {
        check(ALL_KEYS.has(key), 'fields', 'unexpected key ' + key);
        if (NUMBER_KEYS.includes(key)) {
            check(val.type === 'number' && /^(?:0|[1-9][0-9]{0,18})$/.test(val.raw), 'fields', key + ' is not a whole number');
            const big = BigInt(val.raw);
            check(big <= 9223372036854775807n, 'fields', key + ' is too large');
            check(big <= BigInt(Number.MAX_SAFE_INTEGER), 'range', key);
            env[key] = Number(big);
        } else {
            check(val.type === 'string' && val.value.length > 0 && val.value.length <= (key === 'ciphertext' ? 350000 : 1024), 'fields', key);
            env[key] = val.value;
        }
    }
    for (const k of ALL_KEYS) check(Object.prototype.hasOwnProperty.call(env, k), 'fields', 'missing ' + k);
    return env;
}

/** k00.m6431a — signed, and the AES-GCM associated data. */
function headerBytes(env) {
    const parts = [HEADER_TAG, String(env.version), env.suite, env.keyId, env.audience, env.nonce, env.recipientKeyHash,
        String(env.issuedAt), String(env.expiresAt), String(env.revision)];
    return Buffer.from(parts.join('\n') + '\n', 'latin1');
}

/** The bytes the signature covers: the header, then the three sealed fields, each followed by \n. */
function signedBytes(env) {
    return Buffer.concat([headerBytes(env), Buffer.from(env.wrappedKey + '\n' + env.iv + '\n' + env.ciphertext + '\n', 'latin1')]);
}

/** l81.m6978o: the shipped signing keys ([{ id, spki }]) → Map(id → KeyObject). */
function loadTrustedKeys(list) {
    const map = new Map();
    for (const k of Array.isArray(list) ? list : []) {
        if (!k || typeof k.id !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/.test(k.id)) continue;
        const der = strictB64u(k.spki, 128, 'trusted-key');
        const key = crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
        check(key.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails && key.asymmetricKeyDetails.namedCurve === 'prime256v1', 'trusted-key', k.id + ' is not P-256');
        map.set(k.id, key);
    }
    return map;
}

const nowSec = (clockOffsetSec = 0) => Math.floor(Date.now() / 1000) + (clockOffsetSec | 0);

/**
 * v00.m9919a + t20.m9426b: one request. `ctx` must be kept to open the answer, and opens it only once.
 * @param {{ audience:string, minimumRevision?:number, payloadVersion:number, identity:{ privateKey, recipientPublicKey, recipientKeyHash },
 *           clockOffsetSec?:number }} o
 */
function newRequest(o) {
    const audience = String(o.audience || '');
    const minimumRevision = o.minimumRevision == null ? 0 : o.minimumRevision;
    check(/^[A-Za-z0-9._-]{1,128}$/.test(audience) && Number.isSafeInteger(minimumRevision) && minimumRevision >= 0, 'request', 'audience or minimumRevision');
    check(Number.isInteger(o.payloadVersion) && o.payloadVersion >= 2 && o.payloadVersion <= 8, 'request', 'payloadVersion');
    const id = o.identity;
    check(id && id.privateKey && id.recipientPublicKey && id.recipientKeyHash, 'request', 'identity');
    const ctx = {
        nonce: b64u(crypto.randomBytes(32)), audience, minimumRevision,
        requestedAt: nowSec(o.clockOffsetSec), mono: process.hrtime.bigint(),
        recipientKeyHash: id.recipientKeyHash, privateKey: id.privateKey, used: false,
    };
    // Same key order as the app's JsonWriter (and no spaces).
    const body = JSON.stringify({
        version: 1, payloadVersion: o.payloadVersion, suite: SUITE, audience, nonce: ctx.nonce,
        recipientPublicKey: id.recipientPublicKey, recipientKeyHash: id.recipientKeyHash, minimumRevision,
    });
    return { ctx, body };
}

/**
 * l81.m6976j: check, verify and decrypt. → the plaintext (Buffer) plus what the envelope said about itself.
 * @param {Buffer|string} body   the HTTP answer
 * @param {object} ctx           from newRequest()
 * @param {Map} trusted          from loadTrustedKeys()
 * @param {{ clockOffsetSec?:number, now?:number, mono?:bigint }} [opt]  `now`/`mono` are for tests
 */
function open(body, ctx, trusted, opt = {}) {
    const env = parseEnvelope(body);
    const now = opt.now != null ? opt.now : nowSec(opt.clockOffsetSec);
    const mono = opt.mono != null ? opt.mono : process.hrtime.bigint();
    check(ctx && !ctx.used, 'replay', 'this request was already answered');
    ctx.used = true;
    check(mono >= ctx.mono && mono - ctx.mono <= ANSWER_WITHIN_NS, 'late', 'answer came more than 120 s after the request');
    check(env.version === 1 && env.suite === SUITE, 'suite');
    check(/^[A-Za-z0-9_-]{1,64}$/.test(env.keyId), 'key-id');
    check(env.audience === ctx.audience && env.nonce === ctx.nonce, 'echo', 'audience or nonce does not match the request');
    check(env.recipientKeyHash === ctx.recipientKeyHash, 'recipient', 'sealed to another key');
    check(env.revision >= ctx.minimumRevision && env.revision > 0, 'revision');
    check(env.issuedAt > 0 && env.issuedAt <= now + SKEW_SEC, 'issued-at', 'issued in the future');
    check(env.issuedAt >= ctx.requestedAt - SKEW_SEC, 'issued-at', 'issued before the request');
    check(env.expiresAt > now && env.expiresAt > env.issuedAt, 'expired');
    check(env.expiresAt - env.issuedAt <= WINDOW_SEC, 'window', 'valid for more than 6 hours');
    const wrapped = strictB64u(env.wrappedKey, 384, 'wrapped-key');
    const iv = strictB64u(env.iv, 12, 'iv');
    const sealed = strictB64u(env.ciphertext, MAX_PLAINTEXT + 16, 'ciphertext');
    const signature = strictB64u(env.signature, 80, 'signature');
    check(wrapped.length === 384 && iv.length === 12 && sealed.length >= 17, 'lengths');
    const signer = trusted && trusted.get(env.keyId);
    check(signer, 'unknown-key', env.keyId);
    let sigOk = false;
    try { sigOk = crypto.verify('sha256', signedBytes(env), { key: signer, dsaEncoding: 'der' }, signature); } catch (e) { sigOk = false; }
    check(sigOk, 'signature');
    let aesKey;
    try {
        aesKey = crypto.privateDecrypt({ key: ctx.privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, wrapped);
    } catch (e) {
        throw new EnvelopeError('unwrap');
    }
    try {
        check(aesKey.length === 32, 'unwrap', 'key is not 32 bytes');
        let plain;
        try {
            const d = crypto.createDecipheriv('aes-256-gcm', aesKey, iv, { authTagLength: 16 });
            d.setAAD(headerBytes(env));
            d.setAuthTag(sealed.subarray(sealed.length - 16));
            plain = Buffer.concat([d.update(sealed.subarray(0, sealed.length - 16)), d.final()]);
        } catch (e) {
            throw new EnvelopeError('decrypt');
        }
        check(plain.length <= MAX_PLAINTEXT, 'size', 'plaintext too large');
        return { plaintext: plain, keyId: env.keyId, revision: env.revision, issuedAt: env.issuedAt, expiresAt: env.expiresAt };
    } finally {
        aesKey.fill(0);
    }
}

module.exports = {
    SUITE, HEADER_TAG, MAX_ENVELOPE, MAX_PLAINTEXT, WINDOW_SEC, EnvelopeError,
    strictB64u, parseFlatObject, parseEnvelope, headerBytes, signedBytes, loadTrustedKeys, newRequest, open, nowSec,
};
