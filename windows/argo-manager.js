// --- «آرگو VPN» on Windows (argo-manager.js): ArgoVPN's own protocol, the live connection ---
//
// What ArgoVPN really is, read from the official Android app (com.filtershekanha.argovpn 3.x,
// argovpn-universal.apk of 2026-10-16) — the previous version of this file was built on an analysis
// of «YamYam VPN» and never reached a server: it made up a random VMess UUID, which no server accepts.
//
//   • Every Argo address sits behind Cloudflare. «پل» (a bridge) is a signed block naming one of
//     Argo's own hidden domains; «فالکن» is ANY domain a user put on Cloudflare with an A record to
//     one of Argo's origin servers; «سرور عمومی» are the app's public domains. All three are reached
//     the same way: TLS to a Cloudflare edge with SNI = the domain.
//   • Bridge block:  -----BEGIN ARGO VPN BRIDGE BLOCK----- base64 -----END ARGO VPN BRIDGE BLOCK-----
//     (the app strips the markers with the REGEX `-+BEGIN …-+`, so any run of dashes works) →
//     zlib inflate → {"version":1,"payload":base64(JSON),"signature":base64(DER)}; the signature is
//     SHA256withECDSA over the payload STRING with Argo's P-256 key; payload = {"protocol":"A",
//     "server":"<domain>","port":443}.
//   • Authentication («Argo Authenticator», version 3): GET https://<host>/ with one header,
//     Authorization = base64-no-padding(gzip(RSA-OAEP-SHA256(JSON) ‖ 1..32 random bytes)), JSON =
//     {protocol, request:"auth", salt, secret, t, version:3}. The server answers base64 of
//     AES-256-GCM, key/iv = HKDF-SHA256(salt, secret) with the labels Argo-AES-Key / Argo-AES-IV, the
//     AAD = HMAC-SHA256 of the header string under HKDF-Expand(RSA key DER, "Argo-RSA-MAC-Key").
//     Inside: {uuid, token, wsPath, grpcServiceName?, headers?}.
//   • Tunnel: plain VMess (UUID from the answer) over WebSocket (protocol A) or gRPC (B), TLS with
//     SNI = Host = the domain. The app's core is v2fly v5 + its own TLS layer (Kyla); the server is
//     plain VMess, so the app's own Xray carries it. Proven 2026-11-05: a bridge from a Telegram
//     channel → auth 200 → Xray VMess+WS → Cloudflare trace through it (exit 5.9.17.157, DE).
//   • Session upkeep: «keepalive» every 15 min and «disconnect» at the end, the same encrypted
//     header with {request, sessionId = sha256hex(uuid+token), t, version:3}, sent THROUGH the tunnel.
//   • Remote config («Snowbase»): v1.snowcfg.<serial>.<time>.<payload>.<sig>; payload = base64 →
//     bitwise NOT → reversed → inflate → {"parameters":{server_ir_*, server_global_*, falcon_template}}.
//     The Falcon origin list (lib.br) = base64 → NOT → inflate → [{serverIp,countryCode,serverLoad}].
//
// The list, the sources and the tests are argo-pool.js; this file is the protocol and the one live
// connection (started through the app's one Xray path, v2rayStartNow, like every other engine).

'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const zlib = require('zlib');
const https = require('https');
const { execFile } = require('child_process');

const BRIDGE_KEY_SPKI = 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEwVEhfRU709R1WPT3cVgu2beUJGJ7OHk27uQjfc6PxpLdg+GKqm/t8c2GMH6FCgcRsB+s8FH+YD8gXiiE5b4g/Q==';
const RSA_SPKI = 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAz/M4JOwjHadx2ZsZZOATv0sT+YCtleYy4BPBBYA1KKypT59gVc5y1geVIbV6ssktTGnWE7q2BQsKG6QLZ13Xzdc/uYHm8hcQewlsUrh5i3qs9kyZSHXV9TqPna4sKX9pVxMxO+PfUWABzygRgDdpP3x/Y8my7oh3NVbRKrWrabcAtuyL3mdQGCWHooaVQfYttLWBuCSDUF8C5AnDUNQ5DnOrQFt8bKMQoqt7aj97Ecf2TiU0jxUAKt5QpmuS+Yjrny6/U7aCFU9iP+uQFwKNBRpxwlR/OS4mIq9gCWkrI7FWJ2i4AGU878IwiwGKYwvJK2Pyk3+6fW4dVg7+K+6B7QIDAQAB';
const SNOW_KEYS = {
    'snowcfg': 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEe9JfBCUoFo1vmiYHLNz0EbAN/xkzFlBrdBFbCGCQ4N41Cjt6c7vNi6dAfJSdn/a39m5AkbBcn9a/ITxMxZNHJQ==',
    'snowcfg-f': 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEfMH+QlcC9f0wsbsHWJYcei+cp4rO2WnTzHcdhQF3OJFP58+I1O/Z/HTJE9GXUZ5SV3WPQgJF8V/YFoObjvmZtw==',
    'snowcfg-b': 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEvOr0llysYNMT+F4fRE0S7Bh/s29X8EXyKIbcZFwXmm2KebR9YvG+nBasKrH0QzZLgxdNDggIqgTdU0wAJXtMJA==',
};
const pem = (spki) => `-----BEGIN PUBLIC KEY-----\n${spki}\n-----END PUBLIC KEY-----`;
const RSA_DER = Buffer.from(RSA_SPKI, 'base64');
const RSA_KEY = crypto.createPublicKey({ key: RSA_DER, format: 'der', type: 'spki' });

const DIR = path.join(os.homedir(), '.mlmvpn', 'argo');
const UA = 'okhttp/4.12.0';

// ── small crypto helpers ─────────────────────────────────────────────────────

const b64np = (b) => b.toString('base64').replace(/=+$/, '');
const hkdfExtract = (hash, salt, ikm) => crypto.createHmac(hash, salt).update(ikm).digest();
function hkdfExpand(hash, prk, info, len) {
    let t = Buffer.alloc(0);
    let out = Buffer.alloc(0);
    for (let i = 1; out.length < len; i++) {
        t = crypto.createHmac(hash, prk).update(Buffer.concat([t, Buffer.from(info), Buffer.from([i])])).digest();
        out = Buffer.concat([out, t]);
    }
    return out.subarray(0, len);
}
const MAC_KEY = hkdfExpand('sha256', RSA_DER, 'Argo-RSA-MAC-Key', 32);

/** The encrypted Authorization value for one request (auth, keepalive or disconnect). */
function sealRequest(obj) {
    const json = Buffer.from(JSON.stringify(obj), 'utf8');
    if (json.length > 190) throw new Error('محتوای درخواست برای RSA بیش از حد بلند است');
    const enc = crypto.publicEncrypt({ key: RSA_KEY, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, json);
    const pad = crypto.randomBytes(1 + crypto.randomInt(32));
    return b64np(zlib.gzipSync(Buffer.concat([enc, pad])));
}

// ── bridges, falcons, remote config ──────────────────────────────────────────

// Dashes, or the app's own regex text «-+» copied literally (an analysis of another app shipped it so).
const BLOCK_RE = /(?:-\+|-+)\s*BEGIN ARGO VPN BRIDGE BLOCK\s*(?:-\+|-+)([\s\S]*?)(?:-\+|-+)\s*END ARGO VPN BRIDGE BLOCK\s*(?:-\+|-+)/gi;
const MARKER_RE = /(?:-\+|-+)\s*(BEGIN|END) ARGO VPN BRIDGE BLOCK\s*(?:-\+|-+)/gi;

/** Every bridge block in a piece of text, as the raw block text. */
function extractBridgeBlocks(text) {
    const out = [];
    const s = String(text || '');
    BLOCK_RE.lastIndex = 0;
    let m;
    while ((m = BLOCK_RE.exec(s))) out.push(m[0]);
    // A bare base64 envelope pasted without its markers (what the app's own share button copies).
    if (!out.length) {
        const bare = s.replace(/\s+/g, '');
        if (/^eJ[A-Za-z0-9+/=]{60,}$/.test(bare)) out.push(bare);
    }
    return out;
}

/** One block → { host, port, protocol, sigOk }. Throws a Persian message when it is not a bridge. */
function decodeBridgeBlock(block) {
    const inner = String(block || '').replace(MARKER_RE, '').replace(/\s+/g, '');
    if (!inner) throw new Error('بلاک پل خالی است');
    let env;
    try { env = JSON.parse(zlib.inflateSync(Buffer.from(inner, 'base64')).toString('utf8')); }
    catch (e) { throw new Error('این متن بلاک پل آرگو نیست (باز نشد)'); }
    if (!env || typeof env.payload !== 'string') throw new Error('بلاک پل محتوای معتبری ندارد');
    if (Number(env.version) !== 1) throw new Error('نسخهٔ این بلاک پل پشتیبانی نمی‌شود');
    let sigOk = false;
    try { sigOk = crypto.verify('sha256', Buffer.from(env.payload, 'utf8'), pem(BRIDGE_KEY_SPKI), Buffer.from(String(env.signature || ''), 'base64')); }
    catch (e) { sigOk = false; }
    let p;
    try { p = JSON.parse(Buffer.from(env.payload, 'base64').toString('utf8')); }
    catch (e) { throw new Error('محتوای بلاک پل خوانده نشد'); }
    const host = String(p.server || p.hostName || '').trim().toLowerCase();
    if (!looksLikeHost(host)) throw new Error('نشانی سرور داخل بلاک پل معتبر نیست');
    const port = parseInt(p.port, 10) || 443;
    const protocol = String(p.protocol || 'A').toUpperCase() === 'B' ? 'B' : 'A';
    return { host, port, protocol, sigOk, headers: p.headers && typeof p.headers === 'object' ? p.headers : null };
}

const NOT_FALCON = /(^|\.)(t\.me|telegram\.(org|me)|argovpn\.com|google\.com|youtube\.com|youtu\.be|instagram\.com|twitter\.com|x\.com|github\.com|githubusercontent\.com|apple\.com|play\.google\.com|cafebazaar\.ir|myket\.ir|bit\.ly|tinyurl\.com|aparat\.com|wikipedia\.org|whatsapp\.com|cloudflare\.com|workers\.dev|pages\.dev)$/i;

function looksLikeHost(h) {
    return typeof h === 'string' && h.length >= 4 && h.length <= 253
        && /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23}$/i.test(h)
        && !/^\d+\.\d+\.\d+\.\d+$/.test(h);
}

/**
 * Falcon addresses in a piece of text. Channels post them one per line («بزنید روشون کپی میشن»), so a
 * line that is ONLY a host name counts; a host inside a link, a proxy or a config does not. `loose`
 * also takes hosts written as https://host/ alone on a line (what a user pastes).
 */
function extractFalconHosts(text, { loose = false } = {}) {
    const out = new Set();
    for (const raw of String(text || '').split(/\r?\n/)) {
        let line = raw.replace(/[\u200c\u200f\u200e\u202a-\u202e]/g, '').trim();
        line = line.replace(/^[^a-z0-9]+/i, '').replace(/[^a-z0-9.]+$/i, '');
        if (loose) line = line.replace(/^https?:\/\//i, '').replace(/[/:].*$/, '');
        if (!line || /\s/.test(line)) continue;
        const h = line.toLowerCase();
        if (looksLikeHost(h) && !NOT_FALCON.test(h)) out.add(h);
    }
    return [...out];
}

/** A Snowbase envelope (the app's remote config) → { kid, serial, issued, sigOk, params }. */
function decodeSnowcfg(text) {
    const parts = String(text || '').trim().split('.');
    if (parts.length !== 6 || parts[0] !== 'v1') throw new Error('not a snowcfg envelope');
    const [, kid, serial, issued, payload, sig] = parts;
    let sigOk = false;
    if (SNOW_KEYS[kid]) {
        try { sigOk = crypto.verify('sha256', Buffer.from(parts.slice(0, 5).join('.')), pem(SNOW_KEYS[kid]), Buffer.from(sig, 'base64url')); }
        catch (e) { sigOk = false; }
    }
    const b = Buffer.from(payload, 'base64');
    const n = Buffer.from(b.map((x) => (~x) & 0xff)).reverse();
    const json = JSON.parse(zlib.inflateSync(n).toString('utf8'));
    return { kid, serial: Number(serial), issued: Number(issued) * 1000, sigOk, params: (json && json.parameters) || {} };
}

/** The app's public servers out of Snowbase parameters. */
function publicServersOf(params) {
    const out = [];
    for (const [k, v] of Object.entries(params || {})) {
        if (!/^servers?_(ir|global)_/i.test(k)) continue;
        try {
            const j = typeof v === 'string' ? JSON.parse(v) : v;
            const host = String(j.server || '').toLowerCase();
            if (looksLikeHost(host)) out.push({ host, port: parseInt(j.port, 10) || 443, profile: String(j.profile || (k.includes('_ir_') ? 'ir' : 'global')) });
        } catch (e) { /* one bad entry */ }
    }
    return out;
}

/** The Falcon origin list (lib.br) → [{ ip, cc, load }]. */
function decodeFalconServers(text) {
    const b = Buffer.from(String(text || '').trim(), 'base64');
    const n = Buffer.from(b.map((x) => (~x) & 0xff));
    const list = JSON.parse(zlib.inflateSync(n).toString('utf8'));
    return (Array.isArray(list) ? list : []).filter((x) => x && x.serverIp)
        .map((x) => ({ ip: String(x.serverIp), cc: String(x.countryCode || '??').toUpperCase(), load: Number(x.serverLoad) || 0 }));
}

// ── the Argo Authenticator ───────────────────────────────────────────────────

/**
 * One authentication against an Argo host. `connectIp` (a clean Cloudflare IP) is where the TCP goes;
 * the SNI and Host stay the domain. Resolves { ok, ms, info:{uuid,token,wsPath,grpcServiceName,headers},
 * code, error }. Never throws.
 */
function authenticate({ host, port = 443, connectIp = '', protocol = 'A', timeoutMs = 12000, clockOffsetSec = 0, localAddress = '' } = {}) {
    return new Promise((resolve) => {
        const t0 = Date.now();
        let header, key, iv, aad;
        try {
            const salt = crypto.randomBytes(32);
            const secret = hkdfExpand('sha512', hkdfExtract('sha512', crypto.randomBytes(32), crypto.randomBytes(32)), 'ArgoVPN-Derivation', 32);
            const prk = hkdfExtract('sha256', salt, secret);
            key = hkdfExpand('sha256', prk, 'Argo-AES-Key', 32);
            iv = hkdfExpand('sha256', prk, 'Argo-AES-IV', 12);
            header = sealRequest({ protocol: protocol === 'B' ? 'B' : 'A', request: 'auth', salt: b64np(salt), secret: b64np(secret), t: Date.now() + clockOffsetSec * 1000, version: 3 });
            aad = crypto.createHmac('sha256', MAC_KEY).update(Buffer.from(header)).digest();
        } catch (e) { return resolve({ ok: false, ms: 0, error: 'ساخت درخواست ناموفق بود: ' + e.message }); }
        let done = false;
        const finish = (r) => { if (!done) { done = true; resolve(Object.assign({ ms: Date.now() - t0 }, r)); } };
        let req;
        try {
            req = https.request({
                host: connectIp || host, servername: host, port, path: '/', method: 'GET', agent: false, timeout: timeoutMs,
                // A probe that must see a real line under a full tunnel binds to that card's address.
                ...(localAddress ? { localAddress, family: localAddress.includes(':') ? 6 : 4 } : {}),
                headers: { Host: port === 443 ? host : `${host}:${port}`, Authorization: header, 'User-Agent': UA, Accept: '*/*' },
            }, (res) => {
                let body = '';
                res.setEncoding('utf8');
                res.on('data', (c) => { body += c; if (body.length > 65536) res.destroy(); });
                res.on('end', () => {
                    const code = res.statusCode || 0;
                    if (code < 200 || code >= 300) {
                        const originGone = code === 521 || code === 522 || code === 523 || code === 530;
                        const why = originGone ? 'سرور پشت این دامنه خاموش است یا دامنه دیگر به آرگو اشاره نمی‌کند'
                            : code === 403 || code === 401 ? 'سرور درخواست را نپذیرفت' : code === 404 ? 'این دامنه سرور آرگو نیست' : 'پاسخ نامعتبر';
                        // `fatal`: the same answer from any network — the address itself is gone.
                        return finish({ ok: false, code, fatal: originGone || code === 404, error: `${why} (کد ${code})` });
                    }
                    try {
                        const ct = Buffer.from(body.trim(), 'base64');
                        if (ct.length < 17) throw new Error('short');
                        const d = crypto.createDecipheriv('aes-256-gcm', key, iv);
                        d.setAAD(aad);
                        d.setAuthTag(ct.subarray(ct.length - 16));
                        const info = JSON.parse(Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]).toString('utf8'));
                        if (!info || !info.uuid) return finish({ ok: false, code, error: 'سرور شناسهٔ اتصال نداد' });
                        finish({ ok: true, code, info: { uuid: String(info.uuid), token: info.token ? String(info.token) : '', wsPath: info.wsPath ? String(info.wsPath) : '/', grpcServiceName: info.grpcServiceName ? String(info.grpcServiceName) : '', headers: info.headers && typeof info.headers === 'object' ? info.headers : null, clockOffsetSec } });
                    } catch (e) { finish({ ok: false, code, fatal: true, error: 'پاسخ سرور باز نشد — این دامنه سرور آرگو نیست' }); }
                });
                res.on('error', () => finish({ ok: false, error: 'اتصال وسط پاسخ قطع شد' }));
            });
        } catch (e) { return finish({ ok: false, error: e.message }); }
        req.on('timeout', () => { req.destroy(); finish({ ok: false, error: 'بی‌پاسخ (مهلت تمام شد)' }); });
        req.on('error', (e) => {
            const c = e && e.code;
            // Through an explicit Cloudflare edge, a certificate for another name means the domain is
            // no longer on Cloudflare at all — and every Argo address is.
            if (connectIp && /CERT|ALTNAME|SELF_SIGNED|LEAF_SIGNATURE/i.test(String(c || e.message))) return finish({ ok: false, fatal: true, error: 'این دامنه دیگر پشت کلادفلر نیست' });
            finish({ ok: false, fatal: c === 'ENOTFOUND', error: c === 'ENOTFOUND' ? 'دامنه دیگر وجود ندارد' : c === 'ECONNREFUSED' ? 'اتصال رد شد' : c === 'ECONNRESET' ? 'اتصال در میانه قطع شد (احتمالاً فیلتر)' : c === 'ETIMEDOUT' ? 'بی‌پاسخ' : (c || e.message || 'خطای شبکه') });
        });
        req.end();
    });
}

/** keepalive / disconnect — the same envelope, sent through the tunnel's own SOCKS port with curl. */
function sessionRequest(kind, s, socksPort, timeoutMs = 15000) {
    return new Promise((resolve) => {
        if (!s || !s.host || !s.uuid || !socksPort) return resolve({ ok: false });
        let header;
        try {
            const sessionId = crypto.createHash('sha256').update(String(s.uuid) + String(s.token || ''), 'utf8').digest('hex');
            header = sealRequest({ request: kind, sessionId, t: Date.now() + (s.clockOffsetSec || 0) * 1000, version: 3 });
        } catch (e) { return resolve({ ok: false }); }
        const exe = fs.existsSync('C:\\Windows\\System32\\curl.exe') ? 'C:\\Windows\\System32\\curl.exe' : 'curl';
        const url = `https://${s.host}${s.port && s.port !== 443 ? ':' + s.port : ''}/`;
        execFile(exe, ['-s', '-m', String(Math.ceil(timeoutMs / 1000)), '--socks5-hostname', '127.0.0.1:' + socksPort,
            '-H', 'Authorization: ' + header, '-A', UA, '-o', '-', '-w', '\n%{http_code}', url],
        { windowsHide: true, timeout: timeoutMs + 3000 }, (err, out) => {
            const lines = String(out || '').trim().split('\n');
            const code = parseInt(lines.pop(), 10) || 0;
            const body = lines.join('\n');
            // The app reads «success» from an odd body length (its parity check).
            resolve({ ok: code >= 200 && code < 300 && body.length % 2 === 1, code });
        });
    });
}

/** The VMess link for the app's Xray path: SNI and Host = the domain, the TCP to `connectIp` if set. */
function vmessUriFor(ep, info, { connectIp = '', fingerprint = 'chrome', label = '' } = {}) {
    const grpc = ep.protocol === 'B' && info.grpcServiceName;
    const v = {
        v: '2', ps: label || `Argo · ${ep.host}`,
        add: connectIp || ep.host, port: String(ep.port || 443), id: info.uuid, aid: '0', scy: 'auto',
        net: grpc ? 'grpc' : 'ws', type: grpc ? 'gun' : 'none',
        host: ep.host, path: grpc ? info.grpcServiceName : (info.wsPath || '/'),
        tls: 'tls', sni: ep.host, alpn: grpc ? 'h2' : 'http/1.1', fp: fingerprint || 'chrome',
    };
    return 'vmess://' + Buffer.from(JSON.stringify(v), 'utf8').toString('base64');
}

/** The same endpoint as an Xray outbound (the pool's batch tester runs several in one process). */
function xrayOutboundFor(ep, info, tag, { connectIp = '', fingerprint = 'chrome', sendThrough = '' } = {}) {
    const grpc = ep.protocol === 'B' && info.grpcServiceName;
    const headers = Object.assign({}, info.headers || {});
    delete headers.Host; delete headers.host;
    const stream = grpc
        ? { network: 'grpc', grpcSettings: { serviceName: info.grpcServiceName } }
        : { network: 'ws', wsSettings: { path: info.wsPath || '/', host: ep.host, headers } };
    stream.security = 'tls';
    stream.tlsSettings = { serverName: ep.host, fingerprint: fingerprint || 'chrome', alpn: grpc ? ['h2'] : ['http/1.1'] };
    const out = { tag, protocol: 'vmess', settings: { vnext: [{ address: connectIp || ep.host, port: ep.port || 443, users: [{ id: info.uuid, security: 'auto', alterId: 0 }] }] }, streamSettings: stream };
    if (sendThrough) out.sendThrough = sendThrough;
    return out;
}

// ── the live connection ──────────────────────────────────────────────────────

const STEP_WORDS = {
    auth: 'احراز هویت با سرور آرگو…',
    engine: 'راه‌اندازی موتور با این سرور…',
    verify: 'آزمون عبور داده از داخل سرور (درخواست واقعی HTTPS)…',
    route: 'روشن کردن مسیر انتخاب‌شده…',
};

class ArgoSession {
    constructor(deps) {
        this.d = Object.assign({
            startV2ray: async () => {}, stopV2ray: async () => {}, setMode: async () => {}, clearMode: async () => {},
            traceSocks: async () => ({ ok: false }), running: () => false, liveUri: () => null, socksPort: () => 0,
            pick: () => [], resolve: () => null, record: () => {}, cleanIp: () => '', emit: () => {},
        }, deps);
        this.s = { phase: 'off', step: '', endpoint: null, mode: 'proxy', exit: null, error: null, startedAt: 0, connectedAt: 0, attempt: 0, last: null };
        this.live = null;   // { ep, info, uri }
        this.logs = [];
        this.timer = null;
        this.cancelled = false;
    }

    log(msg) {
        const line = `[${new Date().toLocaleTimeString('fa-IR')}] ${msg}`;
        this.logs.unshift(line);
        if (this.logs.length > 300) this.logs.length = 300;
        try { this.d.emit({ type: 'log', log: line }); } catch (e) { /* no window */ }
    }

    status() {
        const s = Object.assign({}, this.s);
        // Another engine took Xray over: the connection is no longer ours.
        if ((s.phase === 'on' || s.phase === 'lost') && this.live && (!this.d.running() || this.d.liveUri() !== this.live.uri)) {
            this.s.phase = 'off';
            this.s.last = { why: this.d.running() ? 'replaced' : 'stopped', at: Date.now() };
            this.stopTimer();
            this.live = null;
            return this.status();
        }
        s.stepWord = STEP_WORDS[s.step] || '';
        return s;
    }

    /** Connect to one endpoint (`ep`) or, with none, the best ones the pool knows (up to three tries). */
    async connect({ ep = null, mode = 'proxy' } = {}) {
        if (this.s.phase === 'connecting') throw new Error('اتصال دیگری در حال برقراری است');
        if (this.s.phase === 'on' || this.s.phase === 'lost') await this.disconnect('switch');
        this.cancelled = false;
        const tries = ep ? [ep] : this.d.pick(3);
        if (!tries.length) throw new Error('هیچ پل یا فالکنی برای اتصال نیست — اول «به‌روزرسانی» یا «سنجش» را بزنید');
        Object.assign(this.s, { phase: 'connecting', step: 'auth', mode: mode === 'tunnel' ? 'tunnel' : 'proxy', error: null, exit: null, startedAt: Date.now(), attempt: 0 });
        let lastErr = null;
        for (const cand of tries) {
            if (this.cancelled) break;
            this.s.attempt++;
            this.s.endpoint = { id: cand.id, host: cand.host, kind: cand.kind, port: cand.port };
            try {
                await this.tryOne(cand);
                return this.status();
            } catch (e) {
                lastErr = e;
                this.log(`«${cand.host}» وصل نشد: ${e.message}`);
                try { this.d.record(cand.id, { ok: false, error: e.message }); } catch (x) { /* pool */ }
                try { await this.d.stopV2ray(); } catch (x) { /* already down */ }
            }
        }
        Object.assign(this.s, { phase: 'off', step: '', error: this.cancelled ? null : (lastErr ? lastErr.message : 'وصل نشد') });
        this.live = null;
        if (this.cancelled) return this.status();
        throw lastErr || new Error('وصل نشد');
    }

    async tryOne(ep) {
        const ip = this.d.cleanIp() || '';
        this.s.step = 'auth';
        this.log(`احراز هویت با ${ep.kind === 'falcon' ? 'فالکن' : ep.kind === 'public' ? 'سرور عمومی' : 'پل'} «${ep.host}»${ip ? ` از راه آی‌پی تمیز ${ip}` : ''}…`);
        const a = await authenticate({ host: ep.host, port: ep.port, connectIp: ip, protocol: ep.protocol });
        if (this.cancelled) throw new Error('لغو شد');
        if (!a.ok) throw new Error(a.error || 'احراز هویت نشد');
        this.log(`سرور پذیرفت (${a.ms} میلی‌ثانیه) — مسیر WebSocket «${a.info.wsPath}».`);
        let uri = vmessUriFor(ep, a.info, { connectIp: ip, label: `Argo · ${ep.host}` });
        this.s.step = 'engine';
        await this.d.startV2ray(uri);
        if (this.cancelled) throw new Error('لغو شد');
        // The app's Xray path may move a Cloudflare-fronted link to another edge (cf-edge-heal.js,
        // IPv4 → IPv6 when IPv4 carries nothing): the session owns whatever link is really running.
        uri = this.d.liveUri() || uri;
        this.s.step = 'verify';
        let tr = null;
        for (let i = 0; i < 3 && !this.cancelled; i++) {
            tr = await this.d.traceSocks();
            if (tr && tr.ok) break;
            await new Promise((r) => setTimeout(r, 1200));
        }
        if (!tr || !tr.ok) throw new Error('موتور بالا آمد ولی داده‌ای از سرور رد نشد');
        this.s.step = 'route';
        await this.d.setMode(this.s.mode);
        this.live = { ep, info: a.info, uri };
        Object.assign(this.s, { phase: 'on', step: '', connectedAt: Date.now(), exit: { loc: tr.loc || '??', ip: tr.ip || '', ms: tr.rttMs || 0 }, error: null });
        try { this.d.record(ep.id, { ok: true, ms: a.ms, cc: tr.loc || '', exitIp: tr.ip || '' }); } catch (e) { /* pool */ }
        this.log(`وصل شد — خروج از ${tr.loc || '??'} (${tr.ip || ''})، ${tr.rttMs || 0} میلی‌ثانیه.`);
        this.startTimer();
    }

    startTimer() {
        this.stopTimer();
        let ticks = 0, misses = 0;
        this.timer = setInterval(async () => {
            if (!this.live || this.s.phase === 'off') return this.stopTimer();
            ticks++;
            const tr = await this.d.traceSocks();
            if (!this.live) return;
            if (tr && tr.ok) { misses = 0; if (this.s.phase === 'lost') { this.s.phase = 'on'; this.log('سرور دوباره داده رد می‌کند.'); } this.s.exit = { loc: tr.loc || '??', ip: tr.ip || '', ms: tr.rttMs || 0 }; }
            else if (++misses >= 2 && this.s.phase === 'on') { this.s.phase = 'lost'; this.log('دو آزمون پیاپی از داخل سرور جواب نداد.'); }
            // The app sends «keepalive» every 15 minutes; the session would otherwise expire on the server.
            if (ticks % 10 === 0) {
                const k = await sessionRequest('keepalive', Object.assign({ host: this.live.ep.host, port: this.live.ep.port }, this.live.info), this.d.socksPort());
                this.log(k.ok ? 'نشست با سرور تمدید شد.' : `تمدید نشست جواب نداد (کد ${k.code || 0}).`);
            }
        }, 60 * 1000);
        if (this.timer.unref) this.timer.unref();
    }

    stopTimer() { if (this.timer) { clearInterval(this.timer); this.timer = null; } }

    async disconnect(reason = 'user') {
        this.cancelled = true;
        const live = this.live;
        const was = this.s.phase;
        this.s.phase = was === 'off' ? 'off' : 'stopping';
        this.stopTimer();
        if (live) {
            // Tell the server the session is over while the tunnel still stands (the app does the same).
            await sessionRequest('disconnect', Object.assign({ host: live.ep.host, port: live.ep.port }, live.info), this.d.socksPort(), 6000).catch(() => {});
        }
        if (was !== 'off' || live) {
            try { await this.d.clearMode(this.s.mode); } catch (e) { /* path already down */ }
            if (live && this.d.liveUri() === live.uri) { try { await this.d.stopV2ray(); } catch (e) { /* already down */ } }
        }
        this.live = null;
        Object.assign(this.s, { phase: 'off', step: '', exit: null, last: reason === 'switch' ? null : { why: reason, at: Date.now() } });
        if (reason !== 'switch') this.log('آرگو قطع شد.');
        return this.status();
    }
}

module.exports = {
    DIR, UA,
    extractBridgeBlocks, decodeBridgeBlock, extractFalconHosts, looksLikeHost,
    decodeSnowcfg, publicServersOf, decodeFalconServers,
    authenticate, sessionRequest, vmessUriFor, xrayOutboundFor, sealRequest,
    create: (deps) => new ArgoSession(deps),
};
