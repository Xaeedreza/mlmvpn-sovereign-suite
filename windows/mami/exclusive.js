// --- «مامی» › «اختصاصی»: the bridge the control host makes for this device (ArgoVPN's own protocol) ----
//
// The original app's steps (B §5.2 + A5/A6, file:line there):
//   1. a bridge block — POST device/exclusive-bridge {} (only on a 404 the older device/argo-bridge), or one
//      the user pasted — `{exclusiveBridge|argoBridge, revision}`
//   2. decodeBlock (ax0.m3217a): first and last line a marker (ARGO or EXCLUSIVE VPN BRIDGE BLOCK), strict
//      base64 between → zlib → {version:1, payload, signature}; SHA256withECDSA over the payload STRING's
//      UTF-8 bytes with the bridge key — a bad signature is refused here (argo-manager only labels it);
//      payload (base64) → JSON {server: a domain of ≥ 2 labels, port: REQUIRED, …}
//   3. the remote template (ax0.m3223g): GET /runtime-assets/v1/exclusive/data5.br — base64 → every byte
//      NOT'ed and the order reversed → zlib → {parameters: {bridge_template, profiles}}; the profile "ir"'s
//      defaultClientHello is safari604 (protocol A = WebSocket, fingerprint ios) or chm100 (B = gRPC, chrome)
//   4. endpointFor (ax0.m3218b): headers from the bridge, else the template's; Host empty or "AUTO" = server
//   5. ArgoVPN's authenticator v3 (argo-manager.authenticate — the crypto is identical); the answer MUST
//      carry a token here
//   6. outboundFor (w45.m10400L): VMess; ws {path, host from the headers, the other headers} with alpn
//      http/1.1, or gRPC {serviceName, authority: hostName} with alpn h2; TLS serverName = hostName
//
// Nothing here touches the network: index.js fetches, this file checks and builds.

'use strict';

const crypto = require('crypto');
const zlib = require('zlib');

/** The bridge-signing key (P-256, SPKI) — the same one argo-manager.js trusts (checked char by char, B §5). */
const BRIDGE_KEY_SPKI = 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEwVEhfRU709R1WPT3cVgu2beUJGJ7OHk27uQjfc6PxpLdg+GKqm/t8c2GMH6FCgcRsB+s8FH+YD8gXiiE5b4g/Q==';
const MAX = 262144;
const KINDS = ['ARGO VPN BRIDGE BLOCK', 'EXCLUSIVE VPN BRIDGE BLOCK'];
const HELLO_PROTOCOL = { safari604: 'A', chm100: 'B' };
const HELLO_FINGERPRINT = { safari604: 'ios', safari605: 'safari', chm100: 'chrome', chm106: 'chrome', 'chm-cf': 'chrome' };
const UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const LABEL_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;

class ExclusiveError extends Error {
    constructor(code, message) { super(message); this.code = code; }
}
const bad = (code, message) => { throw new ExclusiveError(code, message); };

const isHostName = (s) => typeof s === 'string' && s.length <= 253 && s.split('.').length >= 2 && s.split('.').every((p) => LABEL_RE.test(p));

function inflateCapped(buf, what) {
    try { return zlib.inflateSync(buf, { maxOutputLength: MAX }); } catch (e) { return bad(what, 'محتوای فشرده باز نشد'); }
}

/** The key(s) a block may be signed with: the app's own, or the test's. */
const keyObjects = (keys) => (keys || [BRIDGE_KEY_SPKI]).map((k) => crypto.createPublicKey({ key: Buffer.from(k, 'base64'), format: 'der', type: 'spki' }));

/**
 * ax0.m3217a: a bridge block → { server, port, headers, echConfig, payload }. Throws ExclusiveError with
 * the original's codes (EXCLUSIVE_BRIDGE_FORMAT, …_SIGNATURE, …_PAYLOAD).
 */
function decodeBlock(block, { keys } = {}) {
    const text = String(block == null ? '' : block);
    if (!text.trim() || text.length > MAX) bad('EXCLUSIVE_BRIDGE_FORMAT', 'بلاک پل خالی یا بیش از اندازه بزرگ است');
    const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    if (lines.length < 3) bad('EXCLUSIVE_BRIDGE_FORMAT', 'بلاک پل کامل نیست (نشانگر آغاز و پایان لازم است)');
    const kind = KINDS.find((k) => new RegExp(`^-+BEGIN ${k}-+$`).test(lines[0]) && new RegExp(`^-+END ${k}-+$`).test(lines[lines.length - 1]));
    if (!kind) bad('EXCLUSIVE_BRIDGE_FORMAT', 'نشانگر آغاز یا پایان بلاک پل درست نیست');
    const body = lines.slice(1, -1).join('');
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(body)) bad('EXCLUSIVE_BRIDGE_FORMAT', 'بدنهٔ بلاک پل base64 درست نیست');
    let env;
    try { env = JSON.parse(inflateCapped(Buffer.from(body, 'base64'), 'EXCLUSIVE_BRIDGE_FORMAT').toString('utf8')); }
    catch (e) { if (e instanceof ExclusiveError) throw e; bad('EXCLUSIVE_BRIDGE_FORMAT', 'بلاک پل JSON درستی ندارد'); }
    if (!env || env.version !== 1 || typeof env.payload !== 'string' || typeof env.signature !== 'string' || !env.payload) bad('EXCLUSIVE_BRIDGE_FORMAT', 'بلاک پل قالب درستی ندارد');
    const sig = Buffer.from(env.signature, 'base64');
    const ok = sig.length > 0 && keyObjects(keys).some((k) => { try { return crypto.verify('sha256', Buffer.from(env.payload, 'utf8'), { key: k, dsaEncoding: 'der' }, sig); } catch (e) { return false; } });
    if (!ok) bad('EXCLUSIVE_BRIDGE_SIGNATURE', 'امضای بلاک پل معتبر نیست — این پل از سرور مامی نیست یا دست‌کاری شده');
    let p;
    try { p = JSON.parse(Buffer.from(env.payload, 'base64').toString('utf8')); } catch (e) { bad('EXCLUSIVE_BRIDGE_PAYLOAD', 'محتوای پل خوانده نشد'); }
    if (!p || typeof p !== 'object') bad('EXCLUSIVE_BRIDGE_PAYLOAD', 'محتوای پل خوانده نشد');
    if (!isHostName(p.server)) bad('EXCLUSIVE_BRIDGE_PAYLOAD', 'نشانی سرور پل نامعتبر است');
    if (!Number.isInteger(p.port) || p.port < 1 || p.port > 65535) bad('EXCLUSIVE_BRIDGE_PAYLOAD', 'درگاه سرور پل نامعتبر است یا نیامده');
    const headers = p.headers && typeof p.headers === 'object' && !Array.isArray(p.headers) ? p.headers : null;
    const ech = typeof p.echConfig === 'string' && /^[A-Za-z0-9+/=]{8,4096}$/.test(p.echConfig) ? p.echConfig : '';
    return { kind: kind.startsWith('EXCLUSIVE') ? 'exclusive' : 'argo', server: p.server, port: p.port, headers, echConfig: ech, payload: p };
}

/**
 * ax0.m3223g: the remote template's text → { bridgeTemplate, clientHello, protocol, profiles }.
 * `parameters.bridge_template` is a string — empty, or itself JSON; `parameters.profiles` a JSON string.
 */
function decodeTemplate(text) {
    const s = String(text == null ? '' : text).replace(/\s+/g, '');
    if (!s || s.length > MAX || !/^[A-Za-z0-9+/]+={0,2}$/.test(s)) bad('EXCLUSIVE_REMOTE_FORMAT', 'الگوی راه دور base64 درستی نیست');
    const flipped = Buffer.from(Buffer.from(s, 'base64').map((x) => (~x) & 0xff)).reverse();
    let doc;
    try { doc = JSON.parse(inflateCapped(flipped, 'EXCLUSIVE_REMOTE_FORMAT').toString('utf8')); }
    catch (e) { if (e instanceof ExclusiveError) throw e; bad('EXCLUSIVE_REMOTE_FORMAT', 'الگوی راه دور JSON درستی ندارد'); }
    const params = doc && doc.parameters;
    if (!params || typeof params !== 'object' || !('bridge_template' in params)) bad('EXCLUSIVE_REMOTE_FORMAT', 'الگوی راه دور «bridge_template» ندارد');
    let bridgeTemplate = {};
    if (typeof params.bridge_template === 'string' && params.bridge_template.trim()) {
        try { bridgeTemplate = JSON.parse(params.bridge_template); } catch (e) { bad('EXCLUSIVE_REMOTE_FORMAT', '«bridge_template» JSON درستی نیست'); }
    } else if (params.bridge_template && typeof params.bridge_template === 'object') bridgeTemplate = params.bridge_template;
    let profiles = [];
    try {
        const pj = typeof params.profiles === 'string' ? JSON.parse(params.profiles) : params.profiles;
        if (pj && Array.isArray(pj.profiles)) profiles = pj.profiles.filter((x) => x && typeof x.name === 'string');
    } catch (e) { profiles = []; }
    const ir = profiles.find((x) => x.name === 'ir');
    const clientHello = ir && typeof ir.defaultClientHello === 'string' ? ir.defaultClientHello : 'safari604';
    if (!HELLO_PROTOCOL[clientHello]) bad('EXCLUSIVE_REMOTE_PROFILE', `پروفایل ClientHello ناشناخته است: ${clientHello}`);
    return { bridgeTemplate: bridgeTemplate && typeof bridgeTemplate === 'object' ? bridgeTemplate : {}, clientHello, protocol: HELLO_PROTOCOL[clientHello], profiles };
}

/** ax0.m3218b: the decoded bridge + the template → the endpoint the authenticator and the engine use. */
function endpointFor(bridge, template) {
    const tpl = (template && template.bridgeTemplate) || {};
    const fromBridge = bridge.headers && Object.keys(bridge.headers).length ? bridge.headers : null;
    const fromTpl = tpl.headers && typeof tpl.headers === 'object' && !Array.isArray(tpl.headers) ? tpl.headers : {};
    const headers = {};
    for (const [k, v] of Object.entries(fromBridge || fromTpl)) {
        if (typeof v !== 'string' || /[\r\n]/.test(k + v)) continue;
        headers[k.toLowerCase() === 'host' ? 'Host' : k] = v;
    }
    if (!headers.Host || headers.Host === 'AUTO') headers.Host = bridge.server;
    const clientHello = (template && template.clientHello) || 'safari604';
    return {
        host: bridge.server, port: bridge.port, hostName: headers.Host, headers,
        clientHello, protocol: HELLO_PROTOCOL[clientHello] || 'A', echConfig: bridge.echConfig || '',
    };
}

/** w45.m10400L's fingerprint rule. */
function fingerprintFor(clientHello, echConfig) {
    if (echConfig) return 'chrome';
    const fp = HELLO_FINGERPRINT[clientHello];
    if (!fp) bad('EXCLUSIVE_KYLA_PROFILE', `پروفایل ClientHello پشتیبانی نمی‌شود: ${clientHello}`);
    return fp;
}

/** ax0.m3222f: what the authenticator answered, checked — the token is required for this method. */
function sessionInfo(info) {
    if (!info || !UUID_RE.test(String(info.uuid || ''))) bad('EXCLUSIVE_AUTH_SHAPE', 'پاسخ احراز هویت شناسهٔ معتبری نداشت');
    if (typeof info.token !== 'string' || !info.token) bad('EXCLUSIVE_AUTH_SHAPE', 'پاسخ احراز هویت توکن نداشت');
    return info;
}

/**
 * w45.m10400L → a VMess outbound in the classic shape (vnext), tag mami-vpn. `connectIp` = the address the
 * name resolved to (the original dials its own resolver's answer, SNI = hostName).
 */
function outboundFor(ep, info, { connectIp = '', tag = 'mami-vpn' } = {}) {
    sessionInfo(info);
    const grpc = ep.protocol === 'B';
    const headers = Object.assign({}, ep.headers, info.headers && typeof info.headers === 'object' ? info.headers : {});
    const host = headers.Host || headers.host || ep.hostName;
    delete headers.Host; delete headers.host;
    const fingerprint = fingerprintFor(ep.clientHello, ep.echConfig);
    let stream;
    if (grpc) {
        const serviceName = String(info.grpcServiceName || '');
        if (!serviceName || /[^\x21-\x7E]/.test(serviceName)) bad('EXCLUSIVE_GRPC', 'نام سرویس gRPC پل نامعتبر است');
        stream = { network: 'grpc', grpcSettings: { serviceName, authority: ep.hostName } };
    } else {
        const path = String(info.wsPath || '/');
        if (path[0] !== '/') bad('EXCLUSIVE_WS', 'مسیر WebSocket پل نامعتبر است');
        const ed = /[?&]ed=(\d+)/.exec(path);
        if (ed && (Number(ed[1]) < 1 || Number(ed[1]) > 65536)) bad('EXCLUSIVE_WS', 'مقدار ed در مسیر WebSocket نامعتبر است');
        stream = { network: 'ws', wsSettings: { path, host, headers } };
    }
    stream.security = 'tls';
    stream.tlsSettings = { serverName: ep.hostName, alpn: grpc ? ['h2'] : ['http/1.1'], fingerprint };
    if (ep.echConfig) stream.tlsSettings.echConfigList = ep.echConfig;
    return {
        tag, protocol: 'vmess',
        settings: { vnext: [{ address: connectIp || ep.host, port: ep.port, users: [{ id: info.uuid, security: 'auto', alterId: 0 }] }] },
        streamSettings: stream,
    };
}

module.exports = {
    BRIDGE_KEY_SPKI, KINDS, HELLO_PROTOCOL, HELLO_FINGERPRINT, ExclusiveError,
    decodeBlock, decodeTemplate, endpointFor, fingerprintFor, sessionInfo, outboundFor,
};
