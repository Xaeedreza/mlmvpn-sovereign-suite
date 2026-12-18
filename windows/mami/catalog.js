// --- «مامی»: the opened catalog → the servers the app can connect to ---------------------------------------
//
// What the sealed catalog carries once it is opened (p00.m8215b): { version 1..8, servers, locations }.
//   version 3   `locations` required; the three base profiles (VXT, VXR, VRR) must all appear
//   version 4   a location also has `sort` and `names` {en, fa, ar} → {country, city}
//   version 5   hysteria2 servers (profile HY2)          version 6   vless-grpc-reality (profile VGR)
//   version 7   the three base profiles need not all appear
//   version 8   custom profile names and the generic `vless` server (the very shape «لیون» uses)
//
// The original app checks every character and refuses the whole file at the first slip. Here a server that
// breaks a rule is left out (and listed in `skipped` with the reason) so the others still work, and every
// value that ends up in an engine's config has been through these checks. Nothing here touches the network
// or the disk. Field rules: .private/mami-specs/B-xray-config.md §1 (with p00.java line numbers).

'use strict';

class CatalogError extends Error {
    constructor(why) { super(why); this.why = why; }
}
const bad = (why) => { throw new CatalogError(why); };

const PROTOCOLS = ['trojan', 'vless-xhttp', 'vless-raw-reality', 'hysteria2', 'vless-grpc-reality', 'vless'];
/** The five profiles the app knows; version 8 also allows a custom [A-Z][A-Z0-9]{1,7} name. */
const PROFILES = ['VXT', 'VXR', 'VRR', 'HY2', 'VGR'];
const XHTTP_MODES = ['auto', 'packet-up', 'stream-up', 'stream-one'];
const FINGERPRINTS = ['chrome', 'firefox', 'safari', 'ios', 'android', 'edge', '360', 'qq', 'random', 'randomized'];
const NETWORKS = ['raw', 'ws', 'httpupgrade', 'xhttp', 'grpc'];

const ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const CC_RE = /^[A-Z]{2}$/;
const UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const LABEL_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
const SHORT_ID_RE = /^(?:[0-9a-fA-F]{2}){0,8}$/;
const RANGE_RE = /^(?:0|[1-9][0-9]*)(?:-(?:0|[1-9][0-9]*))?$/;
const CTRL_RE = /[\u0000-\u001F\u007F-\u009F]/;
const BIDI_RE = /[‪-‮⁦-⁩]/;
const SERVICE_RE = /^[A-Za-z0-9._~-]{1,128}$/;
const WS_PATH_RE = /^\/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$/;

// ── small checks ─────────────────────────────────────────────────────────────────────────────────────

function isDomain(s) {
    if (typeof s !== 'string' || s.length < 3 || s.length > 253) return false;
    const parts = s.split('.');
    return parts.length >= 2 && parts.every((p) => LABEL_RE.test(p)) && /[A-Za-z]/.test(parts[parts.length - 1]);
}

/** Java's InetAddress rules the original applies: not any/loopback/link-local/site-local/multicast/broadcast. */
function isPublicIPv4(s) {
    const m = typeof s === 'string' ? /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s) : null;
    if (!m) return false;
    const parts = m.slice(1);
    if (parts.some((p) => Number(p) > 255 || (p.length > 1 && p[0] === '0'))) return false;
    const [a, b] = parts.map(Number);
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    return true;
}

const isUuid = (s) => typeof s === 'string' && UUID_RE.test(s);

/** Canonical base64url (no padding, re-encodes to itself); `bytes` pins the decoded length. null when off. */
function b64uBytes(s, bytes) {
    if (typeof s !== 'string' || !/^[A-Za-z0-9_-]+$/.test(s)) return null;
    const buf = Buffer.from(s, 'base64url');
    if (buf.toString('base64url') !== s) return null;
    if (bytes != null && buf.length !== bytes) return null;
    return buf;
}

/** A display string: 1..max characters, no edge spaces, no control or bidi-override characters, no < >. */
function text(v, what, max = 64) {
    if (typeof v !== 'string' || v.length < 1 || v.length > max || v !== v.trim() || CTRL_RE.test(v) || BIDI_RE.test(v) || /[<>]/.test(v)) bad(what);
    return v;
}

/** A value that goes into the config as-is: no control characters, bounded. '' allowed. */
function plain(v, what, max) {
    if (v == null || v === '') return '';
    if (typeof v !== 'string' || v.length > max || CTRL_RE.test(v)) bad(what);
    return v;
}

const int = (v, lo, hi, what) => { if (!Number.isInteger(v) || v < lo || v > hi) bad(what); return v; };
/** '' or "N" or "N-M" (the xhttp padding / post-size / interval fields). */
const range = (v, what) => { const s = plain(v, what, 64); if (s && !RANGE_RE.test(s)) bad(what); return s; };
const oneOf = (v, list, what) => { if (!list.includes(v)) bad(what); return v; };
const bool = (v) => v === true;
const obj = (v, what) => { if (!v || typeof v !== 'object' || Array.isArray(v)) bad(what); return v; };

function publicKey(v, what) { if (!b64uBytes(v, 32)) bad(what); return v; }
function shortId(v, what) { const s = v == null ? '' : v; if (typeof s !== 'string' || !SHORT_ID_RE.test(s)) bad(what); return s; }
function fingerprint(v, what) { return oneOf(v == null || v === '' ? 'chrome' : v, FINGERPRINTS, what); }

/** VLESS `encryption`: "none" or the post-quantum string (mlkem768x25519plus.<native|xorpub|random>.<1rtt|0rtt>.…). */
function vlessEncryption(v, what, max) {
    if (v === 'none') return v;
    if (typeof v !== 'string' || v.length > max || !/^mlkem768x25519plus\.(?:native|xorpub|random)\.(?:1rtt|0rtt)(?:\.[A-Za-z0-9_-]+)+$/.test(v)) bad(what);
    return v;
}

// ── a location ───────────────────────────────────────────────────────────────────────────────────────

function normalizeLocation(l, version) {
    obj(l, 'location');
    if (typeof l.id !== 'string' || !ID_RE.test(l.id)) bad('location-id');
    if (typeof l.countryCode !== 'string' || !CC_RE.test(l.countryCode)) bad('location-country-code');
    const out = { id: l.id, countryCode: l.countryCode, country: text(l.country, 'location-country'), city: text(l.city, 'location-city'), sort: 1000, names: null };
    if (version >= 4) {
        out.sort = int(l.sort, 0, 100000, 'location-sort');
        obj(l.names, 'location-names');
        out.names = {};
        for (const lang of ['en', 'fa', 'ar']) {
            const n = obj(l.names[lang], 'location-names-' + lang);
            out.names[lang] = { country: text(n.country, 'location-names-country', 96), city: text(n.city, 'location-names-city', 96) };
        }
    }
    return out;
}

// ── the per-protocol blocks of a catalog server ──────────────────────────────────────────────────────

function normRaw(o) {
    obj(o, 'raw');
    return {
        uuid: isUuid(o.uuid) ? o.uuid : bad('raw.uuid'),
        encryption: oneOf(o.encryption, ['none'], 'raw.encryption'),
        flow: oneOf(o.flow == null ? '' : o.flow, ['', 'xtls-rprx-vision'], 'raw.flow') || 'xtls-rprx-vision',
        security: oneOf(o.security, ['reality'], 'raw.security'),
        publicKey: publicKey(o.publicKey, 'raw.publicKey'),
        shortId: shortId(o.shortId, 'raw.shortId'),
        fingerprint: fingerprint(o.fingerprint, 'raw.fingerprint'),
    };
}

function normXhttp(o) {
    obj(o, 'xhttp');
    const security = oneOf(o.security, ['tls', 'reality'], 'xhttp.security');
    if (typeof o.path !== 'string' || o.path[0] !== '/' || o.path.length > 2048 || CTRL_RE.test(o.path)) bad('xhttp.path');
    if (typeof o.encryption !== 'string' || o.encryption.length < 1 || o.encryption.length > 4096 || CTRL_RE.test(o.encryption)) bad('xhttp.encryption');
    const table = plain(o.sessionIDTable, 'xhttp.sessionIDTable', 64);
    if (/[^\x20-\x7E]/.test(table)) bad('xhttp.sessionIDTable');
    const out = {
        uuid: isUuid(o.uuid) ? o.uuid : bad('xhttp.uuid'),
        encryption: o.encryption,
        security,
        publicKey: '', shortId: '',
        path: o.path,
        mode: oneOf(o.mode == null || o.mode === '' ? 'auto' : o.mode, XHTTP_MODES, 'xhttp.mode'),
        paddingBytes: range(o.paddingBytes, 'xhttp.paddingBytes'),
        sessionIDLength: range(o.sessionIDLength, 'xhttp.sessionIDLength'),
        sessionIDTable: table,
        maxPostBytes: range(o.maxPostBytes, 'xhttp.maxPostBytes'),
        minPostInterval: range(o.minPostInterval, 'xhttp.minPostInterval'),
    };
    if (security === 'reality') { out.publicKey = publicKey(o.publicKey, 'xhttp.publicKey'); out.shortId = shortId(o.shortId, 'xhttp.shortId'); }
    return out;
}

function normHy2(o) {
    obj(o, 'hysteria2');
    const obfs = oneOf(o.obfs == null ? '' : o.obfs, ['', 'salamander', 'gecko'], 'hysteria2.obfs');
    const obfsPassword = plain(o.obfsPassword, 'hysteria2.obfsPassword', 128);
    if (obfs ? !/^[A-Za-z0-9_-]{16,128}$/.test(obfsPassword) : obfsPassword !== '') bad('hysteria2.obfsPassword');
    const hopPorts = plain(o.hopPorts, 'hysteria2.hopPorts', 32);
    let hopInterval = o.hopInterval == null ? 0 : o.hopInterval;
    if (hopPorts) {
        const m = /^(\d{4,5})-(\d{4,5})$/.exec(hopPorts);
        if (!m || Number(m[1]) < 1024 || Number(m[1]) >= Number(m[2]) || Number(m[2]) > 65535) bad('hysteria2.hopPorts');
        hopInterval = int(hopInterval, 5, 300, 'hysteria2.hopInterval');
    } else if (hopInterval !== 0) bad('hysteria2.hopInterval');
    return {
        auth: isUuid(o.auth) ? o.auth : bad('hysteria2.auth'),
        pinSHA256: b64uBytes(o.pinSHA256, 32) ? o.pinSHA256 : bad('hysteria2.pinSHA256'),
        obfs, obfsPassword, hopPorts, hopInterval,
    };
}

function normGrpc(o) {
    obj(o, 'grpc');
    if (typeof o.serviceName !== 'string' || !/^[A-Za-z0-9._~-]{8,128}$/.test(o.serviceName)) bad('grpc.serviceName');
    return {
        uuid: isUuid(o.uuid) ? o.uuid : bad('grpc.uuid'),
        encryption: oneOf(o.encryption, ['none'], 'grpc.encryption'),
        security: oneOf(o.security, ['reality'], 'grpc.security'),
        publicKey: publicKey(o.publicKey, 'grpc.publicKey'),
        shortId: shortId(o.shortId, 'grpc.shortId'),
        fingerprint: fingerprint(o.fingerprint, 'grpc.fingerprint'),
        serviceName: o.serviceName,
        multiConnections: int(o.multiConnections, 1, 8, 'grpc.multiConnections'),
    };
}

/**
 * The generic `vless` block (version 8 servers, and every «لیون» bridge). Only known keys are copied;
 * `network` names the one transport block that must be present.
 */
function normalizeVless(o) {
    obj(o, 'vless');
    const network = oneOf(o.network, NETWORKS, 'vless.network');
    const security = oneOf(o.security, ['tls', 'reality'], 'vless.security');
    const flow = oneOf(o.flow == null ? '' : o.flow, ['', 'xtls-rprx-vision'], 'vless.flow');
    if (flow && network !== 'raw') bad('vless.flow');
    const out = {
        uuid: isUuid(o.uuid) ? o.uuid : bad('vless.uuid'),
        encryption: vlessEncryption(o.encryption, 'vless.encryption', 2048),
        flow, network, security,
    };
    if (network === 'raw') { out.raw = {}; }
    else if (network === 'ws' || network === 'httpupgrade') {
        const b = obj(o[network], 'vless.' + network);
        if (typeof b.path !== 'string' || b.path.length > 2048 || !WS_PATH_RE.test(b.path)) bad('vless.' + network + '.path');
        const host = plain(b.host, 'vless.' + network + '.host', 253);
        if (host && !isDomain(host)) bad('vless.' + network + '.host');
        out[network] = { path: b.path, host };
        if (network === 'ws') out.ws.heartbeatPeriod = b.heartbeatPeriod == null ? 0 : int(b.heartbeatPeriod, 0, 300, 'vless.ws.heartbeatPeriod');
    } else if (network === 'xhttp') {
        const b = obj(o.xhttp, 'vless.xhttp');
        if (typeof b.path !== 'string' || b.path[0] !== '/' || b.path.length > 2048 || CTRL_RE.test(b.path)) bad('vless.xhttp.path');
        const x = {
            path: b.path,
            mode: oneOf(b.mode == null || b.mode === '' ? 'auto' : b.mode, XHTTP_MODES, 'vless.xhttp.mode'),
            host: plain(b.host, 'vless.xhttp.host', 253),
            paddingBytes: range(b.paddingBytes, 'vless.xhttp.paddingBytes'),
            sessionIDLength: range(b.sessionIDLength, 'vless.xhttp.sessionIDLength'),
            sessionIDTable: plain(b.sessionIDTable, 'vless.xhttp.sessionIDTable', 64),
            maxPostBytes: range(b.maxPostBytes, 'vless.xhttp.maxPostBytes'),
            minPostInterval: range(b.minPostInterval, 'vless.xhttp.minPostInterval'),
        };
        if (/[^\x20-\x7E]/.test(x.sessionIDTable)) bad('vless.xhttp.sessionIDTable');
        if (x.host && !isDomain(x.host)) bad('vless.xhttp.host');
        if (b.xmux != null) {
            const m = obj(b.xmux, 'vless.xhttp.xmux');
            x.xmux = {
                maxConcurrency: range(m.maxConcurrency, 'xmux.maxConcurrency'), maxConnections: range(m.maxConnections, 'xmux.maxConnections'),
                cMaxReuseTimes: range(m.cMaxReuseTimes, 'xmux.cMaxReuseTimes'), hMaxRequestTimes: range(m.hMaxRequestTimes, 'xmux.hMaxRequestTimes'),
                hMaxReusableSecs: range(m.hMaxReusableSecs, 'xmux.hMaxReusableSecs'),
                hKeepAlivePeriod: m.hKeepAlivePeriod == null ? 0 : int(m.hKeepAlivePeriod, 0, 600, 'xmux.hKeepAlivePeriod'),
            };
            if (x.xmux.maxConcurrency && x.xmux.maxConnections) bad('xmux.both');
        }
        out.xhttp = x;
    } else if (network === 'grpc') {
        const b = obj(o.grpc, 'vless.grpc');
        if (typeof b.serviceName !== 'string' || !SERVICE_RE.test(b.serviceName)) bad('vless.grpc.serviceName');
        const authority = plain(b.authority, 'vless.grpc.authority', 253);
        if (authority && !isDomain(authority)) bad('vless.grpc.authority');
        out.grpc = {
            serviceName: b.serviceName, multiMode: bool(b.multiMode),
            multiConnections: b.multiConnections == null ? 0 : int(b.multiConnections, 0, 8, 'vless.grpc.multiConnections'),
            authority,
            idleTimeout: b.idleTimeout == null ? 0 : int(b.idleTimeout, 0, 600, 'vless.grpc.idleTimeout'),
            healthCheckTimeout: b.healthCheckTimeout == null ? 0 : int(b.healthCheckTimeout, 0, 120, 'vless.grpc.healthCheckTimeout'),
            permitWithoutStream: bool(b.permitWithoutStream),
        };
        if (out.grpc.idleTimeout !== 0 && out.grpc.idleTimeout < 10) bad('vless.grpc.idleTimeout');
        if (out.grpc.healthCheckTimeout !== 0 && out.grpc.healthCheckTimeout < 5) bad('vless.grpc.healthCheckTimeout');
    }
    if (security === 'reality') {
        if (network === 'ws' || network === 'httpupgrade') bad('vless.reality-network');
        const r = obj(o.reality, 'vless.reality');
        const spiderX = plain(r.spiderX, 'vless.reality.spiderX', 256);
        const mldsa = plain(r.mldsa65Verify, 'vless.reality.mldsa65Verify', 256);
        if (mldsa && !b64uBytes(mldsa)) bad('vless.reality.mldsa65Verify');
        out.reality = { publicKey: publicKey(r.publicKey, 'vless.reality.publicKey'), shortId: shortId(r.shortId, 'vless.reality.shortId'), fingerprint: fingerprint(r.fingerprint, 'vless.reality.fingerprint'), spiderX, mldsa65Verify: mldsa };
    } else {
        const t = obj(o.tls, 'vless.tls');
        const alpn = t.alpn == null ? [] : t.alpn;
        if (!Array.isArray(alpn) || alpn.length > 3 || new Set(alpn).size !== alpn.length || alpn.some((a) => !['h2', 'http/1.1', 'h3'].includes(a))) bad('vless.tls.alpn');
        if (t.pinSHA256 != null && t.pinSHA256 !== '' && !b64uBytes(t.pinSHA256, 32)) bad('vless.tls.pinSHA256');
        out.tls = { fingerprint: fingerprint(t.fingerprint, 'vless.tls.fingerprint'), alpn: alpn.slice(), pinSHA256: t.pinSHA256 || '' };
    }
    if (o.mux != null) {
        const m = obj(o.mux, 'vless.mux');
        out.mux = {
            enabled: bool(m.enabled),
            concurrency: m.concurrency == null ? 0 : int(m.concurrency, 0, 16, 'vless.mux.concurrency'),
            xudpConcurrency: m.xudpConcurrency == null ? 0 : int(m.xudpConcurrency, 0, 128, 'vless.mux.xudpConcurrency'),
            xudpProxyUDP443: oneOf(m.xudpProxyUDP443 == null ? '' : m.xudpProxyUDP443, ['', 'reject', 'allow', 'skip'], 'vless.mux.xudpProxyUDP443'),
        };
        if (!out.mux.enabled && (out.mux.concurrency || out.mux.xudpConcurrency || out.mux.xudpProxyUDP443)) bad('vless.mux.disabled');
        if (out.mux.enabled && flow) bad('vless.mux.flow');
        if (!out.mux.enabled) delete out.mux;
    }
    if (o.sockopt != null) {
        const s = obj(o.sockopt, 'vless.sockopt');
        out.sockopt = {
            tcpKeepAliveIdle: s.tcpKeepAliveIdle == null ? 0 : int(s.tcpKeepAliveIdle, 0, 600, 'vless.sockopt.idle'),
            tcpKeepAliveInterval: s.tcpKeepAliveInterval == null ? 0 : int(s.tcpKeepAliveInterval, 0, 600, 'vless.sockopt.interval'),
            tcpFastOpen: bool(s.tcpFastOpen), tcpMptcp: bool(s.tcpMptcp),
            tcpCongestion: oneOf(s.tcpCongestion == null ? '' : s.tcpCongestion, ['', 'bbr', 'cubic', 'reno'], 'vless.sockopt.congestion'),
        };
    }
    return out;
}

// ── a server ─────────────────────────────────────────────────────────────────────────────────────────

const BLOCK_OF = { 'vless-xhttp': 'xhttp', 'vless-raw-reality': 'raw', hysteria2: 'hysteria2', 'vless-grpc-reality': 'grpc', vless: 'vless' };

/** profile (p00.java:1675): the one written in the file, else the default its transport implies. */
function profileOf(r, protocol, version) {
    const given = r.profile;
    if (given != null && given !== '') {
        if (typeof given !== 'string' || !/^[A-Z][A-Z0-9]{1,7}$/.test(given)) bad('profile');
        if (!PROFILES.includes(given) && version < 8) bad('profile-custom');
        return given;
    }
    switch (protocol) {
        case 'vless-raw-reality': return 'VRR';
        case 'hysteria2': return 'HY2';
        case 'vless-grpc-reality': return 'VGR';
        case 'vless-xhttp': return r.xhttp && r.xhttp.security === 'reality' ? 'VXR' : 'VXT';
        case 'vless': return bad('profile-missing');
        default: return 'VXT';
    }
}

/** One server of the catalog → { id, countryCode, country, city, locationId, protocol, profile, host, port, sni, … }. */
function normalizeServer(r, version = 8) {
    obj(r, 'server');
    if (typeof r.id !== 'string' || !ID_RE.test(r.id)) bad('id');
    const protocol = oneOf(r.protocol, PROTOCOLS, 'protocol');
    if (typeof r.countryCode !== 'string' || !CC_RE.test(r.countryCode)) bad('country-code');
    if (!Number.isInteger(r.port) || r.port < 1 || r.port > 65535) bad('port');
    if (!isDomain(r.tlsServerName)) bad('tls-server-name');
    // trojan connects by name only; the others may also use a public IPv4 address.
    if (protocol === 'trojan' ? !isDomain(r.host) : !(isPublicIPv4(r.host) || isDomain(r.host))) bad('host');
    const s = {
        id: r.id, countryCode: r.countryCode, country: text(r.country, 'country'), city: text(r.city, 'city'),
        locationId: r.locationId == null || r.locationId === '' ? r.id : r.locationId,
        protocol, profile: profileOf(r, protocol, version), host: r.host, port: r.port, sni: r.tlsServerName,
    };
    if (typeof s.locationId !== 'string' || !ID_RE.test(s.locationId)) bad('location-id');
    if (protocol === 'trojan') {
        if (typeof r.password !== 'string' || r.password.length < 1 || r.password.length > 1024 || CTRL_RE.test(r.password)) bad('password');
        s.password = r.password;
    }
    const block = BLOCK_OF[protocol];
    if (block) {
        const n = { xhttp: normXhttp, raw: normRaw, hysteria2: normHy2, grpc: normGrpc, vless: normalizeVless }[block];
        s[block] = n(r[block]);
        if (protocol === 'vless' && PROFILES.includes(s.profile)) bad('profile-known-for-vless');
    }
    return s;
}

/**
 * The opened payload → { version, locations, servers, skipped }. Throws CatalogError only when the file
 * itself is unusable (wrong shape or version); a bad server is skipped instead.
 */
function parseCatalog(payload) {
    obj(payload, 'shape');
    const version = payload.version;
    if (!Number.isInteger(version) || version < 1 || version > 8) bad('version');
    if (!Array.isArray(payload.servers)) bad('servers');
    if (version >= 3 && (!Array.isArray(payload.locations) || !payload.locations.length)) bad('locations');
    const locations = [];
    const byId = new Map();
    for (const l of (Array.isArray(payload.locations) ? payload.locations : []).slice(0, 200)) {
        try {
            const n = normalizeLocation(l, version);
            if (!byId.has(n.id)) { byId.set(n.id, n); locations.push(n); }
        } catch (e) { if (!(e instanceof CatalogError)) throw e; }
    }
    const servers = [];
    const skipped = [];
    const seen = new Set();
    for (const r of payload.servers.slice(0, 200)) {
        const idHint = r && typeof r.id === 'string' ? r.id.slice(0, 64) : '?';
        try {
            const s = normalizeServer(r, version);
            if (seen.has(s.id)) bad('duplicate-id');
            seen.add(s.id);
            const loc = byId.get(s.locationId);
            s.sort = loc ? loc.sort : 1000;
            s.names = loc ? loc.names : null;
            servers.push(s);
        } catch (e) {
            if (!(e instanceof CatalogError)) throw e;
            skipped.push({ id: idHint, why: e.why });
        }
    }
    return { version, locations, servers, skipped };
}

// ── «لیون» (Hive): bridges other devices tested ─────────────────────────────────────────────────────
//
// POST device/hive answers plain JSON — nothing sealed or signed (C1-4; the "YAMYAM-HIVE-servers-V1"
// string is only the AEAD header of the original's local cache). p00.m8218e: { revision, servers (≤ 64),
// assignment?, testIntervalMinutes? }; a server { id "h" + 12 hex, host, port, tlsServerName, vless {…the
// catalog's generic block}, score? { p 0..1, n 0..1e6, ms 0..60000 } } — score = the server side's record of
// it (success rate, samples, mean ms). A bridge has no place of its own.

const HIVE_ID_RE = /^h[0-9a-f]{12}$/;

function normalizeHiveServer(r) {
    obj(r, 'server');
    if (typeof r.id !== 'string' || !HIVE_ID_RE.test(r.id)) bad('id');
    if (!Number.isInteger(r.port) || r.port < 1 || r.port > 65535) bad('port');
    if (!isDomain(r.tlsServerName)) bad('tls-server-name');
    if (!(isPublicIPv4(r.host) || isDomain(r.host))) bad('host');
    const s = {
        id: r.id, countryCode: '', country: 'پل لیون', city: '', locationId: 'hive', protocol: 'vless', profile: 'HIVE',
        host: r.host, port: r.port, sni: r.tlsServerName, sort: 1000, names: null, score: null,
    };
    s.vless = normalizeVless(r.vless);
    if (r.score != null) {
        const sc = obj(r.score, 'score');
        const p = sc.p, n = sc.n, ms = sc.ms;
        // n is a weighted sample count, a fraction on the wire (44704.3, 2026-11-07) and a double in the original
        // (p00.java:1292): requiring a whole number threw almost every «لیون» bridge away.
        if (typeof p !== 'number' || !(p >= 0 && p <= 1) || typeof n !== 'number' || !(n >= 0 && n <= 1e6) || typeof ms !== 'number' || !(ms >= 0 && ms <= 60000)) bad('score');
        s.score = { p, n, ms };
    }
    return s;
}

/** The «لیون» answer → { revision, servers, skipped, assignment, testIntervalMinutes }. A bad bridge is skipped. */
function parseHive(payload) {
    obj(payload, 'shape');
    if (!Number.isSafeInteger(payload.revision) || payload.revision < 0) bad('hive-revision');
    if (!Array.isArray(payload.servers)) bad('servers');
    const servers = [];
    const skipped = [];
    const seen = new Set();
    for (const r of payload.servers.slice(0, 64)) {
        const idHint = r && typeof r.id === 'string' ? r.id.slice(0, 64) : '?';
        try {
            const s = normalizeHiveServer(r);
            if (seen.has(s.id)) continue;   // the original drops a repeated id
            seen.add(s.id);
            servers.push(s);
        } catch (e) {
            if (!(e instanceof CatalogError)) throw e;
            skipped.push({ id: idHint, why: e.why });
        }
    }
    const t = payload.testIntervalMinutes;
    return {
        revision: payload.revision, servers, skipped,
        assignment: payload.assignment && typeof payload.assignment === 'object' ? payload.assignment : null,
        testIntervalMinutes: Number.isInteger(t) && t >= 30 && t <= 1440 ? t : 0,
    };
}

/**
 * o00.java:52-92: how «لیون» orders the bridges that answered — the delay measured here plus a penalty
 * from the server side's record: ms + int((1 − p) · n / (n + 5) · 2500). No record, no penalty.
 */
function hiveRank(s, ms) {
    if (!(ms > 0)) return Number.MAX_SAFE_INTEGER;
    const sc = s && s.score;
    return ms + (sc ? Math.floor((1 - sc.p) * (sc.n / (sc.n + 5)) * 2500) : 0);
}

/** Shown names for a server: Persian when the catalog has them, else the English ones it carries. */
function placeOf(s, lang = 'fa') {
    const n = s.names && (s.names[lang] || s.names.en);
    return { country: n ? n.country : s.country, city: n ? n.city : s.city };
}

module.exports = {
    CatalogError, PROTOCOLS, PROFILES, XHTTP_MODES, FINGERPRINTS,
    isDomain, isPublicIPv4, isUuid, b64uBytes,
    normalizeLocation, normalizeServer, normalizeVless, parseCatalog, placeOf,
    normalizeHiveServer, parseHive, hiveRank,
};
