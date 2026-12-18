// --- «مامی»: a server → an Xray outbound, and the config the app's one Xray runs ----------------------------
//
// The original app builds the outbound in oe0.m7961c and wraps it (oe0.m7967i) in a config for its own
// engine: a `tun` inbound on a file descriptor, a DNS module that asks the control host over DoH with a
// private header, and four routing rules. None of the wrapper can exist here — Windows has no tun fd and
// the app already owns the tunnel and DNS — so the OUTBOUND is kept exactly (same fields, same constants)
// and only the wrapper is ours: one socks inbound (v2rayStartNow swaps it for the app's own ports and adds
// its stats API), the server first, `direct` and `block` after it, and the two rules worth keeping:
//   ::/0 → block      (the servers are IPv4 hosts)
//   udp/443 → block   (browsers fall back from QUIC to TCP at once — the original does the same)
//
// The outbound uses the CLASSIC shape (vnext[] / servers[]) because the app's helpers read
// settings.vnext[0].address; core\xray.exe 26 accepts both (checked with `xray run -test`).
// The tag starts with "mami-": xray-manager leaves such outbounds alone (no fragment+fingerprint profile).
// Field map and every constant: .private/mami-specs/B-xray-config.md §2.3.

'use strict';

const TAG = 'mami-vpn';
const FP = 'chrome';

class ConfigError extends Error {}

/** target[key] = value, but only when there is something to say. */
function opt(target, key, value) {
    if (value !== '' && value != null && value !== false && value !== 0) target[key] = value;
    return target;
}

const hexOfPin = (b64url) => Buffer.from(b64url, 'base64url').toString('hex');
const reality = (sni, r) => {
    const o = { serverName: sni, fingerprint: r.fingerprint || FP, publicKey: r.publicKey, shortId: r.shortId || '' };
    if (r.spiderX) o.spiderX = r.spiderX;
    if (r.mldsa65Verify) o.mldsa65Verify = r.mldsa65Verify;
    return o;
};
const vlessSettings = (s, user) => ({ vnext: [{ address: s.host, port: s.port, users: [user] }] });

function xhttpSettings(x) {
    const o = { path: x.path, mode: x.mode || 'auto' };
    opt(o, 'host', x.host);
    opt(o, 'xPaddingBytes', x.paddingBytes);
    opt(o, 'sessionIDLength', x.sessionIDLength);
    opt(o, 'sessionIDTable', x.sessionIDTable);
    opt(o, 'scMaxEachPostBytes', x.maxPostBytes);
    opt(o, 'scMinPostsIntervalMs', x.minPostInterval);
    if (x.xmux) {
        const m = {};
        for (const k of ['maxConcurrency', 'maxConnections', 'cMaxReuseTimes', 'hMaxRequestTimes', 'hMaxReusableSecs']) opt(m, k, x.xmux[k]);
        if (x.xmux.hKeepAlivePeriod > 0) m.hKeepAlivePeriod = x.xmux.hKeepAlivePeriod;
        if (Object.keys(m).length) o.xmux = m;
    }
    return o;
}

// ── one outbound per catalog protocol ────────────────────────────────────────────────────────────────

function trojan(s, tag) {
    return {
        tag, protocol: 'trojan',
        settings: { servers: [{ address: s.host, port: s.port, password: s.password }] },
        streamSettings: { network: 'raw', security: 'tls', tlsSettings: { serverName: s.sni, minVersion: '1.2' } },
    };
}

function vlessXhttp(s, tag) {
    const x = s.xhttp;
    const ss = { network: 'xhttp', security: x.security };
    if (x.security === 'reality') ss.realitySettings = reality(s.sni, { fingerprint: FP, publicKey: x.publicKey, shortId: x.shortId });
    else ss.tlsSettings = { serverName: s.sni, fingerprint: FP, alpn: ['h2'] };
    ss.xhttpSettings = xhttpSettings(x);
    // `flow` is never written for xhttp (oe0.java:302).
    return { tag, protocol: 'vless', settings: vlessSettings(s, { id: x.uuid, encryption: x.encryption }), streamSettings: ss };
}

function vlessRaw(s, tag) {
    const r = s.raw;
    return {
        tag, protocol: 'vless',
        settings: vlessSettings(s, { id: r.uuid, encryption: 'none', flow: 'xtls-rprx-vision' }),
        streamSettings: {
            network: 'raw', security: 'reality', realitySettings: reality(s.sni, r),
            sockopt: { tcpKeepAliveIdle: 30, tcpKeepAliveInterval: 15 },
        },
    };
}

function vlessGrpc(s, tag) {
    const g = s.grpc;
    return {
        tag, protocol: 'vless',
        settings: vlessSettings(s, { id: g.uuid, encryption: 'none' }),
        streamSettings: {
            network: 'grpc', security: 'reality',
            // multi_connections is a key core\xray.exe 26.10.10 does not know (the Android build does): it is
            // ignored, the connection works as a single one.
            grpcSettings: { serviceName: g.serviceName, multiMode: true, multi_connections: g.multiConnections },
            realitySettings: reality(s.sni, g),
        },
    };
}

function hysteria2(s, tag) {
    const h = s.hysteria2;
    const ss = {
        network: 'hysteria', security: 'tls',
        hysteriaSettings: { version: 2, auth: h.auth },
        tlsSettings: { serverName: s.sni, alpn: ['h3'], pinnedPeerCertSha256: hexOfPin(h.pinSHA256) },
    };
    const fm = {};
    if (h.obfs) fm.udp = [{ type: h.obfs, settings: Object.assign({ password: h.obfsPassword }, h.obfs === 'gecko' ? { packetSize: '512-1200' } : {}) }];
    if (h.hopPorts) fm.quicParams = { udpHop: { ports: h.hopPorts, interval: h.hopInterval } };
    if (fm.udp || fm.quicParams) ss.finalmask = fm;
    return { tag, protocol: 'hysteria', settings: { version: 2, address: s.host, port: s.port }, streamSettings: ss };
}

/** The generic `vless` block: version-8 servers and every «لیون» bridge (oe0.java:373-708). */
function vlessGeneric(s, tag) {
    const v = s.vless;
    const ss = { network: v.network, security: v.security };
    if (v.network === 'ws') {
        ss.wsSettings = opt(opt({ path: v.ws.path }, 'host', v.ws.host), 'heartbeatPeriod', v.ws.heartbeatPeriod > 0 ? v.ws.heartbeatPeriod : 0);
    } else if (v.network === 'httpupgrade') {
        ss.httpupgradeSettings = opt({ path: v.httpupgrade.path }, 'host', v.httpupgrade.host);
    } else if (v.network === 'xhttp') {
        ss.xhttpSettings = xhttpSettings(v.xhttp);
    } else if (v.network === 'grpc') {
        const g = v.grpc;
        ss.grpcSettings = { serviceName: g.serviceName, multiMode: g.multiMode };
        if (g.multiConnections > 0) ss.grpcSettings.multi_connections = g.multiConnections;
        opt(ss.grpcSettings, 'authority', g.authority);
        if (g.idleTimeout > 0) ss.grpcSettings.idle_timeout = g.idleTimeout;
        if (g.healthCheckTimeout > 0) ss.grpcSettings.health_check_timeout = g.healthCheckTimeout;
        if (g.permitWithoutStream) ss.grpcSettings.permit_without_stream = true;
    }
    if (v.security === 'reality') {
        ss.realitySettings = reality(s.sni, v.reality);
    } else {
        const t = { serverName: s.sni, fingerprint: v.tls.fingerprint || FP, minVersion: '1.2' };
        if (v.tls.alpn && v.tls.alpn.length) t.alpn = v.tls.alpn.slice();
        if (v.tls.pinSHA256) t.pinnedPeerCertSha256 = hexOfPin(v.tls.pinSHA256);
        ss.tlsSettings = t;
    }
    if (v.sockopt) {
        const k = v.sockopt;
        const so = {};
        if (k.tcpKeepAliveIdle > 0) so.tcpKeepAliveIdle = k.tcpKeepAliveIdle;
        if (k.tcpKeepAliveInterval > 0) so.tcpKeepAliveInterval = k.tcpKeepAliveInterval;
        if (k.tcpFastOpen) so.tcpFastOpen = true;
        if (k.tcpMptcp) so.tcpMptcp = true;
        opt(so, 'tcpCongestion', k.tcpCongestion);
        if (Object.keys(so).length) ss.sockopt = so;
    }
    const out = {
        tag, protocol: 'vless',
        settings: vlessSettings(s, opt({ id: v.uuid, encryption: v.encryption }, 'flow', v.flow)),
        streamSettings: ss,
    };
    if (v.mux && v.mux.enabled) {
        out.mux = { enabled: true };
        if (v.mux.concurrency > 0) out.mux.concurrency = v.mux.concurrency;
        if (v.mux.xudpConcurrency > 0) out.mux.xudpConcurrency = v.mux.xudpConcurrency;
        opt(out.mux, 'xudpProxyUDP443', v.mux.xudpProxyUDP443);
    }
    return out;
}

/**
 * Why core\xray.exe cannot run this server ('' when it can). Measured with `run -test` on 26.10.10: a
 * hysteria2 server that asks for the `gecko` mask is answered "unknown config id: gecko" (the Android build
 * knows it); such a server is left out of the connect candidates rather than run with another mask.
 */
function unsupportedReason(server) {
    if (server && server.protocol === 'hysteria2' && server.hysteria2 && server.hysteria2.obfs === 'gecko') return 'پوشش gecko را Xray این برنامه ندارد';
    return '';
}

const BUILDERS = {
    trojan, 'vless-xhttp': vlessXhttp, 'vless-raw-reality': vlessRaw, 'vless-grpc-reality': vlessGrpc, hysteria2, vless: vlessGeneric,
};

/** A normalized server (catalog.normalizeServer) → an Xray outbound. */
function outboundFor(server, { tag = TAG } = {}) {
    const build = server && BUILDERS[server.protocol];
    if (!build) throw new ConfigError('پروتکل این سرور پشتیبانی نمی‌شود: ' + (server && server.protocol));
    const why = unsupportedReason(server);
    if (why) throw new ConfigError(why);
    return build(server, tag);
}

/** The config the app's Xray runs: one socks inbound, the server first, the two rules worth keeping. */
function configFor(outbound, { socksPort = 10808, listen = '127.0.0.1', logLevel = 'warning' } = {}) {
    return {
        log: { loglevel: logLevel },
        inbounds: [{ tag: 'mami-in', port: socksPort, listen, protocol: 'socks', settings: { udp: true } }],
        outbounds: [outbound, { tag: 'direct', protocol: 'freedom' }, { tag: 'block', protocol: 'blackhole' }],
        routing: {
            domainStrategy: 'AsIs',
            rules: [
                { type: 'field', ip: ['::/0'], outboundTag: 'block' },
                { type: 'field', network: 'udp', port: '443', outboundTag: 'block' },
            ],
        },
    };
}

/** The string v2rayStartNow takes as `uri` (a full config starts with "{"). */
const configJson = (server, opts) => JSON.stringify(configFor(outboundFor(server, opts), opts));

module.exports = { TAG, FP, ConfigError, outboundFor, configFor, configJson, hexOfPin, unsupportedReason };
