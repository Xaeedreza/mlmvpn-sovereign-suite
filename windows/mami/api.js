// --- «مامی»: the control plane — the host, the device's session, the catalog -------------------------
//
// Read from the original app's classes:
//   host        gg2/hg2 + e22/tn0 (deaddrop.js): kept 30 min after a good read, 5 min after a failed one
//   rotation    p35.m8283K → [host, "edge."+host, "assets."+host]; hl/t20.m9428d: the one that answered
//               last goes first, and after 10 min away from the first the first is tried again
//   answers     ma(524288, "application/json"): at most 512 KiB, JSON
//   register    m20.m7227l  POST device/register {"deviceId", "client":{deviceModel, androidVersion,
//               appVersionName, appVersionCode, locale, timezone}} → m20.m7215w tokens
//   refresh     POST device/refresh {"refreshToken"} when the access token has < 60 s left; a refused
//               refresh (or a dead refresh token) → forget the session and register again
//   catalog     t20.m9426b POST <endpoint> with Bearer — the sealed request (envelope.js), payloadVersion
//               always 8,7,6,5,4,3 in that order, only a 400 meaning "not this version" (aw.m3180S + the
//               smali of i10: JADX shows the test inverted); a fresh recipient key and nonce per try;
//               minimumRevision = the revision of the catalog already kept; 403 = this device is blocked
//   headers     xf.java:105-141 (HttpsURLConnection, no interceptor, no redirects): Accept, Accept-Encoding
//               identity, Cache-Control no-store, X-YamYam-Version-Code, X-YY-Client on the API hosts,
//               Bearer; a GET with a token also X-YamYam-Timezone + X-YamYam-Version-Name; no User-Agent
//               of its own (Android's default Dalvik one)
//   clock       xf.java:143-157: floor((Date − now) / 1000) from every answer, kept when it moved ≥ 2 s
// Spec with file:line for all of it: .private/mami-specs/A-control-plane.md.
//
// Nothing here starts an engine; index.js uses what this file returns.

'use strict';

const fs = require('fs');
const path = require('path');
const net = require('./net');
const deaddrop = require('./deaddrop');
const store = require('./store');
const identity = require('./identity');
const envelope = require('./envelope');

const BOOT = JSON.parse(fs.readFileSync(path.join(__dirname, 'assets', 'catalog-bootstrap.json'), 'utf8'));
const TRUSTED = envelope.loadTrustedKeys(BOOT.trustedSigningKeys);
const CLIENT_KEY = '0fb27d68b9dfe7fcf111e3b05ab73a917d3a6f32eb050e27';
const APP = { versionName: '1.0.12', versionCode: 56, package: identity.PACKAGE };
const PAYLOAD_VERSIONS = [8, 7, 6, 5, 4, 3];
const MAX_ANSWER = 524288;
const HOST_FRESH_MS = 30 * 60 * 1000;
const HOST_RETRY_MS = 5 * 60 * 1000;
const STICKY_MS = 10 * 60 * 1000;
const CALL_MS = 30000;      // t20.m9425a: 30 s for the whole call (connect 10 s — net.js caps it)
/** The app sets none: this is what Android's HttpsURLConnection sends for an Android 14 phone. */
const UA = 'Dalvik/2.1.0 (Linux; U; Android 14; Android device Build/UP1A.231005.007)';

class ApiError extends Error {
    constructor(code, message, extra) { super(message); this.code = code; Object.assign(this, extra || {}); }
}

// ── saved state (state.json) ─────────────────────────────────────────────────────────────────────────

let S = null;
const st = () => { if (!S) { S = store.readJson('state.json', {}) || {}; } return S; };
const save = () => { try { store.writeJson('state.json', st()); } catch (e) { /* disk full: keep in memory */ } };
/** Tests: forget what was read from disk. */
const _reset = () => { S = null; sticky = { index: 0, at: 0 }; hostJob = null; lastRediscover = 0; };

const clockOffset = () => (st().clockOffsetSec | 0);
const nowSec = () => Math.floor(Date.now() / 1000) + clockOffset();

/** The server's clock, from the Date header of any control-plane answer (kj4.f19815g, written in xf.java:143-157). */
function noteClock(dateHeader) {
    const t = Date.parse(dateHeader || '');
    if (!Number.isFinite(t) || t <= 0) return;
    const off = Math.floor((t - Date.now()) / 1000);
    // Kept only when it moved by two seconds or more: a second is the round trip, not the clock.
    if (Math.abs(off - clockOffset()) >= 2) { st().clockOffsetSec = off; save(); }
}

let logFn = () => {};
function setLogger(fn) { logFn = typeof fn === 'function' ? fn : () => {}; }
const log = (m) => { try { logFn(m); } catch (e) { /* no listener */ } };

// ── the host ─────────────────────────────────────────────────────────────────────────────────────────

let hostJob = null;
let lastRediscover = 0;

/** Read the dead drop now (both documents at once). Keeps the old host if neither answers. */
function discoverHost() {
    if (hostJob) return hostJob;
    hostJob = (async () => {
        const r = await deaddrop.resolve();
        const s = st();
        s.hostTriedAt = Date.now();
        if (r.ok) {
            if (s.host !== r.host) { log(`نشانی سرور فرمان: ${r.host} (از ${r.source === 'github' ? 'گیت‌هاب' : 'گوگل‌داکس'}).`); sticky = { index: 0, at: 0 }; }
            Object.assign(s, { host: r.host, hostSource: r.source, hostAt: Date.now(), hostError: '' });
        } else {
            s.hostError = r.results.map((x) => `${x.label}: ${x.error}`).join(' · ') || 'بی‌پاسخ';
            log(`نشانی سرور فرمان پیدا نشد (${s.hostError})${s.host ? ` — همان قبلی «${s.host}» به کار می‌رود.` : '.'}`);
        }
        save();
        return { ok: !!s.host, host: s.host || null, fresh: r.ok, results: r.results };
    })().finally(() => { hostJob = null; });
    return hostJob;
}

/** A host to talk to: the saved one while it is fresh, else the dead drop (gg2's timings). */
async function ensureHost() {
    const s = st();
    const age = Date.now() - (s.hostAt || 0);
    const sinceTry = Date.now() - (s.hostTriedAt || 0);
    if (s.host && age < HOST_FRESH_MS) return s.host;
    if (s.host && s.hostError && sinceTry < HOST_RETRY_MS) return s.host;
    const r = await discoverHost();
    if (!r.host) throw new ApiError('no-host', 'نشانی سرور فرمان مامی پیدا نشد (گوگل‌داکس و گیت‌هاب هیچ‌کدام جواب ندادند)');
    return r.host;
}

let sticky = { index: 0, at: 0 };
/** p35.m8283K + hl: the three names, the one that answered last first. */
function hostOrder() {
    const h = st().host;
    if (!h) return [];
    const list = [h, 'edge.' + h, 'assets.' + h];
    if (sticky.index && Date.now() - sticky.at >= STICKY_MS) sticky = { index: 0, at: 0 };
    const first = Math.min(sticky.index, list.length - 1);
    return [{ h: list[first], i: first }].concat(list.map((x, i) => ({ h: x, i })).filter((x) => x.i !== first));
}

/**
 * One control-plane call, tried on the host, then edge., then assets. — a host that answered with ANY
 * HTTP status is the answer (only "did not connect" moves on). Never resolves with a transport failure:
 * throws ApiError('unreachable').
 */
async function call(p, { method = 'POST', json, body, bearer, timeoutMs = CALL_MS, contentType, accept = 'application/json' } = {}) {
    await ensureHost();
    const headers = {
        Accept: accept, 'Accept-Encoding': 'identity', 'Cache-Control': 'no-store',
        'X-YamYam-Version-Code': String(APP.versionCode), 'User-Agent': UA, 'X-YY-Client': CLIENT_KEY,
    };
    if (bearer) headers.Authorization = 'Bearer ' + bearer;
    if (bearer && method === 'GET') { headers['X-YamYam-Timezone'] = clientInfo().timezone; headers['X-YamYam-Version-Name'] = APP.versionName; }
    if (body != null || json !== undefined) headers['Content-Type'] = contentType || 'application/json; charset=utf-8';
    // A path that starts with "/" is the host's own (runtime-assets/…); the rest live under /api/v1/.
    const urlPath = p.startsWith('/') ? p : `/api/v1/${p}`;
    const tried = [];
    for (const { h, i } of hostOrder()) {
        const r = await net.request({ url: `https://${h}${urlPath}`, method, json, body, headers, timeoutMs, maxBytes: MAX_ANSWER + 4096, follow: false });
        if (!r.code) { tried.push(`${h}: ${r.error || 'بی‌پاسخ'}`); continue; }
        noteClock(r.headers.date);
        if (i !== sticky.index) sticky = { index: i, at: Date.now() };
        r.host = h;
        if (r.body.length > MAX_ANSWER) throw new ApiError('too-large', 'پاسخ سرور بیش از اندازه بزرگ بود');
        return r;
    }
    // Nothing connected — the host may have moved: read the dead drop again (at most once a minute).
    if (Date.now() - lastRediscover > 60000) { lastRediscover = Date.now(); discoverHost().catch(() => {}); }
    throw new ApiError('unreachable', 'سرور فرمان مامی در دسترس نبود: ' + tried.join(' · '));
}

const httpError = (what, r) => {
    const msg = (r.json && (r.json.error || r.json.message)) ? String(r.json.error || r.json.message).slice(0, 160) : '';
    const word = r.code === 401 || r.code === 403 ? 'سرور دستگاه را نپذیرفت' : r.code === 429 ? 'سرور گفت درخواست‌ها زیاد است؛ کمی بعد' : r.code >= 500 ? 'سرور مامی خطای داخلی داد' : 'پاسخ نامعتبر';
    return new ApiError('http-' + r.code, `${what}: ${word} (کد ${r.code})${msg ? ' — ' + msg : ''}`, { status: r.code, retryAfter: parseInt(r.headers && r.headers['retry-after'], 10) || 0 });
};

// ── the device's session ─────────────────────────────────────────────────────────────────────────────

function clientInfo() {
    let locale = 'en';
    let timezone = 'UTC';
    try {
        const o = Intl.DateTimeFormat().resolvedOptions();
        if (o.timeZone) timezone = o.timeZone;
        const l = String(o.locale || 'en').split('-');
        locale = l[0] + (l[1] && /^[A-Za-z]{2}$/.test(l[l.length - 1]) ? '-' + l[l.length - 1].toUpperCase() : '');
    } catch (e) { /* defaults */ }
    return { deviceModel: 'Android device', androidVersion: '14', appVersionName: APP.versionName, appVersionCode: APP.versionCode, locale, timezone };
}

/** m20.m7215w: the token answer, checked; null when anything is off. */
function parseTokens(r) {
    if (!r || !r.body || r.body.length < 1 || r.body.length > 16384) return null;
    const j = r.json;
    if (!j || typeof j !== 'object') return null;
    if (j.tokenType !== 'Bearer') return null;
    if (typeof j.accessToken !== 'string' || !/^[A-Za-z0-9_.-]{32,8192}$/.test(j.accessToken)) return null;
    if (typeof j.refreshToken !== 'string' || !/^[A-Za-z0-9_-]{32,128}$/.test(j.refreshToken)) return null;
    const ax = Number(j.accessExpiresAt), rx = Number(j.refreshExpiresAt);
    if (!(ax > 0) || !(rx > 0)) return null;
    if (!j.user || typeof j.user !== 'object') return null;
    return { accessToken: j.accessToken, refreshToken: j.refreshToken, accessExpiresAt: ax, refreshExpiresAt: rx, user: j.user, at: Date.now() };
}

let sessionJob = null;

async function register() {
    const me = await identity.load();
    log('ثبت این دستگاه روی سرور مامی…');
    const r = await call('device/register', { json: { deviceId: me.deviceId, client: clientInfo() } });
    if (r.code < 200 || r.code >= 300) throw httpError('ثبت دستگاه', r);
    const s = parseTokens(r);
    if (!s) throw new ApiError('bad-tokens', 'ثبت دستگاه: پاسخ سرور قالب درستی نداشت');
    st().session = s;
    st().registeredAt = Date.now();
    save();
    log('دستگاه ثبت شد.');
    return s;
}

/** m20.java:109-151: a 401 (or a broken answer) → null, and the caller registers again; anything else throws. */
async function refresh(s) {
    const r = await call('device/refresh', { json: { refreshToken: s.refreshToken } });
    if (r.code >= 200 && r.code < 300) {
        const ns = parseTokens(r);
        if (ns) { st().session = ns; save(); return ns; }
        log('پاسخ تمدید نشست قالب درستی نداشت — ثبت دوباره.');
        return null;
    }
    if (r.code === 401) { log('سرور تمدید نشست را نپذیرفت — ثبت دوباره.'); return null; }
    // A server error is not a reason to make a new device: try again later with the same one.
    throw httpError('تمدید نشست', r);
}

/** A session with at least a minute left (refresh first, register as the last resort). */
function ensureSession({ force = false } = {}) {
    if (sessionJob) return sessionJob;
    sessionJob = (async () => {
        const now = nowSec();
        let s = st().session;
        if (force) s = null;
        if (s && s.accessExpiresAt > now + 60) return s;
        if (s && s.refreshExpiresAt > now) {
            const ns = await refresh(s);
            if (ns) return ns;
        }
        st().session = null;
        save();
        return register();
    })().finally(() => { sessionJob = null; });
    return sessionJob;
}

// ── the catalog ──────────────────────────────────────────────────────────────────────────────────────

const catalogPath = () => String(BOOT.endpoint || '/api/v1/catalog').replace(/^\/?api\/v1\//, '');

/**
 * Ask for the catalog and open it. Saves catalog.json; returns { payloadVersion, revision, expiresAt, payload }.
 * `minimumRevision` defaults to the revision already kept (v10.f27830y: the server must not hand out an
 * older list), 0 when none is.
 */
async function fetchCatalog({ minimumRevision } = {}) {
    let session = await ensureSession();
    const saved = st().catalog || {};
    const minRev = minimumRevision != null ? minimumRevision : (Number.isSafeInteger(saved.revision) && saved.revision > 0 ? saved.revision : 0);
    let reauth = false;
    let lastErr = null;
    for (let k = 0; k < PAYLOAD_VERSIONS.length; k++) {
        const pv = PAYLOAD_VERSIONS[k];
        const recipient = await identity.freshRecipient();
        const { ctx, body } = envelope.newRequest({ audience: BOOT.audience, minimumRevision: minRev, payloadVersion: pv, identity: recipient, clockOffsetSec: clockOffset() });
        const r = await call(catalogPath(), { body, bearer: session.accessToken });
        if (r.code === 400 && k < PAYLOAD_VERSIONS.length - 1) { lastErr = httpError('کاتالوگ', r); continue; }
        if (r.code === 401 && !reauth) {
            reauth = true;
            log('سرور نشست را نپذیرفت — ثبت دوباره و درخواست دوباره.');
            session = await ensureSession({ force: true });
            k--;
            continue;
        }
        if (r.code === 403) throw new ApiError('blocked', 'سرور مامی فعلاً به این دستگاه فهرست نمی‌دهد (کد ۴۰۳)', { status: 403 });
        if (r.code !== 200) throw httpError('کاتالوگ', r);
        let out;
        try { out = envelope.open(r.body, ctx, TRUSTED, { clockOffsetSec: clockOffset() }); }
        catch (e) { throw new ApiError('envelope', `کاتالوگ باز نشد (${e.code || e.message}) — امضا یا رمز پاسخ درست نبود`, { envelope: e.code }); }
        let payload;
        try { payload = JSON.parse(out.plaintext.toString('utf8')); } catch (e) { throw new ApiError('payload', 'محتوای کاتالوگ JSON نبود'); }
        const rec = { payloadVersion: pv, revision: out.revision, issuedAt: out.issuedAt, expiresAt: out.expiresAt, fetchedAt: Date.now(), host: r.host, payload };
        store.writeJson('catalog.json', rec);
        st().catalog = { payloadVersion: pv, revision: out.revision, expiresAt: out.expiresAt, fetchedAt: rec.fetchedAt };
        save();
        log(`کاتالوگ گرفته شد (نسخهٔ بار ${pv}، ویرایش ${out.revision}).`);
        return rec;
    }
    throw lastErr || new ApiError('catalog', 'کاتالوگ گرفته نشد');
}

/** The last catalog that opened (from disk), or null. */
const savedCatalog = () => store.readJson('catalog.json', null);

/**
 * «لیون»: POST device/hive with Bearer (C1-4: m20.m7223g, body bb1.m3356d) — plain JSON back, nothing to
 * open. `transport` is "wifi" | "cellular" on a phone; a PC is on Wi-Fi or a cable, never on a carrier, so
 * neither `carrier` nor the network-insight `token` is sent (both are left out when empty there too).
 * Saves hive.json; returns { fetchedAt, payload }.
 */
async function fetchHive({ purpose = 'connect' } = {}) {
    const r = await authed('device/hive', { json: { v: 2, purpose, transport: 'wifi' } });
    if (r.code === 403 || r.code === 404) throw new ApiError('hive-off', 'لیون فعلاً برای این دستگاه روشن نیست (سرور مامی فهرستی نداد)', { status: r.code });
    if (r.code !== 200) throw httpError('فهرست لیون', r);
    if (!r.json || typeof r.json !== 'object' || Array.isArray(r.json) || r.body.length > 262144) throw new ApiError('hive-shape', 'فهرست لیون قالب درستی نداشت');
    const rec = { fetchedAt: Date.now(), host: r.host, payload: r.json };
    store.writeJson('hive.json', rec);
    st().hive = { fetchedAt: rec.fetchedAt, revision: Number(r.json.revision) || 0, count: Array.isArray(r.json.servers) ? r.json.servers.length : 0 };
    save();
    log(`فهرست لیون گرفته شد (${st().hive.count} پل، ویرایش ${st().hive.revision}).`);
    return rec;
}

/** The last «لیون» list (from disk), or null. */
const savedHive = () => store.readJson('hive.json', null);

/**
 * «اختصاصی»'s bridge (A6, m20.m7220d — the order from the smali; JADX shows it inverted): POST
 * device/exclusive-bridge {}, and only on a 404 the older device/argo-bridge {}, with Bearer →
 * {exclusiveBridge | argoBridge, revision > 0}. Checked (exclusive.decodeBlock) before it is kept in
 * exclusive.json; ix0.m6041g: a kept panel block with a NEWER revision is not replaced.
 */
async function fetchExclusiveBridge() {
    let r = await authed('device/exclusive-bridge', { json: {} });
    if (r.code === 404) r = await authed('device/argo-bridge', { json: {} });
    if (r.code === 403 || r.code === 404) throw new ApiError('exclusive-off', 'سرور مامی برای این دستگاه پل اختصاصی نداد', { status: r.code });
    if (r.code < 200 || r.code >= 300) throw httpError('پل اختصاصی', r);
    const j = r.json && typeof r.json === 'object' && !Array.isArray(r.json) ? r.json : {};
    const block = typeof j.exclusiveBridge === 'string' && j.exclusiveBridge ? j.exclusiveBridge : (typeof j.argoBridge === 'string' ? j.argoBridge : '');
    const revision = Number(j.revision);
    if (!block || !Number.isSafeInteger(revision) || revision <= 0) throw new ApiError('exclusive-shape', 'پاسخ پل اختصاصی قالب درستی نداشت');
    require('./exclusive').decodeBlock(block);
    const cur = store.readJson('exclusive.json', null);
    if (cur && cur.source === 'panel' && cur.revision > revision) return cur;
    const rec = { block, source: 'panel', revision, at: Date.now() };
    store.writeJson('exclusive.json', rec);
    log(`پل اختصاصی گرفته شد (ویرایش ${revision}).`);
    return rec;
}

/** The kept «اختصاصی» bridge ({block, source:'panel'|'manual', revision, at}), or null. */
const savedExclusive = () => store.readJson('exclusive.json', null);

/**
 * «اختصاصی»'s remote template (A5-b, ix0.java:232): GET https://<host>/runtime-assets/v1/exclusive/data5.br
 * (≤ 256 KiB, 2xx only), checked before it is kept in exclusive-remote.json {text, at}.
 */
async function fetchExclusiveTemplate() {
    const r = await call('/runtime-assets/v1/exclusive/data5.br', { method: 'GET', accept: '*/*', timeoutMs: 25000 });
    if (r.code < 200 || r.code >= 300) throw httpError('الگوی پل اختصاصی', r);
    if (r.body.length > 262144) throw new ApiError('too-large', 'الگوی پل اختصاصی بیش از اندازه بزرگ بود');
    const text = r.body.toString('latin1').trim();
    require('./exclusive').decodeTemplate(text);
    const rec = { text, at: Date.now() };
    store.writeJson('exclusive-remote.json', rec);
    return rec;
}
const savedExclusiveTemplate = () => store.readJson('exclusive-remote.json', null);

/**
 * m20.m7235t: tell the control host which route (profile + place) this device takes —
 * POST device/route {"profile","locationId","selection":"user"|"automatic"} with Bearer. The original
 * throws the answer away; only a refused call is an error here.
 */
async function route({ profile, locationId, user = true }) {
    if (typeof locationId !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/.test(locationId)) throw new ApiError('bad-location', 'شناسهٔ مکان نامعتبر است');
    if (typeof profile !== 'string' || !/^[A-Z][A-Z0-9]{1,7}$/.test(profile)) throw new ApiError('bad-profile', 'پروفایل نامعتبر است');
    const r = await authed('device/route', { json: { profile, locationId, selection: user ? 'user' : 'automatic' } });
    if (r.code < 200 || r.code >= 300) throw httpError('انتخاب مکان', r);
    log(`انتخاب مکان به سرور مامی گفته شد (${locationId}، ${profile}).`);
    return true;
}

/** Generic Bearer call for the other methods (argo-bridge, hive…): refreshes/registers as needed, once. */
async function authed(p, opts = {}) {
    let s = await ensureSession();
    let r = await call(p, Object.assign({}, opts, { bearer: s.accessToken }));
    if (r.code === 401) { s = await ensureSession({ force: true }); r = await call(p, Object.assign({}, opts, { bearer: s.accessToken })); }
    return r;
}

function summary() {
    const s = st();
    const sess = s.session;
    return {
        host: s.host || null, hostSource: s.hostSource || null, hostAt: s.hostAt || 0, hostError: s.hostError || '',
        registered: !!sess, registeredAt: s.registeredAt || 0, accessExpiresAt: sess ? sess.accessExpiresAt : 0,
        clockOffsetSec: clockOffset(), catalog: s.catalog || null, hive: s.hive || null,
    };
}

/** Forget the session (and, with `device`, the device itself). */
function forget({ device = false } = {}) {
    const s = st();
    delete s.session; delete s.registeredAt; delete s.catalog; delete s.hive;
    save();
    try { fs.unlinkSync(store.file('catalog.json')); } catch (e) { /* none */ }
    try { fs.unlinkSync(store.file('hive.json')); } catch (e) { /* none */ }
    // The bridge was made for this device's session; the template is the same for everyone and stays.
    try { fs.unlinkSync(store.file('exclusive.json')); } catch (e) { /* none */ }
    if (device) identity.forget();
}

module.exports = {
    BOOT, CLIENT_KEY, APP, PAYLOAD_VERSIONS, ApiError,
    setLogger, discoverHost, ensureHost, hostOrder, call, authed, clientInfo, parseTokens,
    register, ensureSession, fetchCatalog, savedCatalog, fetchHive, savedHive, route,
    fetchExclusiveBridge, savedExclusive, fetchExclusiveTemplate, savedExclusiveTemplate,
    summary, forget, nowSec, noteClock, _reset, _state: st,
};
