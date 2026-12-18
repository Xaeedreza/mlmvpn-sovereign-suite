// --- «مامی»: the live connection — six methods behind one session ------------------------------------
//
// The original app (tk0.java) has six methods: auto, service:exclusive, service:meteor, service:hive,
// service:smart, service:tor. On Windows:
//   خودکار  (auto)       the sealed catalog (api.js → catalog.js), its servers measured here (Scout: the
//                         real delay through a private Xray, xray-tester.js), the best one on the app's
//                         one Xray (xray-config.js) — the way «آرگو» connects
//   اختصاصی (exclusive)  ArgoVPN's own protocol (argo-manager.authenticate) with the bridge the control
//                         host makes for this device and its remote template (exclusive.js), on the app's Xray
//   سان     (meteor)     the app's own Geph («گف»)
//   لیون    (hive)       bridges other devices tested (POST device/hive, plain JSON), measured here and
//                         ranked as the original ranks them (catalog.hiveRank), on the app's Xray
//   هوشمند  (smart)      the app's own Lantern («لنترن»)
//   تایگر   (tor)        the app's own Tor
// On screen a method never names the engine under it, and «تور» is called «تایگر» (Ehsan, 2026-11-07).
// A method with `ready:false` is shown but refuses to connect until its part is built.
//
// How an engine is started, how the Windows proxy / full tunnel are switched, how data is proved to pass:
// all of that is handed in by server.js (deps), exactly as for «آرگو». Nothing here touches the tunnel,
// DNS or the proxy itself.

'use strict';

const api = require('./api');
const catalog = require('./catalog');
const xc = require('./xray-config');
const store = require('./store');
const exclusive = require('./exclusive');

const METHODS = [
    { key: 'auto', id: 'auto', name: 'خودکار', kind: 'xray', ready: true, about: 'بهترین سرور فهرست رمزشدهٔ مامی، با سنجش واقعی تأخیر' },
    { key: 'exclusive', id: 'service:exclusive', name: 'اختصاصی', kind: 'xray', ready: true, about: 'پلی که سرور مامی برای همین دستگاه می‌سازد' },
    { key: 'meteor', id: 'service:meteor', name: 'سان', kind: 'front', engine: 'geph', ready: true, about: 'شبکهٔ جهانی با مسیرهای پنهان' },
    { key: 'hive', id: 'service:hive', name: 'لیون', kind: 'xray', ready: true, about: 'پل‌هایی که دستگاه‌های دیگر آزموده‌اند' },
    { key: 'smart', id: 'service:smart', name: 'هوشمند', kind: 'front', engine: 'lantern', ready: true, about: 'خودش بهترین راه را پیدا می‌کند' },
    { key: 'tor', id: 'service:tor', name: 'تایگر', kind: 'front', engine: 'tor', ready: true, about: 'ناشناس و چندلایه، با پل‌های خودش' },
];
const METHOD = Object.fromEntries(METHODS.map((m) => [m.key, m]));

const STEP_WORDS = {
    session: 'بررسی نشست این دستگاه با سرور مامی…',
    catalog: 'گرفتن فهرست سرورها (رمزشده و امضاشده)…',
    hive: 'گرفتن فهرست پل‌های لیون…',
    bridge: 'گرفتن پل اختصاصی این دستگاه…',
    auth: 'احراز هویت با پل اختصاصی…',
    scout: 'سنجش سرورها برای انتخاب بهترین…',
    engine: 'راه‌اندازی موتور…',
    verify: 'آزمون عبور داده (یک درخواست واقعی HTTPS)…',
    route: 'روشن کردن مسیر انتخاب‌شده…',
};

const SCOUT_PORT = 27600;               // xray-tester finds free ports upward from here (its own: 21300…, measureUris: 26000…)
const SCOUT_MAX = 24;                   // a catalog of version 3+ holds at most 16 servers
const SCOUT_TTL_MS = 10 * 60 * 1000;    // a measurement this young is used as it is
const SCOUT_BUDGET_MS = 30000;
const CATALOG_MARGIN_SEC = 300;         // a saved catalog this close to its expiry is fetched again
const TRIES = 3;                        // servers tried, best first, before the connect gives up
const TICK_MS = 60 * 1000;              // the health check while connected
const FAILOVER_MISSES = 3;              // «خودکار» moves to the next server after this many silent checks
const HIVE_TTL_MS = 60 * 60 * 1000;     // bb1.m3360q(3600000): a «لیون» list is used for an hour
const HIVE_PROBE = 'https://cp.cloudflare.com/generate_204';   // hb1: what «لیون» measures its bridges with
const TEMPLATE_FRESH_MS = 6 * 3600 * 1000;      // ix0: «اختصاصی»'s remote template kept 6 h…
const TEMPLATE_MAX_MS = 7 * 24 * 3600 * 1000;   // …and still used up to 7 days when a new one cannot be had
const KEEPALIVE_TICKS = 10;                     // «اختصاصی»: tell the bridge the session lives every 10 checks

const codeErr = (code, message) => Object.assign(new Error(message), { code });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const exitOf = (tr) => ({ loc: (tr && tr.loc) || '??', ip: (tr && tr.ip) || '', ms: (tr && tr.rttMs) || 0 });
const placeLabel = (s) => { const p = catalog.placeOf(s); return p.city ? `${p.country} · ${p.city}` : p.country; };
const byDelay = (s, ms) => (ms > 0 ? ms : Number.MAX_SAFE_INTEGER);

/**
 * The real delay of each outbound (ms, or -1), all measured behind one private Xray. `list` is
 * [{ id, outbound }]; the answer a Map id → { ms, reason }. Within `timeoutMs` overall; `probeUrl` replaces
 * the tester's default target.
 */
async function defaultMeasure(list, { timeoutMs = SCOUT_BUDGET_MS, probeUrl = '' } = {}) {
    const tester = require('../xray-tester');
    const out = new Map();
    let stop = false;
    const run = tester.testNodes({
        nodes: list.map((x) => ({ id: x.id, outbound: x.outbound })),
        testType: 'delay',
        settings: Object.assign({ concurrency: Math.max(1, Math.min(8, list.length)) }, probeUrl ? { pingUrl: probeUrl } : {}),
        basePort: SCOUT_PORT,
        isAborted: () => stop,
        onResult: (r) => { out.set(r.id, { ms: r.val > 0 ? r.val : -1, reason: r.reason || '' }); },
    }).catch(() => {});
    let timer = null;
    await Promise.race([run, new Promise((r) => { timer = setTimeout(r, timeoutMs); })]);
    clearTimeout(timer);
    stop = true;
    return out;
}

const DEFAULT_PREFS = { method: 'auto', mode: 'proxy', location: '' };

class MamiSession {
    constructor(deps = {}) {
        this.d = Object.assign({
            startV2ray: async () => {}, stopV2ray: async () => {}, setMode: async () => {}, clearMode: async () => {},
            traceSocks: async () => ({ ok: false }), running: () => false, liveUri: () => null, socksPort: () => 0,
            measure: defaultMeasure, emit: () => {}, api,
            // «اختصاصی» speaks ArgoVPN's own authenticator (identical crypto, B §5.3).
            argoAuth: (o) => require('../argo-manager').authenticate(o),
            argoSession: (kind, s, port) => require('../argo-manager').sessionRequest(kind, s, port, 8000),
        }, deps);
        this.front = Object.assign({
            start: async () => {}, stop: async () => {}, route: async () => {},
            running: () => false, trace: async () => ({ ok: false }),
        }, deps.front || {});
        this.api = this.d.api;
        this.s = { phase: 'off', method: null, step: '', mode: 'proxy', server: null, exit: null, error: null, startedAt: 0, connectedAt: 0, attempt: 0, last: null };
        this.live = null;            // { kind:'xray', server, uri } | { kind:'front', engine }
        this.logs = [];
        this.timer = null;
        this.cancelled = false;
        this.delays = new Map();     // server id → { ms, at, reason }
        this.cat = null;             // { key, parsed }
        this.hiveCat = null;         // { key, parsed }
        this.scoutJob = null;
        this.failingOver = false;
        try { this.api.setLogger((m) => this.log(m)); } catch (e) { /* a test double */ }
    }

    // ── what the window reads ──────────────────────────────────────────────────────────────────────

    log(msg) {
        const line = `[${new Date().toLocaleTimeString('fa-IR')}] ${msg}`;
        this.logs.unshift(line);
        if (this.logs.length > 300) this.logs.length = 300;
        try { this.d.emit({ type: 'log', log: line }); } catch (e) { /* no window */ }
    }

    emitStatus() { try { this.d.emit({ type: 'status', session: this.status() }); } catch (e) { /* no window */ } }

    status() {
        const live = this.live;
        if ((this.s.phase === 'on' || this.s.phase === 'lost') && live) {
            // Another engine took Xray over, or the front engine was stopped from its own window.
            const gone = live.kind === 'xray' ? (!this.d.running() || this.d.liveUri() !== live.uri) : !this.front.running(live.engine);
            if (gone) {
                const why = live.kind === 'xray' && this.d.running() ? 'replaced' : 'stopped';
                this.stopTimer();
                this.live = null;
                Object.assign(this.s, { phase: 'off', step: '', exit: null, last: { why, at: Date.now() } });
                this.log(why === 'replaced' ? 'اتصال دیگری موتور Xray را برداشت؛ مامی قطع شد.' : 'موتور مامی خاموش شد.');
            }
        }
        const s = Object.assign({}, this.s);
        s.stepWord = STEP_WORDS[s.step] || '';
        s.methodName = (METHOD[s.method] || {}).name || '';
        return s;
    }

    prefs() { return Object.assign({}, DEFAULT_PREFS, store.readJson('prefs.json', {}) || {}); }

    setPrefs(p = {}) {
        const cur = this.prefs();
        if (p.method != null && METHOD[p.method]) cur.method = p.method;
        if (p.mode != null) cur.mode = p.mode === 'tunnel' ? 'tunnel' : 'proxy';
        if (p.location != null) cur.location = /^[A-Za-z0-9_-]{0,64}$/.test(String(p.location)) ? String(p.location) : '';
        try { store.writeJson('prefs.json', cur); } catch (e) { /* kept for this run */ }
        return cur;
    }

    /** What the session itself keeps next to the user's choices (the confirmed route). */
    savePrefs(change) {
        const cur = Object.assign(this.prefs(), change);
        try { store.writeJson('prefs.json', cur); } catch (e) { /* kept for this run */ }
        return cur;
    }

    /** The catalog's servers as the window lists them (no network). */
    servers() {
        const parsed = this.parsedSaved();
        if (!parsed) return [];
        return parsed.servers.map((s) => {
            const d = this.delays.get(s.id);
            const p = catalog.placeOf(s);
            const why = xc.unsupportedReason(s);
            return {
                id: s.id, cc: s.countryCode, country: p.country, city: p.city, locationId: s.locationId,
                protocol: s.protocol, profile: s.profile, sort: s.sort,
                supported: !why, why, ms: d ? d.ms : 0, at: d ? d.at : 0,
            };
        }).sort((a, b) => (a.sort - b.sort) || a.country.localeCompare(b.country) || a.id.localeCompare(b.id));
    }

    /**
     * Every place the catalog names (for the location choice) — with how many of its servers the current
     * catalog carries. From payload version 3 `locations` may list up to 200 places while `servers` holds
     * at most 16 (p00.java:578-615): a place with none in this catalog is still one the user can choose.
     */
    locations() {
        const parsed = this.parsedSaved();
        if (!parsed) return [];
        const count = new Map();
        for (const s of parsed.servers) count.set(s.locationId, (count.get(s.locationId) || 0) + 1);
        // Version 1/2 catalogs carry no `locations`: their servers name the places.
        const fromList = parsed.locations.length ? parsed.locations : parsed.servers.map((s) => ({ id: s.locationId, countryCode: s.countryCode, country: s.country, city: s.city, sort: s.sort, names: s.names }));
        const seen = new Set();
        return fromList.filter((l) => !seen.has(l.id) && seen.add(l.id)).map((l) => {
            const p = catalog.placeOf(l);
            return { id: l.id, cc: l.countryCode, country: p.country, city: p.city, sort: l.sort == null ? 1000 : l.sort, servers: count.get(l.id) || 0 };
        }).sort((a, b) => (a.sort - b.sort) || a.country.localeCompare(b.country));
    }

    catalogInfo() {
        const c = this.api.summary().catalog;
        const parsed = this.parsedSaved();
        return c ? Object.assign({}, c, {
            version: parsed ? parsed.version : 0,
            servers: parsed ? parsed.servers.length : 0,
            skipped: parsed ? parsed.skipped.length : 0,
            fresh: !!c.expiresAt && c.expiresAt > this.api.nowSec(),
        }) : null;
    }

    hiveInfo() {
        const h = this.api.summary().hive;
        const parsed = this.parsedHive();
        return h ? Object.assign({}, h, { servers: parsed ? parsed.servers.length : 0, skipped: parsed ? parsed.skipped.length : 0, fresh: Date.now() - (h.fetchedAt || 0) < HIVE_TTL_MS }) : null;
    }

    overview() {
        return {
            session: this.status(),
            methods: METHODS.map((m) => ({ key: m.key, name: m.name, kind: m.kind, ready: m.ready, about: m.about })),
            control: this.api.summary(),
            catalog: this.catalogInfo(),
            hive: this.hiveInfo(),
            servers: this.servers(),
            locations: this.locations(),
            prefs: this.prefs(),
            scouting: !!this.scoutJob,
        };
    }

    // ── the catalog ────────────────────────────────────────────────────────────────────────────────

    /** The saved catalog, parsed once per file. */
    parsedSaved() {
        let rec = null;
        try { rec = this.api.savedCatalog(); } catch (e) { rec = null; }
        if (!rec || !rec.payload) return null;
        const key = `${rec.fetchedAt}:${rec.revision}`;
        if (this.cat && this.cat.key === key) return this.cat.parsed;
        try {
            const parsed = catalog.parseCatalog(rec.payload);
            this.cat = { key, parsed };
            if (parsed.skipped.length) this.log(`${parsed.skipped.length} سرور فهرست کنار گذاشته شد: ${parsed.skipped.slice(0, 5).map((x) => `${x.id} (${x.why})`).join('، ')}`);
            return parsed;
        } catch (e) {
            this.log(`فهرست ذخیره‌شده خوانده نشد: ${e.why || e.message}`);
            return null;
        }
    }

    /** A catalog to connect with: the saved one while it is valid, else a new one (the old one when that fails). */
    async catalogNow({ fresh = false } = {}) {
        let rec = null;
        try { rec = this.api.savedCatalog(); } catch (e) { rec = null; }
        const valid = rec && rec.payload && rec.expiresAt > this.api.nowSec() + CATALOG_MARGIN_SEC;
        if (fresh || !valid) {
            try {
                await this.api.fetchCatalog();
            } catch (e) {
                if (!(rec && rec.payload)) throw e;
                this.log(`فهرست تازه گرفته نشد (${e.message}) — همان فهرست ذخیره‌شده به کار می‌رود.`);
            }
        }
        const parsed = this.parsedSaved();
        if (!parsed) throw codeErr('NO_CATALOG', 'فهرست سرورهای مامی خوانده نشد');
        return parsed;
    }

    async refreshCatalog() {
        if (this.s.phase === 'connecting') throw codeErr('BUSY', 'اتصال در حال برقراری است');
        await this.api.ensureSession();
        await this.catalogNow({ fresh: true });
        return this.overview();
    }

    // ── «لیون»'s list ──────────────────────────────────────────────────────────────────────────────

    parsedHive() {
        let rec = null;
        try { rec = this.api.savedHive ? this.api.savedHive() : null; } catch (e) { rec = null; }
        if (!rec || !rec.payload) return null;
        const key = String(rec.fetchedAt);
        if (this.hiveCat && this.hiveCat.key === key) return this.hiveCat.parsed;
        try {
            const parsed = catalog.parseHive(rec.payload);
            this.hiveCat = { key, parsed };
            if (parsed.skipped.length) this.log(`${parsed.skipped.length} پل لیون کنار گذاشته شد: ${parsed.skipped.slice(0, 5).map((x) => `${x.id} (${x.why})`).join('، ')}`);
            return parsed;
        } catch (e) {
            this.log(`فهرست لیون خوانده نشد: ${e.why || e.message}`);
            return null;
        }
    }

    /** The «لیون» list to connect with: the saved one for an hour, else a new one (the old one when that fails). */
    async hiveNow({ fresh = false } = {}) {
        let rec = null;
        try { rec = this.api.savedHive(); } catch (e) { rec = null; }
        const valid = rec && rec.payload && Date.now() - (rec.fetchedAt || 0) < HIVE_TTL_MS;
        if (fresh || !valid) {
            try {
                await this.api.fetchHive({ purpose: 'connect' });
            } catch (e) {
                if (!(rec && rec.payload) || e.code === 'hive-off') throw e;
                this.log(`فهرست تازهٔ لیون گرفته نشد (${e.message}) — همان فهرست ذخیره‌شده به کار می‌رود.`);
            }
        }
        const parsed = this.parsedHive();
        if (!parsed) throw codeErr('HIVE_NO_SERVERS', 'فهرست پل‌های لیون خوانده نشد');
        return parsed;
    }

    async refreshHive() {
        if (this.s.phase === 'connecting') throw codeErr('BUSY', 'اتصال در حال برقراری است');
        await this.api.ensureSession();
        await this.hiveNow({ fresh: true });
        return this.overview();
    }

    // ── Scout: which server answers best here ──────────────────────────────────────────────────────

    /**
     * Rank `list` by the real delay (measuring what is older than SCOUT_TTL_MS): [{ server, ms }], best first.
     * `rank(server, ms)` orders them (the delay itself by default; «لیون» adds the server side's record).
     */
    async scout(list, { force = false, rank = byDelay, probeUrl = '' } = {}) {
        const now = Date.now();
        const need = list.filter((s) => {
            const d = this.delays.get(s.id);
            return force || !d || now - d.at > SCOUT_TTL_MS;
        }).slice(0, SCOUT_MAX);
        if (need.length) {
            const items = [];
            for (const s of need) {
                try { items.push({ id: s.id, outbound: xc.outboundFor(s, { tag: 'mami-scout' }) }); }
                catch (e) { this.delays.set(s.id, { ms: -1, at: now, reason: e.message }); }
            }
            this.log(`سنجش ${items.length} سرور…`);
            let res = new Map();
            try { res = await this.d.measure(items, { timeoutMs: SCOUT_BUDGET_MS, probeUrl }); }
            catch (e) { this.log(`سنجش انجام نشد: ${e.message}`); }
            let ok = 0;
            for (const it of items) {
                const r = res.get(it.id);
                const ms = r && r.ms > 0 ? r.ms : -1;
                if (ms > 0) ok++;
                this.delays.set(it.id, { ms, at: Date.now(), reason: r ? r.reason || '' : 'timeout' });
            }
            this.log(`${ok} سرور از ${items.length} جواب داد.`);
        }
        return list.map((s) => ({ server: s, ms: (this.delays.get(s.id) || {}).ms || -1 }))
            .map((x) => Object.assign(x, { score: rank(x.server, x.ms) }))
            .sort((a, b) => a.score - b.score);
    }

    /** «سنجش همه» from the window: every server the app can run. */
    measureAll() {
        if (this.scoutJob) return this.scoutJob;
        const parsed = this.parsedSaved();
        if (!parsed) throw codeErr('NO_CATALOG', 'هنوز فهرستی نیست — اول «به‌روزرسانی فهرست» را بزنید');
        const list = parsed.servers.filter((s) => !xc.unsupportedReason(s));
        this.scoutJob = this.scout(list, { force: true }).finally(() => { this.scoutJob = null; this.emitStatus(); });
        return this.scoutJob;
    }

    // ── connect / disconnect ───────────────────────────────────────────────────────────────────────

    check() { if (this.cancelled) throw codeErr('CANCELLED', 'لغو شد'); }

    async connect({ method = 'auto', mode = 'proxy', serverId = '', location = '', exclude = [] } = {}) {
        const m = METHOD[method];
        if (!m) throw codeErr('BAD_METHOD', 'روش ناشناخته');
        if (!m.ready) throw codeErr('NOT_READY', `روش «${m.name}» هنوز در این نسخه آماده نیست`);
        if (this.s.phase === 'connecting') throw codeErr('BUSY', 'اتصال دیگری در حال برقراری است');
        if (this.s.phase === 'on' || this.s.phase === 'lost') await this.disconnect('switch');
        this.cancelled = false;
        this.routeCtx = null;   // set by «خودکار» only: the other methods never touch the device's route
        Object.assign(this.s, {
            phase: 'connecting', method: m.key, step: m.kind === 'xray' ? 'session' : 'engine', mode: mode === 'tunnel' ? 'tunnel' : 'proxy',
            server: null, error: null, exit: null, startedAt: Date.now(), attempt: 0,
        });
        this.setPrefs({ method: m.key, mode: this.s.mode, location: location || '' });
        this.log(`اتصال با روش «${m.name}» (${this.s.mode === 'tunnel' ? 'تونل کامل' : 'پراکسی سیستم'})…`);
        this.emitStatus();
        try {
            if (m.kind === 'front') await this.connectFront(m);
            else if (m.key === 'hive') await this.connectHive({ exclude });
            else if (m.key === 'exclusive') await this.connectExclusive();
            else await this.connectCatalog({ serverId, location, exclude });
            return this.status();
        } catch (e) {
            const cancelled = this.cancelled || e.code === 'CANCELLED';
            this.live = null;
            Object.assign(this.s, { phase: 'off', step: '', error: cancelled ? null : e.message });
            if (!cancelled) this.log(`وصل نشد: ${e.message}`);
            this.emitStatus();
            if (cancelled) return this.status();
            throw e;
        }
    }

    async connectCatalog({ serverId, location, exclude }) {
        this.s.step = 'session';
        this.emitStatus();
        await this.api.ensureSession();
        this.check();
        this.s.step = 'catalog';
        this.emitStatus();
        const parsed = await this.catalogNow();
        this.check();
        let list = parsed.servers.filter((s) => !xc.unsupportedReason(s));
        if (!list.length) throw codeErr('NO_SERVERS', 'فهرست مامی هیچ سروری نداشت که این برنامه بتواند اجرا کند');
        // A place is the EXIT, not a server (D: aw.m3196i, v10.m9957b): the catalog's servers are the way in
        // for each profile, and the chosen place is told to the control host (device/route) right before the
        // engine starts. A place the catalog does not name has no effect — the server's own place stays.
        let place = null;
        if (location) {
            const l = parsed.locations.find((x) => x.id === location);
            if (l) { const p = catalog.placeOf(l); place = { id: l.id, cc: l.countryCode, country: p.country, city: p.city }; }
            else this.log('مکان انتخاب‌شده در فهرست فعلی نیست؛ مکانِ خود سرور به کار می‌رود.');
        }
        this.routeCtx = { place };
        let tries;
        if (serverId) {
            const one = list.find((s) => s.id === serverId);
            if (!one) throw codeErr('NO_SERVER', 'این سرور در فهرست فعلی مامی نیست');
            tries = [one];
        } else {
            const skip = new Set(exclude || []);
            if (skip.size && list.some((s) => !skip.has(s.id))) list = list.filter((s) => !skip.has(s.id));
            this.s.step = 'scout';
            this.emitStatus();
            const ranked = await this.scout(list);
            this.check();
            tries = ranked.filter((r) => r.ms > 0).slice(0, TRIES).map((r) => r.server);
            if (!tries.length) throw codeErr('NONE_ANSWERED', `هیچ‌کدام از ${list.length} سرور مامی در سنجش جواب نداد`);
        }
        return this.tryServers(tries);
    }

    /** «لیون»: the bridges list → measured (cp.cloudflare.com, as hb1 does) → ranked by hiveRank → the best three. */
    async connectHive({ exclude }) {
        this.s.step = 'session';
        this.emitStatus();
        await this.api.ensureSession();
        this.check();
        this.s.step = 'hive';
        this.emitStatus();
        const parsed = await this.hiveNow();
        this.check();
        let list = parsed.servers.filter((s) => !xc.unsupportedReason(s));
        if (!list.length) throw codeErr('HIVE_NO_SERVERS', 'لیون فعلاً پلی برای این دستگاه ندارد');
        const skip = new Set(exclude || []);
        if (skip.size && list.some((s) => !skip.has(s.id))) list = list.filter((s) => !skip.has(s.id));
        this.s.step = 'scout';
        this.emitStatus();
        const ranked = await this.scout(list, { rank: catalog.hiveRank, probeUrl: HIVE_PROBE });
        this.check();
        const tries = ranked.filter((r) => r.ms > 0).slice(0, TRIES).map((r) => r.server);
        if (!tries.length) throw codeErr('HIVE_UNREACHABLE', `هیچ‌کدام از ${list.length} پل لیون جواب نداد`);
        return this.tryServers(tries);
    }

    /**
     * «اختصاصی» (B §5.2): the bridge (kept, else asked for; a kept one that no longer checks out is asked
     * for again) → the remote template (6 h; up to 7 days when a new one cannot be had) → the endpoint →
     * ArgoVPN's authenticator (a token is required) → one VMess server through tryServers.
     */
    async connectExclusive() {
        this.s.step = 'session';
        this.emitStatus();
        await this.api.ensureSession();
        this.check();
        this.s.step = 'bridge';
        this.emitStatus();
        let rec = this.api.savedExclusive();
        let bridge = null;
        if (rec && rec.block) {
            try { bridge = exclusive.decodeBlock(rec.block); }
            catch (e) { this.log(`پل ذخیره‌شده دیگر معتبر نیست (${e.message}) — پل تازه خواسته می‌شود.`); bridge = null; }
        }
        if (!bridge) {
            rec = await this.api.fetchExclusiveBridge();
            bridge = exclusive.decodeBlock(rec.block);
        }
        this.check();
        let tpl = this.api.savedExclusiveTemplate();
        const age = tpl ? Date.now() - (tpl.at || 0) : Infinity;
        if (!tpl || age > TEMPLATE_FRESH_MS) {
            try { tpl = await this.api.fetchExclusiveTemplate(); }
            catch (e) {
                if (!tpl || age > TEMPLATE_MAX_MS) throw e;
                this.log(`الگوی تازهٔ پل گرفته نشد (${e.message}) — الگوی ذخیره‌شده به کار می‌رود.`);
            }
        }
        const template = exclusive.decodeTemplate(tpl.text);
        const ep = exclusive.endpointFor(bridge, template);
        this.check();
        this.s.server = { id: 'exclusive', cc: '', country: 'پل اختصاصی', city: '', protocol: ep.protocol === 'B' ? 'gRPC' : 'WebSocket', profile: 'EXC', ms: 0 };
        this.s.step = 'auth';
        this.emitStatus();
        this.log(`احراز هویت با پل اختصاصی (${ep.protocol === 'B' ? 'gRPC' : 'WebSocket'})…`);
        const a = await this.d.argoAuth({ host: ep.hostName, port: ep.port, protocol: ep.protocol });
        this.check();
        if (!a || !a.ok) throw codeErr('EXCLUSIVE_AUTH', `پل اختصاصی احراز هویت را نپذیرفت${a && a.error ? ': ' + a.error : ''}`);
        const info = exclusive.sessionInfo(a.info);
        const outbound = exclusive.outboundFor(ep, info, {});
        this.exclusiveLive = { host: ep.hostName, port: ep.port, uuid: info.uuid, token: info.token };
        const server = { id: 'exclusive', countryCode: '', country: 'پل اختصاصی', city: '', locationId: 'exclusive', protocol: 'vmess', profile: 'EXC', names: null, json: JSON.stringify(xc.configFor(outbound)) };
        return this.tryServers([server]);
    }

    /**
     * The chosen place, told to the control host for this server's profile (m20.m7235t) — only when it is
     * not the route already confirmed. Back on «any place» after a chosen one: the server's own place again,
     * as an "automatic" selection. Only for catalog servers («خودکار»); a refused route cancels the connect,
     * as in the original («Route selection failed»).
     */
    async applyRoute(s) {
        const ctx = this.routeCtx;
        if (!ctx || s.json) return;
        const confirmed = this.prefs().route || null;
        const same = (r) => confirmed && confirmed.profile === r.profile && confirmed.locationId === r.locationId;
        if (ctx.place) {
            const want = { profile: s.profile, locationId: ctx.place.id };
            if (same(want)) return;
            try { await this.api.route(Object.assign({ user: true }, want)); }
            catch (e) { throw codeErr('ROUTE_FAILED', `انتخاب مکان به سرور مامی گفته نشد (${e.message}) — اتصال لغو شد`); }
            this.savePrefs({ route: want });
        } else if (confirmed) {
            const back = { profile: s.profile, locationId: s.locationId };
            if (same(back)) return;
            try { await this.api.route(Object.assign({ user: false }, back)); this.savePrefs({ route: null }); }
            catch (e) { this.log(`برگشت به مکانِ خود سرور به سرور مامی گفته نشد (${e.message}).`); }
        }
    }

    /** The servers in order, each: engine → up to three real requests → the Windows path. The first that carries data stays. */
    async tryServers(tries) {
        let lastErr = null;
        for (const s of tries) {
            this.check();
            this.s.attempt++;
            const d = this.delays.get(s.id);
            const p = catalog.placeOf(s);
            const place = this.routeCtx && this.routeCtx.place && !s.json ? this.routeCtx.place : { cc: s.countryCode, country: p.country, city: p.city };
            this.s.server = { id: s.id, cc: place.cc, country: place.country, city: place.city, protocol: s.protocol, profile: s.profile, ms: d ? d.ms : 0 };
            let started = false;
            try {
                await this.applyRoute(s);
                this.check();
                this.s.step = 'engine';
                this.emitStatus();
                this.log(`راه‌اندازی موتور با سرور ${placeLabel(s)} (${s.profile})…`);
                const json = s.json || xc.configJson(s);
                started = true;
                await this.d.startV2ray(json);
                this.check();
                const uri = this.d.liveUri() || json;
                this.s.step = 'verify';
                this.emitStatus();
                const tr = await this.verify(() => this.d.traceSocks());
                if (!tr) throw new Error('موتور بالا آمد ولی داده‌ای از سرور رد نشد');
                this.s.step = 'route';
                this.emitStatus();
                await this.d.setMode(this.s.mode);
                this.check();
                this.live = { kind: 'xray', server: s, uri };
                this.connected(tr);
                return;
            } catch (e) {
                if (started) { try { await this.d.stopV2ray(); } catch (x) { /* already down */ } }
                if (this.cancelled || e.code === 'CANCELLED' || e.code === 'ROUTE_FAILED') throw e;
                lastErr = e;
                this.log(`سرور ${placeLabel(s)} وصل نشد: ${e.message}`);
                this.delays.set(s.id, { ms: -1, at: Date.now(), reason: 'connect' });
            }
        }
        throw lastErr || codeErr('FAILED', 'وصل نشد');
    }

    async connectFront(m) {
        let started = false;
        try {
            this.s.step = 'engine';
            this.emitStatus();
            started = true;
            await this.front.start(m.engine, (msg) => this.log(msg), m.name);
            this.check();
            this.s.step = 'verify';
            this.emitStatus();
            // The front engines prove their own data path before they say "connected"; a slow first
            // answer here (Tor's first circuit) is reported, not a reason to throw the engine away.
            const tr = await this.verify(() => this.front.trace(m.engine));
            if (!tr) this.log('اولین درخواست از داخل موتور دیر جواب داد؛ موتور روشن می‌ماند.');
            this.check();
            this.s.step = 'route';
            this.emitStatus();
            await this.front.route(m.engine, this.s.mode);
            this.check();
            this.live = { kind: 'front', engine: m.engine };
            this.connected(tr);
        } catch (e) {
            if (started) { try { await this.front.stop(m.engine); } catch (x) { /* already down */ } }
            throw e;
        }
    }

    /** Up to three real requests through the path, a little apart; the first that passes, or null. */
    async verify(trace) {
        for (let i = 0; i < 3 && !this.cancelled; i++) {
            const tr = await trace().catch(() => null);
            if (tr && tr.ok) return tr;
            if (i < 2) await sleep(1200);
        }
        return null;
    }

    connected(tr) {
        Object.assign(this.s, { phase: 'on', step: '', connectedAt: Date.now(), exit: tr ? exitOf(tr) : null, error: null });
        this.log(tr ? `وصل شد — خروج از ${tr.loc || '??'} (${tr.ip || ''})، ${tr.rttMs || 0} میلی‌ثانیه.` : 'وصل شد.');
        this.startTimer();
        this.emitStatus();
    }

    startTimer() {
        this.stopTimer();
        this.misses = 0;
        this.ticks = 0;
        this.timer = setInterval(() => { this.tick().catch(() => {}); }, TICK_MS);
        if (this.timer.unref) this.timer.unref();
    }

    /** One health check while connected (every TICK_MS). Resolves with the failover's connect, if one began. */
    async tick() {
        const live = this.live;
        if (!live || this.s.phase === 'off' || this.s.phase === 'stopping') { this.stopTimer(); return null; }
        const tr = await (live.kind === 'xray' ? this.d.traceSocks() : this.front.trace(live.engine)).catch(() => null);
        if (this.live !== live) return null;
        this.ticks = (this.ticks || 0) + 1;
        // «اختصاصی»: the bridge's session would expire on the server without a keepalive (as Argo's does).
        if (live.server && live.server.id === 'exclusive' && this.exclusiveLive && this.ticks % KEEPALIVE_TICKS === 0) {
            const k = await Promise.resolve(this.d.argoSession('keepalive', this.exclusiveLive, this.d.socksPort())).catch(() => null);
            this.log(k && k.ok ? 'نشست با پل اختصاصی تمدید شد.' : `تمدید نشست پل جواب نداد (کد ${(k && k.code) || 0}).`);
        }
        if (tr && tr.ok) {
            this.misses = 0;
            if (this.s.phase === 'lost') { this.s.phase = 'on'; this.log('اتصال دوباره داده رد می‌کند.'); }
            this.s.exit = exitOf(tr);
            this.emitStatus();
            return null;
        }
        this.misses = (this.misses || 0) + 1;
        if (this.misses >= 2 && this.s.phase === 'on') { this.s.phase = 'lost'; this.log('دو آزمون پیاپی از داخل اتصال جواب نداد.'); this.emitStatus(); }
        // «خودکار» is the one method that owns a choice of server: it moves to the next one.
        if (this.misses >= FAILOVER_MISSES && live.kind === 'xray' && this.s.method === 'auto' && !this.failingOver) {
            this.failingOver = true;
            const from = live.server;
            this.log(`سرور ${placeLabel(from)} جواب نمی‌دهد — رفتن به سرور بعدی…`);
            return this.connect({ method: 'auto', mode: this.s.mode, location: this.prefs().location, exclude: [from.id] })
                .catch((e) => { this.log(`جابه‌جایی سرور نشد: ${e.message}`); return null; })
                .finally(() => { this.failingOver = false; });
        }
        return null;
    }

    stopTimer() { if (this.timer) { clearInterval(this.timer); this.timer = null; } }

    async disconnect(reason = 'user') {
        this.cancelled = true;
        const live = this.live;
        const was = this.s.phase;
        const m = METHOD[this.s.method];
        if (was !== 'off') this.s.phase = 'stopping';
        this.stopTimer();
        this.emitStatus();
        if (live && live.server && live.server.id === 'exclusive' && this.exclusiveLive) {
            // Tell the bridge the session is over while the tunnel still stands (the original does the same).
            await Promise.resolve(this.d.argoSession('disconnect', this.exclusiveLive, this.d.socksPort())).catch(() => null);
            this.exclusiveLive = null;
        }
        if (live && live.kind === 'front') {
            try { await this.front.stop(live.engine); } catch (e) { /* already down */ }
        } else if (was !== 'off' || live) {
            try { await this.d.clearMode(this.s.mode); } catch (e) { /* path already down */ }
            if (live && this.d.liveUri() === live.uri) { try { await this.d.stopV2ray(); } catch (e) { /* already down */ } }
        }
        // A front method cancelled while its engine was still starting: connectFront stops it as it
        // unwinds; this is for the case the start call itself is the one still running.
        if (!live && was === 'connecting' && m && m.kind === 'front') { try { await this.front.stop(m.engine); } catch (e) { /* not up */ } }
        this.live = null;
        Object.assign(this.s, { phase: 'off', step: '', exit: null, last: reason === 'switch' ? null : { why: reason, at: Date.now() } });
        if (reason !== 'switch') this.log('مامی قطع شد.');
        this.emitStatus();
        return this.status();
    }

    /** «فراموش کردن»: the session (and with `device`, this device's identity). Only while off. */
    forget({ device = false } = {}) {
        if (this.s.phase !== 'off') throw codeErr('BUSY', 'اول اتصال مامی را قطع کنید');
        this.api.forget({ device });
        this.delays.clear();
        this.cat = null;
        this.log(device ? 'هویت این دستگاه و نشست آن پاک شد؛ اتصال بعدی دستگاه را دوباره ثبت می‌کند.' : 'نشست و فهرست ذخیره‌شده پاک شد.');
        return this.overview();
    }
}

module.exports = {
    METHODS, STEP_WORDS, SCOUT_PORT, TRIES,
    create: (deps) => new MamiSession(deps),
    MamiSession, defaultMeasure,
};
