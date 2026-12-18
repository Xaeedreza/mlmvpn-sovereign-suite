// --- «آرگو VPN» — the list (argo-pool.js): bridges, falcons, public servers; sources; tests ---
//
// ONE list of every Argo address the app knows, three kinds:
//   پل      — a bridge block (signed by Argo) naming one of Argo's hidden Cloudflare domains;
//   فالکن   — a domain someone put on Cloudflare in front of an Argo origin (channels post them);
//   عمومی   — the official app's own public servers (its signed remote config, «Snowbase»).
// The list ships with the app (data/argo/argo-pool.json, harvested 2026-11-05 from two public
// Telegram channels' whole history + Argo's own config) and grows from «به‌روزرسانی»: the built-in
// sources and any Telegram channel or GitHub/URL source the user adds. A bridge or falcon a user
// pastes is kept as theirs.
//
// «سنجش» is the real thing, never a ping: the Argo Authenticator handshake against the address
// (proves it is a live Argo server reachable from THIS network) and then, for every one that
// answered, a real HTTPS request THROUGH it (VMess over Xray on private ports 24930–24941) — the
// country is where that request really came out, which is how the list is grouped by country. Each
// tested session is closed on the server with the app's own «disconnect».

'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const net = require('net');
const dns = require('dns');
const crypto = require('crypto');
const { execFile, spawn } = require('child_process');
const argo = require('./argo-manager');

const DIR = argo.DIR;
const BUNDLED = path.join(__dirname, 'data', 'argo', 'argo-pool.json');
const FILES = { pool: 'pool.json', results: 'results.json', sources: 'sources.json', prefs: 'prefs.json', remote: 'remote.json' };
const TEST_PORT0 = 24930;
const TEST_BATCH = 12;

// Public channels whose whole history carries Argo bridges or falcons (found 2026-11-05: the two big
// ones, the channels they point at, and TGStat's «پل/فالکن آرگو» listings), and a GitHub issue
// tracker where people paste bridge blocks.
const TG = (name) => ({ id: 'tg:' + name, type: 'telegram', value: name, label: `کانال تلگرام @${name}`, builtin: true });
const BUILTIN_SOURCES = [
    TG('argooo_vpn'), TG('ARGO_VPNN'), TG('falconchi'), TG('argo_falcon'), TG('falcon_argo'), TG('argovpn_falcon'),
    TG('argo_bridge'), TG('ArgoVPNs'), TG('vvpnfc'), TG('falconsazi'), TG('pol_argo'),
    { id: 'gh:bannedbook-ssvpn', type: 'url', value: 'https://github.com/bannedbook/ssvpn/issues', label: 'گیت‌هاب — ایشوهای bannedbook/ssvpn', builtin: true },
    { id: 'argo:config', type: 'snowcfg', label: 'فهرست رسمی سرورهای عمومی آرگو', builtin: true,
        value: ['https://s3.amazonaws.com/argovpn/browse/data6.br', 'https://raw.githubusercontent.com/legend-wizard/browse/refs/heads/main/data6.br', 'https://akeptumbesnow.com/repo6'] },
    { id: 'argo:falcon', type: 'falcon-servers', label: 'فهرست رسمی سرورهای فالکن (برای ساخت فالکن شخصی)', builtin: true,
        value: ['https://raw.githubusercontent.com/ArgoConfBot/ARG/master/lib.br'] },
];

// ── storage ──────────────────────────────────────────────────────────────────

function readJson(name, fallback) {
    try { return JSON.parse(fs.readFileSync(path.join(DIR, name), 'utf8')); } catch (e) { return fallback; }
}
function writeJson(name, data) {
    try {
        fs.mkdirSync(DIR, { recursive: true });
        const p = path.join(DIR, name);
        fs.writeFileSync(p + '.tmp', JSON.stringify(data));
        fs.renameSync(p + '.tmp', p);
    } catch (e) { /* disk full / locked — kept in memory */ }
}

const idOf = (kind, host, port) => `${kind[0]}:${host}${port && port !== 443 ? ':' + port : ''}`;

// A bundle row: [kind, host, port|0, protocol|0, source, seen (s), profile|0, exit country|0,
// verified on Iran's internet (s)|0, exit ip|0]. Bundled items keep `src: 'bundled'` for storage
// decisions and remember their real source in `from`.
function rowToItem(r) {
    const [k, host, port, protocol, src, seen, profile, cc0, v0, ip0] = r;
    const kind = k === 'b' ? 'bridge' : k === 'f' ? 'falcon' : 'public';
    return { id: idOf(kind, host, port), kind, host, port: port || 443, protocol: protocol === 'B' ? 'B' : 'A', src: 'bundled', from: src || '',
        seen: seen ? seen * 1000 : 0, profile: profile || undefined, cc0: cc0 || undefined, v0: v0 ? v0 * 1000 : undefined, ip0: ip0 || undefined };
}
function itemToRow(x) {
    return [x.kind[0], x.host, x.port === 443 ? 0 : x.port, x.protocol === 'B' ? 'B' : 0, x.from || x.src || '', Math.round((x.seen || 0) / 1000),
        x.profile || 0, x.cc0 || 0, x.v0 ? Math.round(x.v0 / 1000) : 0, x.ip0 || 0];
}

let items = null;      // id → { id, kind, host, port, protocol, src, seen, user?, profile? }
let results = null;    // id → { ok, ms, cc, exitIp, at, fails, error }
let sources = null;    // user sources + state of all sources: { list:[…], state:{ id: { at, found, error, on } } }
let prefs = null;      // { cleanIp }
let remote = null;     // { falconServers:[…], falconTemplate, at }
let bundleBuilt = 0;
let saveTimer = null;

/**
 * A newer bundle on disk (an update of the app, or a dev-sync) is folded in without a restart:
 * new addresses join, bundled ones take its countries and «تأییدشده» marks. Checked at most twice
 * a minute, on the window's reads.
 */
let bundleMtime = 0, bundleCheckedAt = 0;
function refreshBundle() {
    if (!items || Date.now() - bundleCheckedAt < 30000) return;
    bundleCheckedAt = Date.now();
    let st = null;
    try { st = fs.statSync(BUNDLED); } catch (e) { return; }
    if (st.mtimeMs <= bundleMtime) return;
    try {
        const b = JSON.parse(fs.readFileSync(BUNDLED, 'utf8'));
        bundleMtime = st.mtimeMs;
        for (const r of b.items || []) {
            const x = rowToItem(r);
            const had = items.get(x.id);
            if (!had) items.set(x.id, x);
            else if (had.src === 'bundled') Object.assign(had, { cc0: x.cc0, v0: x.v0, ip0: x.ip0, seen: Math.max(had.seen || 0, x.seen || 0) });
        }
        if (b.falconServers && b.falconServers.length && (!remote || !remote.falconServers || !remote.falconServers.length)) remote = Object.assign(remote || {}, { falconServers: b.falconServers, falconTemplate: b.falconTemplate || null });
        if (b.built) bundleBuilt = Math.max(bundleBuilt, Date.parse(b.built) || 0);
    } catch (e) { /* half-written file: next time */ }
}

function load() {
    if (items) return;
    items = new Map();
    try { bundleMtime = fs.statSync(BUNDLED).mtimeMs; bundleCheckedAt = Date.now(); } catch (e) { bundleMtime = 0; }
    try {
        const b = JSON.parse(fs.readFileSync(BUNDLED, 'utf8'));
        for (const r of b.items || []) { const x = rowToItem(r); items.set(x.id, x); }
        remote = { falconServers: b.falconServers || [], falconTemplate: b.falconTemplate || null, at: b.built ? Date.parse(b.built) : 0 };
        bundleBuilt = remote.at;
    } catch (e) { remote = { falconServers: [], falconTemplate: null, at: 0 }; }
    for (const x of readJson(FILES.pool, [])) if (x && x.id) items.set(x.id, Object.assign(items.get(x.id) || {}, x));
    results = readJson(FILES.results, {});
    sources = readJson(FILES.sources, { list: [], state: {} });
    if (!Array.isArray(sources.list)) sources.list = [];
    if (!sources.state) sources.state = {};
    prefs = Object.assign({ cleanIp: '' }, readJson(FILES.prefs, {}));
    const r = readJson(FILES.remote, null);
    if (r && r.at > ((remote && remote.at) || 0)) remote = r;
    // The bundle already holds the built-in channels' whole history: their first «به‌روزرسانی» only
    // walks back until it meets what it has, instead of re-reading years of posts.
    for (const s of BUILTIN_SOURCES) {
        if (!sources.state[s.id] && bundleBuilt) sources.state[s.id] = { at: bundleBuilt, found: 0, on: true };
    }
}

function saveSoon() {
    clearTimeout(saveTimer);
    saveTimer = setTimeout(saveNow, 1500);
    if (saveTimer.unref) saveTimer.unref();
}
function saveNow() {
    clearTimeout(saveTimer);
    if (!items) return;
    // Only what the bundle does not already carry goes to disk: user items and harvested ones.
    writeJson(FILES.pool, [...items.values()].filter((x) => x.src !== 'bundled'));
    writeJson(FILES.results, results);
    writeJson(FILES.sources, sources);
}

function addItem(kind, host, port, protocol, src, seen, extra) {
    host = String(host || '').toLowerCase().replace(/\.$/, '');
    if (!argo.looksLikeHost(host)) return false;
    port = parseInt(port, 10) || 443;
    const id = idOf(kind, host, port);
    const had = items.get(id);
    if (had) {
        if (seen && seen > (had.seen || 0)) had.seen = seen;
        if (extra && extra.user) had.user = true;
        return false;
    }
    items.set(id, Object.assign({ id, kind, host, port, protocol: protocol === 'B' ? 'B' : 'A', src, seen: seen || Date.now() }, extra || {}));
    return true;
}

/** Bridges and falcons out of any text (a pasted list, a channel post, a file from GitHub). */
function absorbText(text, src, seen, { looseFalcons = false, user = false } = {}) {
    let bridges = 0, falcons = 0, bad = 0;
    for (const blk of argo.extractBridgeBlocks(text)) {
        try {
            const b = argo.decodeBridgeBlock(blk);
            if (!b.sigOk) { bad++; continue; }
            if (addItem('bridge', b.host, b.port, b.protocol, src, seen, user ? { user: true } : null)) bridges++;
        } catch (e) { bad++; }
    }
    const scrubbed = String(text || '').replace(/-+\s*BEGIN ARGO VPN BRIDGE BLOCK[\s\S]*?END ARGO VPN BRIDGE BLOCK\s*-+/gi, '');
    for (const h of argo.extractFalconHosts(scrubbed, { loose: looseFalcons })) {
        if (addItem('falcon', h, 443, 'A', src, seen, user ? { user: true } : null)) falcons++;
    }
    return { bridges, falcons, bad };
}

// ── fetching (curl: the system proxy-less path, or through the running engine's SOCKS) ─────

// Telegram and GitHub are filtered on most Iranian lines, so a refresh goes through whatever the
// user has switched on: the app's own Xray (آرگو itself, V2Ray, Outline, FLUX …) by its SOCKS port,
// else the Windows proxy any other engine set (سایفون، تور، لنترن …), else straight (which is
// tunnelled too when a full tunnel is up). A path that fails falls back to the next one.
let routeOf = async () => null;      // → { kind: 'socks' | 'http', addr: 'host:port', label }
let route = null;                     // the one picked for the refresh running now

function curlOnce(url, via, timeoutMs) {
    return new Promise((resolve) => {
        const exe = fs.existsSync('C:\\Windows\\System32\\curl.exe') ? 'C:\\Windows\\System32\\curl.exe' : 'curl';
        const args = ['-s', '-L', '--compressed', '-m', String(Math.ceil(timeoutMs / 1000)), '-A', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36', '--max-filesize', '8000000', '-w', '\n%{http_code}'];
        if (via && via.kind === 'socks') args.push('--socks5-hostname', via.addr);
        else if (via && via.kind === 'http') args.push('-x', 'http://' + via.addr);
        else args.push('--noproxy', '*');
        args.push(url);
        execFile(exe, args, { windowsHide: true, timeout: timeoutMs + 5000, maxBuffer: 16 * 1024 * 1024, encoding: 'utf8' }, (err, out) => {
            const s = String(out || '');
            const i = s.lastIndexOf('\n');
            const code = parseInt(s.slice(i + 1), 10) || 0;
            resolve({ code, body: i >= 0 ? s.slice(0, i) : '' });
        });
    });
}

async function fetchText(url, { timeoutMs = 25000 } = {}) {
    const first = await curlOnce(url, route, timeoutMs);
    if (first.code) return first;
    // The tunnel's path did not even connect: try straight, once.
    return route ? curlOnce(url, null, timeoutMs) : first;
}

/** «127.0.0.1:1080» out of a Windows proxy string («host:port» or «http=…;https=…»). */
function proxyAddr(server) {
    const s = String(server || '').trim();
    if (!s) return '';
    if (!s.includes('=')) return s.replace(/^https?:\/\//i, '').split(';')[0];
    const parts = Object.fromEntries(s.split(';').map((p) => p.split('=').map((x) => x.trim())).filter((p) => p.length === 2));
    return (parts.https || parts.http || '').replace(/^https?:\/\//i, '');
}

const decodeHtml = (t) => t.replace(/<br\s*\/?>/gi, '\n').replace(/<[^>]+>/g, '')
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&nbsp;/g, ' ')
    .replace(/&#(\d+);/g, (m, n) => String.fromCharCode(+n)).replace(/&amp;/g, '&');

/** A public channel's posts through t.me/s, newest first: [{ id, at, text }] per page. */
async function telegramPage(channel, before) {
    const r = await fetchText(`https://t.me/s/${encodeURIComponent(channel)}${before ? `?before=${before}` : ''}`, { timeoutMs: 20000 });
    if (r.code !== 200 || !r.body) return { ok: false, code: r.code, posts: [] };
    const posts = [];
    const parts = r.body.split('tgme_widget_message_wrap').slice(1);
    for (const p of parts) {
        const id = +((/data-post="[^"/]+\/(\d+)"/.exec(p) || [])[1] || 0);
        const at = Date.parse((/<time[^>]*datetime="([^"]+)"/.exec(p) || [])[1] || '') || 0;
        const m = /<div class="tgme_widget_message_text[^"]*"[^>]*>([\s\S]*?)<\/div>/.exec(p);
        if (id) posts.push({ id, at, text: m ? decodeHtml(m[1]) : '' });
    }
    return { ok: true, posts };
}

/**
 * One page, patiently: t.me drops or times out requests now and then (more so after a few hundred
 * pages in a row), and giving up on the first miss cut a channel's history at random — a whole
 * channel lost on its first page, the biggest one stopped at page 227 of 300+.
 */
async function telegramPageRetry(channel, before, cancelled) {
    const waits = [0, 3000, 8000, 20000, 45000];
    let last = { ok: false, code: 0, posts: [] };
    for (const w of waits) {
        if (w) await new Promise((r) => setTimeout(r, w));
        if (cancelled()) break;
        last = await telegramPage(channel, before);
        if (last.ok) return last;
        if (last.code === 404) return last;   // no such channel: asking again changes nothing
    }
    return last;
}

async function harvestTelegram(src, { maxPages = 40, onPage = () => {}, cancelled = () => false } = {}) {
    let before = null, pages = 0, found = 0, dry = 0;
    const tally = { bridges: 0, falcons: 0 };
    while (pages < maxPages && !cancelled()) {
        const pg = await telegramPageRetry(src.value, before, cancelled);
        if (!pg.ok) {
            if (!pages) {
                throw new Error(pg.code ? `کانال جواب نداد (کد ${pg.code}) — نام کانال را بررسی کنید`
                    : route ? `تلگرام از راه «${route.label}» هم جواب نداد — اتصال همان موتور را بررسی کنید`
                        : 'تلگرام روی این اینترنت فیلتر است — اول یکی از موتورها (یا خود آرگو) را وصل کنید و دوباره «به‌روزرسانی» را بزنید');
            }
            break;
        }
        if (!pg.posts.length) break;
        let gotHere = 0;
        for (const post of pg.posts) {
            const t = post.text;
            if (!t) continue;
            const falconish = /فالکن|falcon/i.test(t);
            const r = absorbText(falconish ? t : t.replace(/^.*$/gm, (line) => (/BRIDGE BLOCK|^[A-Za-z0-9+/=]{20,}$/.test(line.trim()) ? line : '')), src.id, post.at || Date.now());
            gotHere += r.bridges + r.falcons;
            tally.bridges += r.bridges; tally.falcons += r.falcons;
        }
        found += gotHere;
        pages++;
        onPage(pages, found);
        // An update stops once it has walked well into what it already had.
        dry = gotHere ? 0 : dry + 1;
        if (dry >= 6 && sources.state[src.id] && sources.state[src.id].at) break;
        const min = Math.min(...pg.posts.map((x) => x.id));
        if (before !== null && min >= before) break;
        before = min;
        if (min <= 1) break;
        // A steady, gentle pace: t.me answers a slow reader longer than a fast one.
        await new Promise((r) => setTimeout(r, 600 + Math.floor(Math.random() * 600)));
    }
    return { found, pages, ...tally };
}

function githubRaw(u) {
    const m = /^https?:\/\/github\.com\/([^/]+)\/([^/]+)\/(?:blob|raw)\/(.+)$/i.exec(u);
    return m ? `https://raw.githubusercontent.com/${m[1]}/${m[2]}/${m[3]}` : u;
}

/** Every string inside a JSON document, one per line (GitHub's API and JSON lists keep blocks in strings). */
function jsonStrings(v, out = []) {
    if (typeof v === 'string') out.push(v);
    else if (Array.isArray(v)) v.forEach((x) => jsonStrings(x, out));
    else if (v && typeof v === 'object') Object.values(v).forEach((x) => jsonStrings(x, out));
    return out;
}

async function harvestUrl(src, { cancelled = () => false } = {}) {
    const tally = { bridges: 0, falcons: 0, found: 0 };
    let urls = [githubRaw(src.value)];
    const repo = /^https?:\/\/github\.com\/([^/]+)\/([^/#?]+)\/?$/i.exec(src.value);
    const issues = /^https?:\/\/github\.com\/([^/]+)\/([^/#?]+)\/(issues|discussions)/i.exec(src.value);
    if (issues) {
        // An issue tracker: every issue and every comment, through the API (unauthenticated, 60/h).
        const base = `https://api.github.com/repos/${issues[1]}/${issues[2]}`;
        urls = [];
        for (let p = 1; p <= 3; p++) urls.push(`${base}/issues?state=all&per_page=100&page=${p}`, `${base}/issues/comments?per_page=100&page=${p}`);
    } else if (repo) {
        // A whole repository: its top-level text files.
        const r = await fetchText(`https://api.github.com/repos/${repo[1]}/${repo[2].replace(/\.git$/, '')}/contents`);
        let list = [];
        try { list = JSON.parse(r.body); } catch (e) { list = []; }
        if (!Array.isArray(list)) throw new Error('مخزن گیت‌هاب خوانده نشد');
        urls = list.filter((f) => f.type === 'file' && f.download_url && f.size < 8e6 && !/\.(png|jpe?g|gif|webp|zip|apk|exe|pdf)$/i.test(f.name)).slice(0, 30).map((f) => f.download_url);
    }
    for (const u of urls) {
        if (cancelled()) break;
        const r = await fetchText(u);
        if (r.code !== 200 || !r.body) { if (urls.length === 1) throw new Error(`نشانی جواب نداد (کد ${r.code || 0})`); continue; }
        let text = r.body;
        if (/^\s*[[{]/.test(text)) {
            try { const j = JSON.parse(text); if (Array.isArray(j) && !j.length) continue; text = jsonStrings(j).join('\n'); } catch (e) { /* not JSON */ }
        }
        // A base64 bundle of lines (the common «sub» format) is opened first.
        const flat = text.replace(/\s+/g, '');
        if (/^[A-Za-z0-9+/=]{40,}$/.test(flat) && !/^eJ/.test(flat)) {
            try { const dec = Buffer.from(flat, 'base64').toString('utf8'); if (/[\n.]/.test(dec)) text += '\n' + dec; } catch (e) { /* plain text */ }
        }
        const got = absorbText(text, src.id, Date.now(), { looseFalcons: true });
        tally.bridges += got.bridges; tally.falcons += got.falcons; tally.found += got.bridges + got.falcons;
    }
    return tally;
}

async function harvestOfficial(src) {
    if (src.type === 'snowcfg') {
        for (const u of src.value) {
            const r = await fetchText(u);
            if (r.code !== 200) continue;
            try {
                const env = argo.decodeSnowcfg(r.body);
                if (!env.sigOk) continue;
                let found = 0;
                for (const s of argo.publicServersOf(env.params)) if (addItem('public', s.host, s.port, 'A', src.id, env.issued, { profile: s.profile })) found++;
                if (env.params.falcon_template) { try { remote.falconTemplate = JSON.parse(env.params.falcon_template); } catch (e) { /* keep the old */ } }
                remote.at = Date.now();
                writeJson(FILES.remote, remote);
                return { found, servers: argo.publicServersOf(env.params).length };
            } catch (e) { /* next mirror */ }
        }
        throw new Error('هیچ‌کدام از نشانی‌های فهرست رسمی جواب نداد');
    }
    if (src.type === 'falcon-servers') {
        for (const u of src.value) {
            const r = await fetchText(u);
            if (r.code !== 200) continue;
            try {
                const list = argo.decodeFalconServers(r.body);
                // Origins for building one's own falcon — not addresses to connect to: not «new items».
                if (list.length) { remote.falconServers = list; remote.at = Date.now(); writeJson(FILES.remote, remote); return { found: 0, servers: list.length }; }
            } catch (e) { /* next */ }
        }
        throw new Error('فهرست سرورهای فالکن گرفته نشد');
    }
    return { found: 0 };
}

// ── sources ──────────────────────────────────────────────────────────────────

function allSources() {
    load();
    return BUILTIN_SOURCES.concat(sources.list).map((s) => {
        const st = sources.state[s.id] || {};
        const total = s.type === 'falcon-servers' ? ((remote && remote.falconServers) || []).length : countBySource(s.id);
        return Object.assign({}, s, { on: st.on !== false, at: st.at || 0, found: st.found || 0, total, error: st.error || '' });
    });
}
function countBySource(id) { let n = 0; for (const x of items.values()) if (x.src === id || x.from === id) n++; return n; }

/** «@name», «t.me/name», a t.me link, a GitHub file/repo or any http(s) link → a source. */
function addSource(input) {
    load();
    const v = String(input || '').trim();
    if (!v) throw new Error('نشانی منبع خالی است');
    let src;
    const tg = /^(?:@|(?:https?:\/\/)?(?:t\.me|telegram\.me)\/(?:s\/)?)([A-Za-z][A-Za-z0-9_]{3,31})(?:[/?#].*)?$/i.exec(v);
    if (tg) src = { type: 'telegram', value: tg[1], label: `کانال تلگرام @${tg[1]}` };
    else if (/^[A-Za-z][A-Za-z0-9_]{4,31}$/.test(v)) src = { type: 'telegram', value: v, label: `کانال تلگرام @${v}` };
    else if (/^https?:\/\/[^\s]+$/i.test(v)) src = { type: 'url', value: v, label: /github\.com|githubusercontent\.com/i.test(v) ? `گیت‌هاب — ${v.replace(/^https?:\/\/(raw\.)?github(usercontent)?\.com\//i, '').slice(0, 60)}` : v.replace(/^https?:\/\//i, '').slice(0, 70) };
    else throw new Error('این نشانی شناخته نشد — نام کانال تلگرام (@name یا t.me/name) یا یک نشانی http(s) از گیت‌هاب یا هر سایتی بدهید');
    src.id = (src.type === 'telegram' ? 'tg:' : 'u:') + (src.type === 'telegram' ? src.value : crypto.createHash('sha1').update(src.value).digest('hex').slice(0, 12));
    if (BUILTIN_SOURCES.concat(sources.list).some((s) => s.id.toLowerCase() === src.id.toLowerCase())) throw new Error('این منبع قبلاً اضافه شده است');
    src.user = true;
    src.addedAt = Date.now();
    sources.list.push(src);
    saveNow();
    return src;
}
function removeSource(id) {
    load();
    const before = sources.list.length;
    sources.list = sources.list.filter((s) => s.id !== id);
    delete sources.state[id];
    saveNow();
    return before !== sources.list.length;
}
function setSourceOn(id, on) {
    load();
    sources.state[id] = Object.assign(sources.state[id] || {}, { on: !!on });
    saveNow();
}

// ── update job ───────────────────────────────────────────────────────────────

let upd = null;   // { running, done, total, label, found, errors:[], startedAt }
async function update({ ids = null } = {}) {
    load();
    if (upd && upd.running) return upd;
    const list = allSources().filter((s) => (ids ? ids.includes(s.id) : s.on));
    upd = { running: true, done: 0, total: list.length, label: '', found: 0, errors: [], startedAt: Date.now(), cancelled: false, via: '' };
    (async () => {
        try { route = await routeOf(); } catch (e) { route = null; }
        upd.via = route ? route.label : 'مستقیم (بدون تونل)';
        for (const s of list) {
            if (upd.cancelled) break;
            upd.label = s.label;
            const st = sources.state[s.id] = Object.assign(sources.state[s.id] || {}, { error: '' });
            try {
                let r;
                if (s.type === 'telegram') r = await harvestTelegram(s, { maxPages: st.at ? 40 : 250, onPage: (p, f) => { upd.label = `${s.label} — صفحهٔ ${p}، ${f} مورد تازه`; }, cancelled: () => upd.cancelled });
                else if (s.type === 'url') r = await harvestUrl(s, { cancelled: () => upd.cancelled });
                else r = await harvestOfficial(s);
                st.at = Date.now();
                st.found = r.found || 0;
                upd.found += r.found || 0;
            } catch (e) {
                st.error = e.message;
                upd.errors.push(`${s.label}: ${e.message}`);
            }
            upd.done++;
            saveSoon();
        }
        upd.running = false;
        upd.label = '';
        upd.endedAt = Date.now();
        route = null;
        saveNow();
    })();
    return upd;
}
function stopUpdate() { if (upd && upd.running) upd.cancelled = true; }

// ── import (what a user pastes) ──────────────────────────────────────────────

function importText(text) {
    load();
    const r = absorbText(text, 'user', Date.now(), { looseFalcons: true, user: true });
    saveNow();
    return r;
}

/** A pasted block or domain, kept and returned as an endpoint (connect straight from the paste). */
function endpointFromRaw(raw) {
    load();
    const blocks = argo.extractBridgeBlocks(raw);
    if (blocks.length) {
        const b = argo.decodeBridgeBlock(blocks[0]);
        if (!b.sigOk) throw new Error('امضای این بلاک پل معتبر نیست — بلاک ناقص کپی شده یا ساختگی است');
        addItem('bridge', b.host, b.port, b.protocol, 'user', Date.now(), { user: true });
        saveSoon();
        return items.get(idOf('bridge', b.host, b.port));
    }
    const hosts = argo.extractFalconHosts(raw, { loose: true });
    if (!hosts.length) throw new Error('نه بلاک پل آرگو پیدا شد و نه دامنهٔ فالکن');
    addItem('falcon', hosts[0], 443, 'A', 'user', Date.now(), { user: true });
    saveSoon();
    return items.get(idOf('falcon', hosts[0], 443));
}

// ── tests ────────────────────────────────────────────────────────────────────

function xrayExe() {
    const unpacked = __dirname.toLowerCase().includes('.asar') ? __dirname.replace(/\.asar/gi, '.asar.unpacked') : __dirname;
    try { return require('./core-paths').file('xray', 'xray.exe', path.join(unpacked, 'core', 'xray.exe')); } catch (e) { return path.join(unpacked, 'core', 'xray.exe'); }
}

function portOpen(port) {
    return new Promise((resolve) => {
        const s = net.connect({ host: '127.0.0.1', port });
        const done = (ok) => { try { s.destroy(); } catch (e) { /* gone */ } resolve(ok); };
        s.once('connect', () => done(true));
        s.once('error', () => done(false));
        s.setTimeout(800, () => done(false));
    });
}

/** Up to TEST_BATCH authenticated endpoints → one Xray, one SOCKS port each → a real request through each. */
async function measureExits(batch, connectIp, bindIp = '') {
    const { curlTrace } = require('./outline-session');
    const cfg = { log: { loglevel: 'none' }, inbounds: [], outbounds: [], routing: { domainStrategy: 'AsIs', rules: [] } };
    batch.forEach((x, i) => {
        cfg.inbounds.push({ tag: 'in' + i, listen: '127.0.0.1', port: TEST_PORT0 + i, protocol: 'socks', settings: { udp: false } });
        cfg.outbounds.push(argo.xrayOutboundFor(x.ep, x.info, 'out' + i, { connectIp: x.ip || connectIp, sendThrough: x.bind || bindIp }));
        cfg.routing.rules.push({ type: 'field', inboundTag: ['in' + i], outboundTag: 'out' + i });
    });
    cfg.outbounds.push({ tag: 'block', protocol: 'blackhole' });
    const file = path.join(DIR, 'argo-test-config.json');
    fs.mkdirSync(DIR, { recursive: true });
    fs.writeFileSync(file, JSON.stringify(cfg));
    let px = null;
    try {
        px = spawn(xrayExe(), ['run', '-c', file], { windowsHide: true, stdio: 'ignore' });
        px.on('error', () => {});
        for (let t = 0; t < 25 && !(await portOpen(TEST_PORT0)); t++) await new Promise((r) => setTimeout(r, 200));
        const out = await Promise.all(batch.map((x, i) => curlTrace({ socks: TEST_PORT0 + i, timeoutMs: 15000 })));
        // A small answer is not enough: some lines pass the first tens of KB and then stall
        // (Cloudflare IPv4 in Iran, 64 KB). 256 KB has to arrive whole.
        await Promise.all(out.map(async (tr, i) => { if (tr && tr.ok) tr.carried = await carry(TEST_PORT0 + i); }));
        // Close each session on the server the way the app does, through the same tunnel.
        await Promise.all(batch.map((x, i) => argo.sessionRequest('disconnect', Object.assign({ host: x.ep.host, port: x.ep.port }, x.info), TEST_PORT0 + i, 6000).catch(() => {})));
        return out;
    } finally {
        if (px && px.pid) { try { process.kill(px.pid); } catch (e) { /* exited */ } }
    }
}

function carry(socksPort) {
    return new Promise((resolve) => {
        const exe = fs.existsSync('C:\\Windows\\System32\\curl.exe') ? 'C:\\Windows\\System32\\curl.exe' : 'curl';
        execFile(exe, ['-s', '-o', 'NUL', '-m', '20', '-r', '0-262143', '--socks5-hostname', '127.0.0.1:' + socksPort, '-w', '%{size_download}', 'https://cachefly.cachefly.net/1mb.test'],
            { windowsHide: true, timeout: 25000 }, (err, out) => resolve((parseInt(String(out || '').trim(), 10) || 0) >= 250000));
    });
}

let job = null;   // { running, kind, what, done, total, alive, startedAt }
function record(id, r) {
    load();
    const old = results[id] || {};
    results[id] = Object.assign({}, old, r, { at: Date.now(), fails: r.ok ? 0 : (old.fails || 0) + 1 });
    // A failure keeps the country it was last measured in (unless this one measured it anew).
    if (!r.ok && !r.cc) results[id].cc = old.cc || '';
    saveSoon();
}

function selectFor(q) {
    load();
    let list = [...items.values()];
    if (q.ids && q.ids.length) { const set = new Set(q.ids); list = list.filter((x) => set.has(x.id)); }
    if (q.kind && q.kind !== 'all') list = list.filter((x) => x.kind === q.kind);
    if (q.cc) list = list.filter((x) => ((results[x.id] && results[x.id].cc) || '??') === q.cc);
    if (q.untested) list = list.filter((x) => !results[x.id]);
    if (q.verified) list = list.filter((x) => x.v0);
    if (q.unverified) list = list.filter((x) => !x.v0);
    if (q.failed) list = list.filter((x) => results[x.id] && !results[x.id].ok);
    // Newest first: a fresh post is likelier to be alive than a year-old one.
    list.sort((a, b) => (b.seen || 0) - (a.seen || 0));
    return list;
}

function test(q = {}) {
    load();
    if (job && job.running) throw new Error('یک سنجش در حال اجراست');
    if (ipScan && ipScan.running) throw new Error('اول اسکن آی‌پی تمیز تمام شود');
    const list = selectFor(q);
    if (!list.length) throw new Error('موردی برای سنجش نیست');
    job = { running: true, kind: q.verified ? 'verified' : q.cc ? 'country' : q.ids ? 'ids' : q.kind && q.kind !== 'all' ? 'kind' : 'all', cc: q.cc || '', what: q.kind || 'all', done: 0, total: list.length, alive: 0, frozen: 0, startedAt: Date.now(), cancelled: false };
    const connectIp = prefs.cleanIp || '';
    // From the real network card, like the main scanner: another engine's full tunnel must not
    // decide what «works on this network» means.
    const bindIp = q.bindIp && net.isIP(q.bindIp) ? q.bindIp : bindFor(connectIp || '1.1.1.1');
    (async () => {
        let i = 0;
        const ready = [];
        // One tester Xray at a time: every batch uses the same private ports.
        let chain = Promise.resolve();
        const flushLocked = () => (chain = chain.then(flush, flush));
        const flush = async () => {
            const batch = ready.splice(0, TEST_BATCH);
            if (!batch.length) return;
            let out = [];
            try { out = await measureExits(batch, connectIp, bindIp); } catch (e) { out = []; }
            batch.forEach((x, k) => {
                const tr = out[k] || {};
                const via = x.ip ? { edge: x.ip } : {};
                if (tr.ok && tr.carried) { record(x.ep.id, Object.assign({ ok: true, ms: x.ms, cc: tr.loc || '??', exitIp: tr.ip || '', error: '', frozen: false }, via)); job.alive++; }
                else if (tr.ok) { record(x.ep.id, Object.assign({ ok: false, ms: x.ms, cc: tr.loc || '??', exitIp: tr.ip || '', frozen: true, error: 'جواب داد ولی وسط دانلود قطع شد — «آی‌پی تمیز» را امتحان کنید' }, via)); job.frozen = (job.frozen || 0) + 1; }
                else record(x.ep.id, Object.assign({ ok: false, ms: x.ms, error: 'احراز هویت شد ولی داده‌ای از داخلش رد نشد' }, via));
                job.done++;
            });
        };
        const worker = async () => {
            while (!job.cancelled) {
                const ep = list[i++];
                if (!ep) break;
                // `edge: 'v6'`: each address through its own random Cloudflare IPv6 edge (what the
                // build uses to verify on Iran's internet; also how a v4-stalled line reaches Argo).
                const ip = q.edge === 'v6' ? require('./cf-family').sampleV6(1)[0] : connectIp;
                const bind = q.edge === 'v6' ? bindFor(ip) : bindIp;
                const a = await argo.authenticate({ host: ep.host, port: ep.port, connectIp: ip, protocol: ep.protocol, timeoutMs: 10000, localAddress: bind });
                if (!a.ok) { record(ep.id, { ok: false, ms: a.ms, error: a.error || '', fatal: !!a.fatal }); job.done++; continue; }
                ready.push({ ep, info: a.info, ms: a.ms, ip: ip !== connectIp ? ip : '', bind: bind !== bindIp ? bind : '' });
                if (ready.length >= TEST_BATCH) await flushLocked();
            }
        };
        await Promise.all(Array.from({ length: 8 }, worker));
        while (ready.length) await flushLocked();
        await chain;
        job.running = false;
        job.endedAt = Date.now();
        saveNow();
    })().catch(() => { if (job) job.running = false; });
    return job;
}
function stopTest() { if (job && job.running) job.cancelled = true; }

// ── clean Cloudflare IP for Argo ─────────────────────────────────────────────
// Every bridge, falcon and public server sits behind Cloudflare, and Cloudflare routes by SNI/Host:
// ANY of its edge addresses reaches ANY Argo domain. On a network that filters the edges a domain
// resolves to, or routes them badly, one clean edge unblocks the whole list and speeds it up. The
// scan is three real stages, never a ping alone: a TLS handshake with an Argo domain as SNI, the Argo
// handshake itself through the best ones, and a real download through VMess for the last few — Iran's
// filtering of 2026-09-28 let CF IPv4 pass TLS and then carry nothing, so only carried data counts.

/** The address this machine's real network card has, of the target's family (the scanner's own rule). */
function bindFor(ip) {
    try { return require('./scanner').localAddressFor(ip || '1.1.1.1') || ''; } catch (e) { return ''; }
}

function tlsPing(ip, sni, timeoutMs = 2500) {
    return new Promise((resolve) => {
        const tls = require('tls');
        const t0 = Date.now();
        let done = false;
        const fin = (ok) => { if (done) return; done = true; try { s.destroy(); } catch (e) { /* gone */ } resolve({ ok, ms: Date.now() - t0 }); };
        const opts = { host: ip.replace(/^\[|\]$/g, ''), port: 443, servername: sni, ALPNProtocols: ['http/1.1'], timeout: timeoutMs };
        const la = bindFor(ip);
        if (la) opts.localAddress = la;
        const s = tls.connect(opts, () => fin(s.authorized !== false));
        s.on('error', () => fin(false));
        s.on('timeout', () => fin(false));
    });
}

async function eachLimit(list, limit, fn, cancelled = () => false) {
    let i = 0;
    await Promise.all(Array.from({ length: Math.min(limit, list.length) }, async () => {
        while (i < list.length && !cancelled()) { const x = list[i++]; await fn(x); }
    }));
}

/** Known-good Argo hosts to scan with: alive here, else verified, else the official public servers. */
function refHosts(n = 3) {
    const all = [...items.values()].filter((x) => x.kind !== 'falcon');
    const alive = all.filter((x) => results[x.id] && results[x.id].ok).sort((a, b) => results[a.id].ms - results[b.id].ms);
    const verified = all.filter((x) => x.v0 && !(results[x.id] && results[x.id].ok)).sort((a, b) => b.v0 - a.v0);
    const pub = all.filter((x) => x.kind === 'public' && !x.v0);
    return alive.concat(verified, pub).slice(0, n);
}

let ipScan = null;
function scanCleanIps({ count = 300, v6 = true } = {}) {
    load();
    if (ipScan && ipScan.running) throw new Error('اسکن آی‌پی تمیز در حال اجراست');
    if (job && job.running) throw new Error('اول سنجش فهرست تمام شود');
    const refs = refHosts(3);
    if (!refs.length) throw new Error('هیچ سرور آرگویی برای اسکن نیست — اول «به‌روزرسانی» را بزنید');
    ipScan = { running: true, phase: 'tls', done: 0, total: 0, found: [], ref: refs[0].host, startedAt: Date.now(), cancelled: false, error: '' };
    const stop = () => ipScan.cancelled;
    (async () => {
        const ipp = require('./ip-provider');
        const fam = require('./cf-family');
        const ranges = await ipp.fetchCloudflareRanges();
        let ips = ipp.sampleFromRanges(ranges, Math.max(50, Math.min(3000, count))).map((x) => (typeof x === 'string' ? x : x && x.ip)).filter(Boolean);
        if (v6 && fam.globalIpv6()) ips = ips.concat(fam.sampleV6(Math.round(ips.length / 3)));
        // Stage 1: a TLS handshake with an Argo domain as SNI, from the real network card.
        ipScan.total = ips.length;
        const s1 = [];
        await eachLimit(ips, 48, async (ip) => {
            const r = await tlsPing(ip, ipScan.ref, 2500);
            ipScan.done++;
            if (r.ok) s1.push({ ip, tls: r.ms });
        }, stop);
        s1.sort((a, b) => a.tls - b.tls);
        // Both families go on, each by its own merit: on some Iranian lines Cloudflare's IPv4 edge
        // answers TLS fastest and then stalls after 64 KB, while IPv6 carries (measured 2026-11-05:
        // IPv4 cut at 65 536 bytes, with ECH too; IPv6 1 MB in 1.7 s).
        const isV6 = (x) => x.ip.includes(':');
        const v4 = s1.filter((x) => !isV6(x)), v6l = s1.filter(isV6);
        const half = v6l.length ? 12 : 24;
        ipScan.phase = 'auth'; ipScan.done = 0;
        const c2 = v4.slice(0, half).concat(v6l.slice(0, 24 - Math.min(half, v4.length)));
        ipScan.total = c2.length;
        const s2 = [];
        await eachLimit(c2, 6, async (c) => {
            let a = null;
            for (const ref of refs) {
                a = await argo.authenticate({ host: ref.host, port: ref.port, connectIp: c.ip, protocol: 'A', timeoutMs: 8000, localAddress: bindFor(c.ip) });
                if (a.ok) { c.ep = ref; break; }
            }
            ipScan.done++;
            if (a && a.ok) s2.push(Object.assign(c, { auth: a.ms, info: a.info }));
        }, stop);
        s2.sort((a, b) => a.auth - b.auth);
        // Stage 3: a real download through VMess, four of each family, one at a time (no shared bandwidth).
        ipScan.phase = 'speed'; ipScan.done = 0;
        const c3 = s2.filter((x) => !isV6(x)).slice(0, 4).concat(s2.filter(isV6).slice(0, 4));
        ipScan.total = c3.length;
        const found = [];
        for (const c of c3) {
            if (stop()) break;
            const sp = await speedThrough(c);
            ipScan.done++;
            if (sp.ok) { found.push({ ip: c.ip, tls: c.tls, auth: c.auth, kbps: sp.kbps, loc: sp.loc || '' }); ipScan.found = found.slice().sort((a, b) => b.kbps - a.kbps); }
        }
        found.sort((a, b) => b.kbps - a.kbps);
        ipScan.found = found;
        const v4Cut = c3.some((x) => !isV6(x)) && !found.some((x) => !x.ip.includes(':'));
        if (v4Cut && found.length) ipScan.note = 'روی این اینترنت لبهٔ IPv4 کلادفلر وسط دانلود قطع می‌شود؛ فقط IPv6 داده رد می‌کند.';
        if (!found.length && !stop()) {
            ipScan.error = !s1.length ? 'هیچ آی‌پی کلادفلری از این اینترنت جواب نداد'
                : v4Cut && !v6l.length ? 'آی‌پی‌های IPv4 جواب دادند ولی وسط دانلود قطع شدند، و این سیستم IPv6 ندارد — روی این اینترنت فعلاً راهی از کلادفلر نیست'
                    : 'آی‌پی‌هایی جواب دادند ولی هیچ‌کدام داده رد نکرد — دوباره با تعداد بیشتر امتحان کنید';
        }
        prefs.cleanScan = { at: Date.now(), ref: ipScan.ref, list: found.slice(0, 12) };
        if (found.length && prefs.autoClean) prefs.cleanIp = found[0].ip;
        writeJson(FILES.prefs, prefs);
    })().catch((e) => { ipScan.error = e.message; }).finally(() => { ipScan.running = false; ipScan.endedAt = Date.now(); });
    return ipScan;
}
function stopCleanScan() { if (ipScan && ipScan.running) ipScan.cancelled = true; }

/** One candidate edge: VMess through it on a private port, then a real ~1 MB download. */
async function speedThrough(c) {
    const port = TEST_PORT0;
    const cfg = { log: { loglevel: 'none' }, inbounds: [{ tag: 'in', listen: '127.0.0.1', port, protocol: 'socks', settings: { udp: false } }],
        outbounds: [argo.xrayOutboundFor(c.ep, c.info, 'out', { connectIp: c.ip, sendThrough: bindFor(c.ip) })] };
    const file = path.join(DIR, 'argo-speed-config.json');
    fs.mkdirSync(DIR, { recursive: true });
    fs.writeFileSync(file, JSON.stringify(cfg));
    let px = null;
    try {
        px = spawn(xrayExe(), ['run', '-c', file], { windowsHide: true, stdio: 'ignore' });
        px.on('error', () => {});
        for (let t = 0; t < 25 && !(await portOpen(port)); t++) await new Promise((r) => setTimeout(r, 200));
        const exe = fs.existsSync('C:\\Windows\\System32\\curl.exe') ? 'C:\\Windows\\System32\\curl.exe' : 'curl';
        const r = await new Promise((resolve) => execFile(exe, ['-s', '-o', 'NUL', '-m', '20', '--socks5-hostname', '127.0.0.1:' + port, '-w', '%{http_code} %{size_download} %{speed_download}', 'https://cachefly.cachefly.net/1mb.test'],
            { windowsHide: true, timeout: 25000 }, (err, out) => resolve(String(out || ''))));
        const [code, size, bps] = r.trim().split(/\s+/).map(Number);
        await argo.sessionRequest('disconnect', Object.assign({ host: c.ep.host, port: c.ep.port }, c.info), port, 6000).catch(() => {});
        // Half of the file or more has to arrive: a link that dies part-way is not clean.
        return code === 200 && size >= 500000 ? { ok: true, kbps: Math.round(bps / 1024) } : { ok: false };
    } finally {
        if (px && px.pid) { try { process.kill(px.pid); } catch (e) { /* exited */ } }
    }
}

// ── what the window reads ────────────────────────────────────────────────────

// Where an address comes out: this network's own test first, else what the bundle measured.
const ccOf = (x) => { const r = results[x.id]; return (r && r.cc && r.cc !== '??' ? r.cc : '') || x.cc0 || '??'; };

function rowOf(x) {
    const r = results[x.id] || null;
    const cc = ccOf(x);
    return { id: x.id, kind: x.kind, host: x.host, port: x.port, src: x.src, seen: x.seen || 0, user: !!x.user, profile: x.profile || '',
        verified: x.v0 || 0, ok: r ? !!r.ok : null, frozen: !!(r && !r.ok && r.frozen), ms: r && r.ok ? r.ms : null, cc: cc === '??' ? '' : cc, exitIp: (r && r.exitIp) || x.ip0 || '',
        at: (r && r.at) || 0, error: (r && !r.ok && r.error) || '', fails: (r && r.fails) || 0 };
}

function summary() {
    load();
    refreshBundle();
    const counts = { bridge: 0, falcon: 0, public: 0, total: 0, alive: 0, tested: 0, verified: 0, verifiedAt: 0 };
    const groups = new Map();
    for (const x of items.values()) {
        counts[x.kind]++; counts.total++;
        if (x.v0) { counts.verified++; counts.verifiedAt = Math.max(counts.verifiedAt, x.v0); }
        const r = results[x.id];
        if (r) counts.tested++;
        if (r && r.ok) counts.alive++;
        const cc = ccOf(x);
        const g = groups.get(cc) || { cc, n: 0, alive: 0, best: null, bridge: 0, falcon: 0, public: 0 };
        g.n++; g[x.kind]++;
        if (r && r.ok) { g.alive++; if (g.best == null || r.ms < g.best) g.best = r.ms; }
        groups.set(cc, g);
    }
    const list = [...groups.values()].sort((a, b) => (a.cc === '??') - (b.cc === '??') || b.alive - a.alive || b.n - a.n);
    return {
        counts, groups: list,
        sources: allSources().map((s) => ({ id: s.id, type: s.type, label: s.label, value: Array.isArray(s.value) ? s.value[0] : s.value, builtin: !!s.builtin, user: !!s.user, on: s.on, at: s.at, found: s.found, total: s.total, error: s.error })),
        job: job ? Object.assign({}, job, { cancelled: undefined }) : null,
        update: upd ? { running: upd.running, done: upd.done, total: upd.total, label: upd.label, found: upd.found, errors: upd.errors.slice(-5), endedAt: upd.endedAt || 0, via: upd.via || '' } : null,
        prefs: { cleanIp: prefs.cleanIp || '', autoClean: !!prefs.autoClean },
        cleanScan: prefs.cleanScan || null,
        ipScan: ipScan ? { running: ipScan.running, phase: ipScan.phase, done: ipScan.done, total: ipScan.total, found: ipScan.found, ref: ipScan.ref, error: ipScan.error, note: ipScan.note || '', endedAt: ipScan.endedAt || 0 } : null,
        falconServers: (remote && remote.falconServers) || [],
        falconTemplate: (remote && remote.falconTemplate) || null,
    };
}

function rows({ kind = 'all', cc = '', q = '', limit = 300, only = '' } = {}) {
    load();
    let list = [...items.values()];
    if (kind !== 'all') list = list.filter((x) => x.kind === kind);
    if (cc) list = list.filter((x) => ccOf(x) === cc);
    if (only === 'alive') list = list.filter((x) => results[x.id] && results[x.id].ok);
    if (only === 'user') list = list.filter((x) => x.user);
    if (only === 'verified') list = list.filter((x) => x.v0);
    const qq = String(q || '').trim().toLowerCase();
    if (qq) list = list.filter((x) => x.host.includes(qq));
    // Alive here first, then verified on Iran's internet, then untested, then the failed.
    const score = (x) => { const r = results[x.id]; return r && r.ok ? 0 : !r && x.v0 ? 1 : !r ? 2 : 3; };
    list.sort((a, b) => score(a) - score(b) || ((results[a.id] || {}).ms || 9e9) - ((results[b.id] || {}).ms || 9e9) || (b.seen || 0) - (a.seen || 0));
    return { total: list.length, rows: list.slice(0, Math.max(1, Math.min(2000, limit))).map(rowOf) };
}

/** Up to n endpoints for «اتصال سریع»: alive on this network fastest first, then the freshest untested. */
function pick(n = 3) {
    load();
    const all = [...items.values()];
    const alive = all.filter((x) => results[x.id] && results[x.id].ok).sort((a, b) => results[a.id].ms - results[b.id].ms);
    const verified = all.filter((x) => !results[x.id] && x.v0).sort((a, b) => (b.v0 || 0) - (a.v0 || 0));
    const fresh = all.filter((x) => !results[x.id] && !x.v0 && x.kind !== 'falcon').sort((a, b) => (b.seen || 0) - (a.seen || 0));
    return alive.concat(verified, fresh).slice(0, n);
}

function get(id) { load(); return items.get(id) || null; }

function remove(ids) {
    load();
    let n = 0;
    for (const id of ids || []) { if (items.delete(id)) { delete results[id]; n++; } }
    saveNow();
    return n;
}
/** Dead = answered nothing on this network on its last three tests. */
function removeDead() {
    load();
    const ids = [...items.values()].filter((x) => results[x.id] && !results[x.id].ok && (results[x.id].fails || 0) >= 3).map((x) => x.id);
    return remove(ids);
}

function setPrefs(p) {
    load();
    if (p && typeof p.cleanIp === 'string') {
        const ip = p.cleanIp.trim().replace(/^\[|\]$/g, '');
        if (ip && !net.isIP(ip)) throw new Error('آی‌پی تمیز معتبر نیست');
        prefs.cleanIp = ip;
    }
    if (p && typeof p.autoClean === 'boolean') prefs.autoClean = p.autoClean;
    writeJson(FILES.prefs, prefs);
    return prefs;
}
const cleanIp = () => { load(); return prefs.cleanIp || ''; };

// ── the bundle (used once by tools/argo-build-pool.js, kept here so it is the same code) ────────

async function buildBundle({ channels = null, urls = true, maxPages = 400, prune = true, base = null, rawOut = '', fromRaw = null, log = () => {} } = {}) {
    items = new Map(); results = {}; sources = { list: [], state: {} }; prefs = { cleanIp: '' }; remote = { falconServers: [], falconTemplate: null, at: 0 };
    const kept = new Set();
    if (base) {
        for (const r of base.items || []) { const x = rowToItem(r); x.src = x.from || 'bundled'; items.set(x.id, x); kept.add(x.id); }
        remote = { falconServers: base.falconServers || [], falconTemplate: base.falconTemplate || null, at: 0 };
    }
    if (fromRaw) {
        // A harvest saved by an earlier run (`rawOut`): no channel is read again.
        for (const r of fromRaw.items || []) { const x = rowToItem(r); x.src = x.from || 'bundled'; if (!items.has(x.id)) items.set(x.id, x); }
        if (fromRaw.falconServers && fromRaw.falconServers.length) remote.falconServers = fromRaw.falconServers;
        if (fromRaw.falconTemplate) remote.falconTemplate = fromRaw.falconTemplate;
    } else {
        const list = channels || BUILTIN_SOURCES.filter((s) => s.type === 'telegram').map((s) => s.value);
        for (const ch of list) {
            const src = { id: 'tg:' + ch, type: 'telegram', value: ch };
            try {
                const r = await harvestTelegram(src, { maxPages, onPage: (p, f) => { if (p % 20 === 0) log(`${ch}: page ${p}, ${f} new`); } });
                log(`${ch}: ${r.pages} pages → ${r.bridges} bridges, ${r.falcons} falcons`);
            } catch (e) { log(`${ch}: ${e.message}`); }
        }
        for (const s of BUILTIN_SOURCES.filter((x) => x.type === 'url' && urls)) {
            try { const r = await harvestUrl(s); log(`${s.id}: ${r.bridges} bridges, ${r.falcons} falcons`); } catch (e) { log(`${s.id}: ${e.message}`); }
        }
        for (const s of BUILTIN_SOURCES.filter((x) => x.type !== 'telegram' && x.type !== 'url')) {
            try { const r = await harvestOfficial(s); log(`${s.id}: ${r.found}`); } catch (e) { log(`${s.id}: ${e.message}`); }
        }
        if (rawOut) {
            try { fs.writeFileSync(rawOut, JSON.stringify({ items: [...items.values()].map((x) => itemToRow(Object.assign({}, x, { from: x.from || x.src }))), falconServers: remote.falconServers, falconTemplate: remote.falconTemplate })); log(`raw harvest saved: ${rawOut}`); }
            catch (e) { log(`raw harvest not saved: ${e.message}`); }
        }
    }
    let dropped = 0;
    if (prune) {
        // A domain that no longer exists at all can never work again (the base was pruned already).
        // Through the OS resolver (getaddrinfo): c-ares asks the configured server directly, and on
        // a machine whose DNS is a tunnel's loopback stub it times out on every name (25 s each).
        // DoH on 1.1.1.1 first (300 ms for a «no such name»; the OS resolver takes 11 s for one here).
        const all = [...items.values()].filter((x) => !kept.has(x.id));
        const agent = new (require('https').Agent)({ keepAlive: true, maxSockets: 48 });
        const doh = (host) => new Promise((resolve) => {
            const r = require('https').get(`https://1.1.1.1/dns-query?name=${encodeURIComponent(host)}&type=A`, { agent, headers: { accept: 'application/dns-json' }, timeout: 8000 }, (s) => {
                let b = ''; s.setEncoding('utf8'); s.on('data', (c) => { b += c; }); s.on('end', () => { try { resolve(JSON.parse(b)); } catch (e) { resolve(null); } });
            });
            r.on('timeout', () => r.destroy()); r.on('error', () => resolve(null));
        });
        let k = 0, done = 0;
        const worker = async () => {
            while (k < all.length) {
                const x = all[k++];
                const j = await doh(x.host);
                let gone = false;
                if (j && typeof j.Status === 'number') gone = j.Status === 3 || (j.Status === 0 && !(j.Answer || []).some((a) => a.type === 1 || a.type === 5));
                else { try { await dns.promises.lookup(x.host, { family: 0 }); } catch (e) { gone = !!(e && (e.code === 'ENOTFOUND' || e.code === 'ENODATA')); } }
                if (gone) { items.delete(x.id); dropped++; }
                if (++done % 1000 === 0) log(`dns: ${done}/${all.length}, ${dropped} gone`);
            }
        };
        await Promise.all(Array.from({ length: 48 }, worker));
        agent.destroy();
        log(`pruned ${dropped} domains that no longer resolve`);
    }
    const out = [...items.values()].sort((a, b) => (b.seen || 0) - (a.seen || 0)).map((x) => itemToRow(Object.assign({}, x, { from: x.from || x.src })));
    return { v: 1, built: new Date().toISOString(), note: 'Harvested from public Telegram channels, a GitHub issue tracker and ArgoVPN\'s own signed config; tested live in the app.', dropped, items: out, falconServers: remote.falconServers, falconTemplate: remote.falconTemplate };
}

/**
 * The bundle's «تأییدشده» and countries: every address tested from THIS machine's real network card
 * (never another engine's tunnel), each through its own Cloudflare IPv6 edge when the line has IPv6
 * (Iran's IPv4 edges stall after 64 KB), with the full test (Argo handshake, a real request, 256 KB).
 * Passing ones get `v0` (verified on Iran's internet) and their exit; answers that say the address
 * itself is gone (domain gone, origin down, not an Argo server) drop it.
 */
async function verifyBundle(bundle, { edge = 'v6', onlyNew = false, log = () => {} } = {}) {
    items = new Map(); results = {}; sources = { list: [], state: {} }; prefs = { cleanIp: '' }; remote = { falconServers: [], falconTemplate: null, at: 0 };
    for (const r of bundle.items || []) { const x = rowToItem(r); x.src = x.from || 'bundled'; items.set(x.id, x); }
    // `onlyNew`: what an earlier run already verified keeps its mark; only the rest is tested.
    if (onlyNew && ![...items.values()].some((x) => !x.v0)) return Object.assign({}, bundle, { verified: 0, droppedDead: 0 });
    test({ kind: 'all', edge, unverified: onlyNew });
    let lastLog = 0;
    while (job && job.running) {
        await new Promise((r) => setTimeout(r, 3000));
        if (Date.now() - lastLog > 30000) { lastLog = Date.now(); log(`verify: ${job.done}/${job.total}, alive ${job.alive}, frozen ${job.frozen || 0}`); }
    }
    let verified = 0, dropped = 0;
    const now = Date.now();
    for (const x of [...items.values()]) {
        const r = results[x.id];
        if (!r) continue;
        if (r.ok) { x.v0 = now; x.cc0 = r.cc && r.cc !== '??' ? r.cc : x.cc0; x.ip0 = r.exitIp || x.ip0; verified++; }
        else if (r.fatal) { items.delete(x.id); dropped++; }
        else if (r.cc && r.cc !== '??') { x.cc0 = r.cc; x.ip0 = r.exitIp || x.ip0; }
    }
    const out = [...items.values()].sort((a, b) => (b.v0 || 0) - (a.v0 || 0) || (b.seen || 0) - (a.seen || 0)).map((x) => itemToRow(Object.assign({}, x, { from: x.from || x.src })));
    return Object.assign({}, bundle, { built: new Date().toISOString(), verifiedAt: new Date(now).toISOString(), verified, droppedDead: dropped, items: out });
}

module.exports = {
    load, summary, rows, pick, get, record, test, stopTest, update, stopUpdate, importText, endpointFromRaw,
    resultOf: (id) => { load(); return results[id] || null; }, jobState: () => job,
    addSource, removeSource, setSourceOn, remove, removeDead, setPrefs, cleanIp, buildBundle, verifyBundle, scanCleanIps, stopCleanScan,
    setRoute: (fn) => { routeOf = typeof fn === 'function' ? fn : async () => null; },
    proxyAddr,
    BUILTIN_SOURCES,
};
