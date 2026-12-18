'use strict';

/*
 * «اتصال مستقیم» (Direct Connection) — no server and no config.
 *
 * Shroudly's engine (core/direct/shroudly-core.exe, MIT; built from android/third_party/shroudly-core
 * by build-windows.cmd) listens on a local SOCKS port and reshapes the first packet of every connection
 * — the TLS ClientHello that carries the site's name, or the HTTP Host — so the filter in the middle
 * can no longer read which site it is (TLS record split, segment split, out-of-order pieces, an
 * out-of-band byte, and their pairs; per site, automatically). Names are looked up over encrypted DNS
 * (direct/doh-forwarder.js, Shroudly's own, MIT), and answers that point at a block page are refused.
 * The traffic goes straight to the real sites, from this computer's own address.
 *
 * It is the same system as the Android app's «اتصال مستقیم» (com.mlmvpn.core.direct.DirectSession):
 * the same engine, the same techniques, the same encrypted-DNS routes and block-page list, the same
 * memory of which technique opened which site. On the desktop it is one more «front» (FRONT_ENGINES):
 * its SOCKS port is carried by the app's own system proxy or full tunnel like Lantern's or Psiphon's.
 *
 * What it opens: what the filter blocks by NAME (most of Iran's filtering). What it does not: a site
 * whose server addresses are blocked, or a service that refuses Iran itself (sanctions) — it says so.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const net = require('net');
const tls = require('tls');
const { spawn, execFile } = require('child_process');
const DohForwarder = require('./direct/doh-forwarder');
const fingerprints = require('./direct/censor-fingerprints');

const SOCKS_PORT = 20860;
const DATA_DIR = path.join(os.homedir(), '.mlmvpn', 'direct');
const STATE_FILE = path.join(DATA_DIR, 'state.json');
const LEARNED_MAX = 300;
const LEARNED_RAW_MAX = 100;
const LEARNED_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const AVOID_MAX = 200;
const AVOID_TTL_MS = 6 * 60 * 60 * 1000;
const READY_MS = 8000;
const MAX_RESTARTS = 4;
// Sites the filter leaves open, for the data-path check; and sites it blocks by name, for the line
// that says whether those open now (the same as Android's).
const PROBES = ['www.google.com', 'www.apple.com', 'www.cloudflare.com'];
const BLOCKED_PROBES = ['www.youtube.com', 'www.instagram.com'];
// Where the exit is asked, in order: the app's usual geo source first, then two more; each answers
// `ip` and `country_code`. The same list as Android's DirectSession.measureExit.
const EXIT_LOOKUPS = [['api.ip.sb', '/geoip'], ['get.geojs.io', '/v1/ip/geo.json'], ['ipwho.is', '/?fields=ip,country_code']];

/* The techniques the page offers: `spec` is the engine's (src/strategy.c), `auto` its per-site ladder. */
const TECHNIQUES = [
    { id: 'auto', spec: 'split(sni)', auto: true, title: 'خودکار (پیشنهادی)', hint: 'برای هر سایت مسدود، بیش از بیست ترکیب را امتحان می‌کند و روشی را که بازش کرد نگه می‌دارد' },
    { id: 'tlsrec-sni-end', spec: 'tlsrec(sni_end-1)', auto: false, title: 'دو رکورد TLS، بُرش پیش از آخرین حرف نام', hint: 'همان که یوتیوب را روی خطوط ایران باز کرده است' },
    { id: 'tlsrec-sni', spec: 'tlsrec(sni+1)', auto: false, title: 'دو رکورد TLS، بُرش پس از اولین حرف نام', hint: 'برای فیلترهایی که TCP را سرهم می‌کنند' },
    { id: 'split-tlsrec', spec: 'split(1),tlsrec(sni+1)', auto: false, title: 'بُرش بسته + دو رکورد TLS', hint: 'ترکیب دو روش بالا' },
    { id: 'disorder-sni', spec: 'disorder(sni)', auto: false, title: 'رسیدن تکه‌ها به ترتیب وارونه', hint: 'سرور مرتبشان می‌کند، فیلتر بی‌حافظه نه' },
    { id: 'oob-sni', spec: 'oob(sni+1)', auto: false, title: 'یک بایت خارج از باند (OOB)', hint: 'سرور دورش می‌اندازد، فیلتری که اشاره‌گر فوری را نمی‌خواند نه' },
    { id: 'split-sni', spec: 'split(sni)', auto: false, title: 'بُرش بسته روی نام سایت', hint: 'ساده‌ترین؛ برای فیلترهای ساده' },
    { id: 'multisplit', spec: 'split(1),split(sni_mid),split(sni_end)', auto: false, title: 'چند بُرش پیاپی', hint: 'نام سایت در سه تکه' },
    { id: 'none', spec: 'none', auto: false, title: 'خاموش (فقط DNS رمزدار)', hint: 'اتصال‌ها دست‌نخورده؛ فقط نام‌ها رمزدار پیدا می‌شوند' },
];

let proc = null;
let doh = null;
let dohPort = 0;
let logs = [];
let restarts = 0;
let stopping = false;
let onStatusCb = null;
let logCb = null;
let statsTimer = null;
// The interface the engine's own connections leave through (`--bind-if`), found at each start.
let outIf = null;
const told = new Set();

const state = {
    running: false, connected: false, stage: '', detail: '', error: null, since: null,
    technique: 'auto', opened: 0, blocked: 0, connsActive: 0, bytesUp: 0, bytesDown: 0,
    dns: null, blockedSiteOpens: null, egressRegion: null, exitIp: null,
};

function binPath() {
    // bundled(): in the installed app core/ is under app.asar.unpacked, not inside the archive
    // (the same fault as mlmvpn/crashes 1.2.6 «spawn …\app.asar\core\xray.exe ENOENT»)
    try {
        const corePaths = require('./core-paths');
        return corePaths.file('direct', 'shroudly-core.exe', corePaths.bundled('core', 'direct', 'shroudly-core.exe'));
    } catch (e) {
        return path.join(__dirname.replace(/\.asar(?!\.unpacked)/gi, '.asar.unpacked'), 'core', 'direct', 'shroudly-core.exe');
    }
}

function isInstalled() { try { return fs.existsSync(binPath()); } catch (e) { return false; } }
function isRunning() { return !!proc; }

function readState() {
    try { return JSON.parse(fs.readFileSync(STATE_FILE, 'utf8')) || {}; } catch (e) { return {}; }
}

function writeState(patch) {
    const s = Object.assign(readState(), patch);
    try {
        fs.mkdirSync(DATA_DIR, { recursive: true });
        fs.writeFileSync(STATE_FILE, JSON.stringify(s));
    } catch (e) { /* the memory is a convenience */ }
    return s;
}

function settings() {
    const s = readState();
    return {
        technique: TECHNIQUES.some(t => t.id === s.technique) ? s.technique : 'auto',
        quicOff: s.quicOff !== false,
        ipv4Only: !!s.ipv4Only,
    };
}

function setSettings(patch) {
    const o = {};
    if (patch && TECHNIQUES.some(t => t.id === patch.technique)) o.technique = patch.technique;
    if (patch && typeof patch.quicOff === 'boolean') o.quicOff = patch.quicOff;
    if (patch && typeof patch.ipv4Only === 'boolean') o.ipv4Only = patch.ipv4Only;
    writeState(o);
    return settings();
}

function log(line) {
    const entry = `[${new Date().toLocaleTimeString('fa-IR')}] ${line}`;
    logs.push(entry);
    if (logs.length > 300) logs = logs.slice(-300);
    if (logCb) { try { logCb(`[اتصال مستقیم] ${line}`); } catch (e) { /* the page is gone */ } }
}

function emit() { if (onStatusCb) { try { onStatusCb(getStatus()); } catch (e) { /* the page is gone */ } } }

/* ── what worked where, kept across restarts (the engine forgets when it stops) ── */
function learnedList(key, now) {
    const all = readState()[key] || {};
    return Object.entries(all)
        .filter(([h, v]) => /^[a-z0-9.-]{1,253}$/i.test(h) && v && typeof v.s === 'string' && now - v.t < LEARNED_TTL_MS && v.t <= now + 60000)
        .sort((a, b) => a[1].t - b[1].t);
}

function remember(host, technique) {
    const raw = technique.startsWith('raw-');
    const key = raw ? 'learnedRaw' : 'learned';
    const max = raw ? LEARNED_RAW_MAX : LEARNED_MAX;
    const now = Date.now();
    const keep = learnedList(key, now).filter(([h]) => h !== host).slice(-(max - 1));
    keep.push([host, { s: technique, t: now }]);
    writeState({ [key]: Object.fromEntries(keep) });
}

function avoids(now) {
    const all = readState().avoid || {};
    return Object.entries(all).filter(([h, v]) => /^[A-Za-z0-9.-]{1,253}$/.test(h) && v && Number(v.m) > 0 && now - Number(v.t) < AVOID_TTL_MS);
}

function learnedCount() {
    const now = Date.now();
    return learnedList('learned', now).length + learnedList('learnedRaw', now).length;
}

function forget() {
    writeState({ learned: {}, learnedRaw: {}, avoid: {} });
    return { ok: true };
}

function restoreCommands() {
    const now = Date.now();
    const lines = avoids(now).map(([h, v]) => `AVOID ${h} ${v.m} ${Math.max(0, Math.round((now - v.t) / 1000))}`);
    const learned = [...learnedList('learnedRaw', now), ...learnedList('learned', now)];
    for (const [h, v] of learned) lines.push(`LEARN ${h} ${v.s} ${Math.max(0, Math.round((now - v.t) / 1000))}`);
    return { lines, learned: learned.length };
}

/* ── the engine's lines ── */
function onLine(line) {
    let ev;
    try { ev = JSON.parse(line); } catch (e) { return; }
    if (!ev || !ev.type) return;
    switch (ev.type) {
        case 'stats':
            state.connsActive = ev.conns_active || 0;
            state.bytesUp = ev.bytes_up || 0;
            state.bytesDown = ev.bytes_down || 0;
            // The DNS service answering now: the remembered route is told only when it changes.
            try {
                const sum = doh && typeof doh.summary === 'function' ? doh.summary() : '';
                if (sum) state.dns = sum.split(/[ ,]/)[0].split('-')[0];
            } catch (e) { /* the label is a convenience */ }
            break;
        case 'bypass': {
            if (!ev.host) break;
            remember(ev.host, String(ev.strategy || ''));
            if (!told.has('b ' + ev.host)) {
                told.add('b ' + ev.host);
                state.opened++;
                log(`${ev.host}: مسدود بود، با «${ev.strategy}» باز شد (${ev.attempts || 1} تلاش)`);
                emit();
            }
            break;
        }
        case 'blocked':
            if (ev.host && !told.has('x ' + ev.host)) {
                told.add('x ' + ev.host);
                state.blocked++;
                log(ev.note === 'silent'
                    ? `${ev.host}: پس از ${ev.attempts || 0} روش جوابی نیامد — احتمالاً نشانی سرورش مسدود است`
                    : `${ev.host}: پس از ${ev.attempts || 0} روش هنوز مسدود است`);
                emit();
            }
            break;
        case 'cut':
            if (ev.host && !told.has('c ' + ev.host)) { told.add('c ' + ev.host); log(`${ev.host}: وصل می‌شود ولی شبکه بعد قطعش می‌کند`); }
            break;
        case 'refused': {
            if (!ev.host) break;
            const now = Date.now();
            if (ev.next) remember(ev.host, String(ev.next));
            if (Number(ev.avoid) > 0) {
                const keep = avoids(now).filter(([h]) => h !== ev.host).slice(-(AVOID_MAX - 1));
                keep.push([ev.host, { m: Number(ev.avoid) & 3, t: now }]);
                writeState({ avoid: Object.fromEntries(keep) });
            }
            break;
        }
        case 'error':
            log(`موتور: ${ev.msg || ev.code || 'خطا'}`);
            break;
        default:
            break;
    }
    if (told.size > 800) told.clear();
}

/**
 * The network interface that carries this computer to the internet, leaving out this app's own
 * tunnel adapter (tun-manager's «MLMVPN»): { index, alias }, or null.
 *
 * With «تونل کامل» on, the tunnel holds the default route, and it took the engine's own connections
 * too: sing-box ended each one and dialled it again itself, so the reshaped first packet (its
 * segments, its out-of-band byte, its order) never reached the line. YouTube that opened through the
 * engine at 13:21:11 stayed shut once the tunnel was up at 13:21:26 (PC, 2026-11-08). The engine binds
 * its connections to this interface instead (`--bind-if`), the way sing-box's own way out does.
 */
function physicalInterface() {
    return new Promise((resolve) => {
        if (process.platform !== 'win32') return resolve(null);
        const ps = "$ErrorActionPreference='SilentlyContinue';" +
            "Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | Where-Object { $_.InterfaceAlias -ne 'MLMVPN' } | " +
            "ForEach-Object { $m = (Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4).InterfaceMetric; " +
            "[pscustomobject]@{ index = $_.ifIndex; alias = $_.InterfaceAlias; metric = [int]$_.RouteMetric + [int]$m } } | " +
            "Sort-Object metric | Select-Object -First 1 | ConvertTo-Json -Compress";
        execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], { windowsHide: true, timeout: 10000 }, (err, out) => {
            if (err) return resolve(null);
            try {
                const j = JSON.parse(String(out || '').trim());
                const index = Number(j && j.index);
                resolve(index > 0 ? { index, alias: String(j.alias || index) } : null);
            } catch (e) { resolve(null); }
        });
    });
}

function spawnEngine() {
    return new Promise((resolve, reject) => {
        const s = settings();
        const t = TECHNIQUES.find(x => x.id === s.technique) || TECHNIQUES[0];
        const args = ['--listen', '127.0.0.1', '--port', String(SOCKS_PORT), '--strategy', t.spec];
        if (t.auto) args.push('--auto');
        if (outIf) args.push('--bind-if', String(outIf.index));
        args.push('--doh');
        if (dohPort) args.push('--doh-port', String(dohPort));
        for (const ip of fingerprints.ALL) args.push('--block-ip', ip);
        if (s.quicOff) args.push('--drop-quic');
        if (s.ipv4Only) args.push('--ipv4-only');
        state.technique = t.id;
        log(`شروع موتور · روش: ${t.title}${s.quicOff ? ' · QUIC بسته' : ''}${s.ipv4Only ? ' · فقط IPv4' : ''}`);

        const p = spawn(binPath(), args, { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
        proc = p;
        let buf = '';
        let ready = false;
        const timer = setTimeout(() => {
            if (ready) return;
            try { p.kill(); } catch (e) { /* gone */ }
            reject(new Error('موتور در زمان مقرر آماده نشد.'));
        }, READY_MS);
        p.stdout.on('data', (d) => {
            buf += d.toString('utf8');
            let i;
            while ((i = buf.indexOf('\n')) >= 0) {
                const line = buf.slice(0, i).trim();
                buf = buf.slice(i + 1);
                if (!line) continue;
                if (!ready && line.includes('"type":"ready"')) {
                    ready = true;
                    clearTimeout(timer);
                    const { lines, learned } = restoreCommands();
                    if (lines.length) {
                        try { p.stdin.write(lines.join('\n') + '\n'); } catch (e) { /* gone */ }
                        if (learned) log(`روش ${learned} سایت از دفعه‌های قبل یادآوری شد`);
                    }
                    startStats(p);
                    resolve();
                }
                onLine(line);
            }
        });
        p.stderr.on('data', () => { /* the engine says nothing useful there */ });
        p.on('error', (e) => { clearTimeout(timer); if (proc === p) proc = null; if (!ready) reject(e); });
        p.on('exit', (code) => {
            clearTimeout(timer);
            if (proc === p) proc = null;
            if (!ready) { reject(new Error(`موتور بسته شد (کد ${code})`)); return; }
            if (stopping) return;
            // Up and ended on its own: a new one behind the same port, a few times, then the session ends.
            log(`موتور بسته شد (کد ${code})`);
            if (++restarts > MAX_RESTARTS) {
                state.running = false; state.connected = false; state.error = 'موتور چند بار پشت سر هم بسته شد.';
                stopDoh();
                emit();
                return;
            }
            setTimeout(() => {
                if (stopping || proc) return;
                spawnEngine().then(() => { log('موتور دوباره بالا آمد'); emit(); }).catch((e) => { log('راه‌اندازی دوباره نشد: ' + e.message); });
            }, 600);
        });
    });
}

function stopDoh() {
    try { if (doh) doh.stop(); } catch (e) { /* gone */ }
    doh = null;
    dohPort = 0;
}

/**
 * The engine reports its counters only when asked (`STATS`), and the encrypted-DNS label is read
 * beside them: never asked, the page's «DNS رمزدار» stayed empty whenever the service in use was the
 * one remembered from last time.
 */
function startStats(p) {
    stopStats();
    // Once a second: the app's live traffic (traffic-feed.js, «ترافیک زنده») reads these counters
    // at that rhythm, and in «فقط پورت محلی» they are the only count of Direct's bytes there is.
    statsTimer = setInterval(() => {
        if (proc !== p) return stopStats();
        try { p.stdin.write('STATS\n'); } catch (e) { /* gone */ }
    }, 1000);
    if (statsTimer.unref) statsTimer.unref();
}

/** The engine's own cumulative byte counters, for traffic-feed.js (a counter source). */
function readTrafficCounters() { return { up: state.bytesUp, down: state.bytesDown }; }

function stopStats() {
    if (statsTimer) clearInterval(statsTimer);
    statsTimer = null;
}

/**
 * A TLS connection to `host`:443 through the engine, by name, the certificate checked: `onTls(t, finish)`
 * is called once the handshake is done, and the promise resolves with what `finish` is given (or
 * `fail` on any error and after `timeoutMs` in all).
 */
function tlsThroughEngine(host, timeoutMs, fail, onTls) {
    return new Promise((resolve) => {
        let done = false;
        let t = null;
        const finish = (v) => {
            if (done) return;
            done = true;
            try { if (t) t.destroy(); } catch (e) { /* gone */ }
            try { sock.destroy(); } catch (e) { /* gone */ }
            resolve(v);
        };
        const sock = net.connect(SOCKS_PORT, '127.0.0.1');
        sock.setTimeout(timeoutMs, () => finish(fail));
        sock.on('error', () => finish(fail));
        let step = 0;
        let got = Buffer.alloc(0);
        sock.on('connect', () => sock.write(Buffer.from([5, 1, 0])));
        sock.on('data', (d) => {
            got = Buffer.concat([got, d]);
            if (step === 0 && got.length >= 2) {
                if (got[0] !== 5 || got[1] !== 0) return finish(fail);
                got = got.slice(2);
                step = 1;
                const name = Buffer.from(host, 'ascii');
                sock.write(Buffer.concat([Buffer.from([5, 1, 0, 3, name.length]), name, Buffer.from([1, 187])]));
            }
            if (step === 1 && got.length >= 10) {
                if (got[1] !== 0) return finish(fail);
                step = 2;
                sock.removeAllListeners('data');
                t = tls.connect({ socket: sock, servername: host, timeout: timeoutMs }, () => {
                    if (t.authorized === false) return finish(fail);
                    onTls(t, finish);
                });
                t.on('error', () => finish(fail));
            }
        });
    });
}

/** A TLS handshake with `host` through the engine, by name, the certificate checked. */
function carries(host, timeoutMs = 10000) {
    return tlsThroughEngine(host, timeoutMs, false, (t, finish) => finish(true));
}

/** One small HTTPS GET through the engine (a browser's name: api.ip.sb refuses curl's): the body of a 200, or null. */
function getThroughEngine(host, pathName, timeoutMs = 8000) {
    return tlsThroughEngine(host, timeoutMs, null, (t, finish) => {
        let raw = '';
        t.setEncoding('utf8');
        t.on('data', (c) => { raw += c; if (raw.length > 65536) finish(null); });
        t.on('end', () => {
            const at = raw.indexOf('\r\n\r\n');
            if (at < 0 || !/^HTTP\/1\.[01] 200 /.test(raw)) return finish(null);
            const head = raw.slice(0, at).toLowerCase();
            let body = raw.slice(at + 4);
            if (/\ntransfer-encoding:\s*chunked/.test(head)) {
                // The chunk sizes out, the data kept: a geo answer is a few hundred bytes.
                let out = '', rest = body;
                for (;;) {
                    const nl = rest.indexOf('\r\n');
                    const size = nl < 0 ? NaN : parseInt(rest.slice(0, nl), 16);
                    if (!(size > 0)) break;
                    out += rest.substr(nl + 2, size);
                    rest = rest.slice(nl + 2 + size + 2);
                }
                body = out;
            }
            finish(body);
        });
        t.write(`GET ${pathName} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: Mozilla/5.0\r\nAccept: application/json\r\nConnection: close\r\n\r\n`);
    });
}

/**
 * The address sites see and its two-letter country, for the strip's «خروج از» (Android's «خروج از» card
 * sat on «در حال تشخیص…» without it, 2026-11-08). Direct Connection changes nothing about the address,
 * so it is this computer's own -- or that of a tunnel under it -- measured through the engine like any
 * site, so a lookup service the filter blocks by name still answers.
 */
async function measureExit() {
    for (const [host, p] of EXIT_LOOKUPS) {
        if (!proc) return null;
        const body = await getThroughEngine(host, p);
        if (!body) continue;
        try {
            const j = JSON.parse(body);
            const ip = String(j.ip || '').trim();
            if (!ip) continue;
            const cc = String(j.country_code || '').trim().toUpperCase();
            return { ip, country: /^[A-Z]{2}$/.test(cc) ? cc : null };
        } catch (e) { /* the next source */ }
    }
    return null;
}

/**
 * Encrypted DNS, then the engine, then the data path proven with a real handshake; resolves with
 * what the page needs. `logFn` and `onStatus` as the other fronts take them.
 */
async function startDirect(opts = {}, logFn, onStatus) {
    if (logFn) logCb = logFn;
    if (onStatus) onStatusCb = onStatus;
    if (proc) return { socksPort: SOCKS_PORT, already: true };
    if (!isInstalled()) throw new Error('فایل core/direct/shroudly-core.exe موجود نیست.');
    if (opts && (opts.technique || typeof opts.quicOff === 'boolean' || typeof opts.ipv4Only === 'boolean')) setSettings(opts);
    stopping = false;
    restarts = 0;
    told.clear();
    Object.assign(state, { running: true, connected: false, stage: 'starting', detail: 'راه‌اندازی موتور و DNS رمزدار', error: null, since: null, opened: 0, blocked: 0, blockedSiteOpens: null, egressRegion: null, exitIp: null });
    emit();

    // Which interface the engine's own connections leave through, past any tunnel of this app.
    outIf = await physicalInterface();
    if (outIf) log(`اتصال‌های موتور مستقیم از «${outIf.alias}» بیرون می‌روند، نه از داخل تونل`);

    // Encrypted DNS first, so the engine's first lookups have it; without it the engine falls back to plain DNS.
    try {
        const prev = readState();
        doh = new DohForwarder((level, msg) => { if (level === 'warning' || level === 'error') log(String(msg)); }, {
            preferredId: prev.dohRoute || null,
            onPreferred: (id) => { writeState({ dohRoute: id }); state.dns = String(id).split('-')[0]; emit(); },
        });
        dohPort = await doh.start(prev.dohPort || 0);
        writeState({ dohPort });
    } catch (e) {
        log('DNS رمزدار بالا نیامد؛ DNS معمولی به کار می‌رود (' + e.message + ')');
        stopDoh();
    }

    try {
        await spawnEngine();
        if (doh) doh.setSocksPort(SOCKS_PORT);
        state.stage = 'testing'; state.detail = 'آزمایش مسیر داده'; emit();
        let ok = false;
        for (const h of PROBES) { if (await carries(h)) { ok = true; break; } }
        if (!ok) throw new Error('موتور بالا آمد ولی حتی سایت‌های باز (گوگل، اپل، کلودفلر) هم از آن باز نشدند. اینترنت را بررسی کنید و دوباره وصل شوید.');
        Object.assign(state, { connected: true, stage: 'connected', detail: '', since: Date.now() });
        log('وصل شد: ترافیک مستقیم به خود سایت‌ها می‌رود');
        emit();
        // Where it comes out (the strip's «خروج از»), then whether a site the filter blocks by name
        // opens now — said once, in the log and the hero.
        (async () => {
            const exit = await measureExit().catch(() => null);
            if (!proc) return;
            if (exit) {
                state.exitIp = exit.ip;
                state.egressRegion = exit.country;
                emit();
            } else {
                log('نشانی خروج سنجیده نشد');
            }
            let opens = false;
            for (const h of BLOCKED_PROBES) { if (await carries(h, 12000)) { opens = true; break; } }
            if (!proc) return;
            state.blockedSiteOpens = opens;
            log(opens ? 'سایت‌های مسدود (یوتیوب، اینستاگرام) از این شبکه باز می‌شوند'
                : 'یوتیوب و اینستاگرام در آزمون نخست باز نشدند؛ موتور در اتصال‌های بعدی روش‌های دیگر را امتحان می‌کند و روشی را که کار کند به خاطر می‌سپارد. اگر پس از چند بار هم باز نشدند، فیلتر این شبکه آن‌ها را جز با نام هم می‌بندد و یکی از روش‌های دارای سرور لازم است.');
            emit();
        })();
        return { socksPort: SOCKS_PORT };
    } catch (e) {
        stopDirect();
        state.error = e.message;
        emit();
        throw e;
    }
}

function stopDirect() {
    const was = !!proc;
    stopping = true;
    stopStats();
    const p = proc;
    proc = null;
    if (p) {
        try { p.stdin.write('STOP\n'); } catch (e) { /* gone */ }
        try { p.stdin.end(); } catch (e) { /* gone */ }
        setTimeout(() => { try { p.kill(); } catch (e) { /* gone */ } }, 3000);
    }
    stopDoh();
    Object.assign(state, { running: false, connected: false, stage: '', detail: '', connsActive: 0, egressRegion: null, exitIp: null });
    if (was) log('قطع شد');
    emit();
    return was;
}

function getStatus() {
    const s = settings();
    return {
        running: state.running && !!proc,
        connected: state.connected && !!proc,
        stage: state.stage,
        detail: state.detail,
        error: state.error,
        since: state.since,
        technique: s.technique,
        quicOff: s.quicOff,
        ipv4Only: s.ipv4Only,
        opened: state.opened,
        blocked: state.blocked,
        connsActive: state.connsActive,
        bytesUp: state.bytesUp,
        bytesDown: state.bytesDown,
        dns: state.dns,
        blockedSiteOpens: state.blockedSiteOpens,
        learned: learnedCount(),
        // The exit is this computer's own address (there is no server), measured once connected.
        egressRegion: state.connected && proc ? state.egressRegion : null,
        exitIp: state.connected && proc ? state.exitIp : null,
        socksPort: SOCKS_PORT,
    };
}

function getLogs() { return logs.slice(); }

/**
 * The encrypted-DNS forwarder's UDP port on 127.0.0.1 while a session is up, else 0: the full tunnel
 * sends the machine's lookups there (server.js frontTunOptions), so they get the same block-page
 * refusal and the same choice of DoH service as the engine's own.
 */
function dohPortNow() { return proc && doh ? dohPort : 0; }

module.exports = {
    startDirect, stopDirect, isRunning, isInstalled, getStatus, getLogs, settings, setSettings, forget, carries,
    TECHNIQUES, SOCKS_PORT, binPath, dohPort: dohPortNow, readTrafficCounters,
};
