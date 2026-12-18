// --- «مامی»: finding the control host — the dead drop -------------------------------------------------
//
// Nothing in the app names a server. The control host is read, at run time, out of two public documents:
//
//   • a Google Doc, as plain text (export?format=txt)
//   • a file in a public GitHub repository (raw.githubusercontent.com)
//
// Both are Lorem-Ipsum filler, and the domain sits inside one line of it. Both are read at once and the
// first answer that holds a valid domain wins. Read from the original app's own classes (hg2 = the GET,
// e22 = the two addresses, tn0 = the pattern and the check) — every constant below is theirs.
//
//   GET  200 only · no cache · body over 512 KiB is an error (hg2.m5651b; the app waits 6 s for connect
//        and 6 s to read — here the request layer is given a little more, because it often leaves
//        through a proxy)
//   text: U+00A0 → space, split on \n and \r; per line: trim, drop trailing dots, then
//        volutpat. <label> Ut wisi enim … commodo consequat. [.]<tld>$
//        domain = lower(label + "." + tld); it must be ≤ 253 long, whole-match
//        (?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24} and not end in ".invalid"
//
// `request` is injected (net.request by default), so a test never touches the network.

'use strict';

const SOURCES = [
    { id: 'gdocs', label: 'Google Docs', url: 'https://docs.google.com/document/d/1jqH4YHTkBy-6m6Mdmw8LqQHESgLjOdlJv7XoXxgZuvI/export?format=txt' },
    { id: 'github', label: 'GitHub', url: 'https://raw.githubusercontent.com/YamYamVPN/refactored-barnacle/refs/heads/main/LOREM' },
];

// Java's \s is [ \t\n\x0B\f\r] — JS's also takes Unicode spaces, so the class is written out.
const WS = '[ \\t\\n\\x0B\\f\\r]';
const LINE_RE = new RegExp('volutpat\\.' + WS + '+([A-Za-z0-9.-]{1,200})' + WS + '+Ut wisi enim\\b.*\\bcommodo consequat\\.' + WS + '+\\.?([A-Za-z]{2,24})$');
const HOST_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/;
const MAX_BODY = 524288;

const isValidHost = (h) => typeof h === 'string' && h.length <= 253 && HOST_RE.test(h) && !h.endsWith('.invalid');

/** The domain a document hides, or null. First line that matches AND passes the check wins. */
function extractDomain(text) {
    const flat = String(text == null ? '' : text).replace(/ /g, ' ');
    for (const raw of flat.split(/[\n\r]/)) {
        const line = raw.trim().replace(/\.+$/, '');
        const m = LINE_RE.exec(line);
        if (!m) continue;
        const host = (m[1] + '.' + m[2]).toLowerCase();
        if (isValidHost(host)) return host;
    }
    return null;
}

async function fetchSource(source, request, { timeoutMs = 12000 } = {}) {
    const t0 = Date.now();
    const base = { source: source.id, label: source.label };
    try {
        const r = await request({ url: source.url, headers: { 'Cache-Control': 'no-cache' }, timeoutMs, maxBytes: MAX_BODY + 8192 });
        const ms = Date.now() - t0;
        if (r.code !== 200) return Object.assign(base, { ok: false, ms, error: r.code ? 'HTTP ' + r.code : (r.error || 'no answer') });
        if (r.body.length > MAX_BODY) return Object.assign(base, { ok: false, ms, error: 'document too large' });
        const host = extractDomain(r.text);
        return host ? Object.assign(base, { ok: true, ms, host }) : Object.assign(base, { ok: false, ms, error: 'no domain in the document' });
    } catch (e) {
        return Object.assign(base, { ok: false, ms: Date.now() - t0, error: e.message });
    }
}

/**
 * Both sources at once; resolves with the FIRST valid domain (the other keeps running and its result is
 * still pushed into `results`, so a caller that looks a moment later sees whether they agree).
 * @returns {Promise<{ ok:boolean, host:string|null, source:string|null, ms:number, results:object[] }>}
 */
function resolve(opts = {}) {
    const request = opts.request || require('./net').request;
    const sources = opts.sources || SOURCES;
    return new Promise((done) => {
        const results = [];
        const t0 = Date.now();
        let pending = sources.length;
        let finished = false;
        if (!pending) return done({ ok: false, host: null, source: null, ms: 0, results });
        for (const s of sources) {
            fetchSource(s, request, opts).then((r) => {
                results.push(r);
                pending--;
                if (finished) return;
                if (r.ok) { finished = true; done({ ok: true, host: r.host, source: r.source, ms: Date.now() - t0, results }); }
                else if (!pending) { finished = true; done({ ok: false, host: null, source: null, ms: Date.now() - t0, results }); }
            });
        }
    });
}

module.exports = { SOURCES, LINE_RE, HOST_RE, MAX_BODY, isValidHost, extractDomain, fetchSource, resolve };
