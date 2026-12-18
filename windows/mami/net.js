// --- «مامی»: the HTTP layer of the control plane ---------------------------------------------------
//
// Every request the control plane makes (the two dead-drop documents, device registration, the catalog,
// the remote config, the hive list) goes through `request()` here, for the same reasons argo-pool.js uses
// curl: on this app's Windows machines Node's own resolver is unreliable (c-ares times out per name,
// `dns.lookup` takes 11 s to say NXDOMAIN), and a request has to be able to leave through whatever the
// user switched on — Google Docs, GitHub and the control host are all filtered on some lines.
//
// Path order: the route the app asks for (setRoute: the live Xray's SOCKS port, else the Windows
// proxy another engine set, else straight — a full tunnel carries a "straight" request anyway); if the
// route did not even connect (curl exit code ≠ 0 and no HTTP status), once more straight.
//
// Never throws: a transport failure is `{ code: 0, error }`, so callers decide what a failure means.

'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { execFile } = require('child_process');

const CURL = fs.existsSync('C:\\Windows\\System32\\curl.exe') ? 'C:\\Windows\\System32\\curl.exe' : 'curl';

let routeOf = async () => null;            // → { kind: 'socks' | 'http', addr: 'host:port', label }
/** The app tells us which way out is currently open (server.js decides; this file knows nothing of Xray). */
function setRoute(fn) { routeOf = typeof fn === 'function' ? fn : async () => null; }

function parseHead(raw) {
    // `-L` leaves one header block per hop; the last one is the answer.
    const blocks = String(raw || '').split(/\r?\n\r?\n/).map((b) => b.trim()).filter((b) => /^HTTP\//i.test(b));
    const last = blocks[blocks.length - 1] || '';
    const lines = last.split(/\r?\n/);
    const code = parseInt((/^HTTP\/[\d.]+\s+(\d{3})/i.exec(lines[0]) || [])[1], 10) || 0;
    const headers = {};
    for (const l of lines.slice(1)) {
        const i = l.indexOf(':');
        if (i > 0) headers[l.slice(0, i).trim().toLowerCase()] = l.slice(i + 1).trim();
    }
    return { code, headers };
}

function curlOnce({ url, method, headers, body, timeoutMs, maxBytes, via, insecure, follow }) {
    return new Promise((resolve) => {
        const t0 = Date.now();
        const hdrFile = path.join(os.tmpdir(), 'mami-' + crypto.randomBytes(6).toString('hex') + '.hdr');
        // The dead-drop documents redirect (Google's export); the control host is called with redirects
        // off, as the original's HttpsURLConnection is (xf.java).
        const args = ['-s', '-S'].concat(follow === false ? [] : ['-L', '--max-redirs', '4']).concat(['--compressed', '-m', String(Math.max(2, Math.ceil(timeoutMs / 1000))),
            '--connect-timeout', String(Math.max(2, Math.ceil(Math.min(timeoutMs, 10000) / 1000))),
            '--max-filesize', String(maxBytes), '-D', hdrFile, '-X', method]);
        if (insecure) args.push('-k');
        for (const [k, v] of Object.entries(headers || {})) args.push('-H', `${k}: ${v}`);
        if (via && via.kind === 'socks') args.push('--socks5-hostname', via.addr);
        else if (via && via.kind === 'http') args.push('-x', 'http://' + via.addr);
        else args.push('--noproxy', '*');
        const hasBody = body != null && method !== 'GET' && method !== 'HEAD';
        if (hasBody) args.push('--data-binary', '@-');
        args.push(url);
        const child = execFile(CURL, args, { windowsHide: true, timeout: timeoutMs + 4000, maxBuffer: maxBytes + 65536, encoding: 'buffer' }, (err, out, errOut) => {
            let head = { code: 0, headers: {} };
            try { head = parseHead(fs.readFileSync(hdrFile, 'latin1')); } catch (e) { /* no header file: the connection never opened */ }
            try { fs.unlinkSync(hdrFile); } catch (e) { /* already gone */ }
            const bodyBuf = Buffer.isBuffer(out) ? out : Buffer.from(out || '');
            resolve({
                code: head.code, headers: head.headers, body: bodyBuf, ms: Date.now() - t0,
                error: head.code ? '' : String((errOut && errOut.toString('utf8')) || (err && err.message) || 'no answer').trim().slice(0, 200),
                via: via ? via.label || via.kind : 'direct',
            });
        });
        if (hasBody) { try { child.stdin.end(Buffer.isBuffer(body) ? body : Buffer.from(String(body))); } catch (e) { /* curl died first */ } }
    });
}

/**
 * @param {{ url:string, method?:string, headers?:object, body?:string|Buffer, json?:any, timeoutMs?:number,
 *           maxBytes?:number, direct?:boolean, insecure?:boolean }} o
 * @returns {Promise<{ code:number, headers:object, body:Buffer, text:string, json:any, ms:number, error:string, via:string }>}
 */
async function request(o) {
    const headers = Object.assign({}, o.headers);
    let body = o.body;
    if (o.json !== undefined) { body = JSON.stringify(o.json); if (!Object.keys(headers).some((k) => k.toLowerCase() === 'content-type')) headers['Content-Type'] = 'application/json'; }
    const spec = {
        url: o.url, method: String(o.method || (body != null ? 'POST' : 'GET')).toUpperCase(), headers, body,
        timeoutMs: o.timeoutMs || 15000, maxBytes: o.maxBytes || 2 * 1024 * 1024, insecure: !!o.insecure, follow: o.follow !== false,
    };
    let via = null;
    if (!o.direct) { try { via = await routeOf(); } catch (e) { via = null; } }
    let r = await curlOnce(Object.assign({ via }, spec));
    if (!r.code && via) r = await curlOnce(Object.assign({ via: null }, spec));   // the route did not even connect
    r.text = r.body.toString('utf8');
    r.json = null;
    if (r.text && /^[\s]*[{[]/.test(r.text)) { try { r.json = JSON.parse(r.text); } catch (e) { /* not JSON */ } }
    return r;
}

module.exports = { request, setRoute, parseHead };
