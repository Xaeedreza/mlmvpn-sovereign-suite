// --- «مامی»: what is kept on disk (~/.mlmvpn/mami) ----------------------------------------------------
//
//   state.json     the control host that was last found, the device's tokens, the clock offset, the user's
//                  choices (method, routing mode), the last catalog revision and when it was fetched
//   identity.json  this device: its id and the RSA key pair the catalog is sealed to
//   catalog.json   the last catalog that opened (servers), so a start does not wait on the network
//   hive.json      the last list of «لیون» bridges
//   exclusive.json the bridge blocks the user pasted for «اختصاصی»
//
// Writes are atomic (temp file + rename): a crash mid-write must not leave half a key pair behind —
// a device whose key is lost can no longer open its catalog and has to register again.

'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');

let DIR = path.join(os.homedir(), '.mlmvpn', 'mami');

/** Tests point this at a temp folder; the app never calls it. */
function setDir(d) { DIR = d; }
const dir = () => DIR;
const file = (name) => path.join(DIR, name);

function readJson(name, fallback) {
    try { return JSON.parse(fs.readFileSync(file(name), 'utf8')); } catch (e) { return fallback; }
}

function writeJson(name, value) {
    fs.mkdirSync(DIR, { recursive: true });
    const target = file(name);
    const tmp = target + '.' + process.pid + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(value, null, 1));
    fs.renameSync(tmp, target);
}

module.exports = { setDir, dir, file, readJson, writeJson };
