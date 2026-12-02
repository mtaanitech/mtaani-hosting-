// Runs customer builds and customer services with reduced privileges.
// 1. Customer processes get only a small allow-list of environment variables (never the platform secrets).
// 2. When the server runs as root, each project gets its own system user id. Processes of one project cannot
//    read the environment or files of another project. Linux hides /proc/<pid>/environ from other users.
const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const ENABLED = typeof process.getuid === 'function' && process.getuid() === 0 && process.env.SANDBOX !== '0';
const BASE_UID = 20000, UID_SPAN = 40000; // project user ids live in 20000..59999, away from real system users

function uidFor(id) {
  const h = crypto.createHash('sha256').update(String(id)).digest();
  return BASE_UID + (h.readUInt32BE(0) % UID_SPAN);
}

// Create a directory that belongs to the project's user, so its build can write there.
function prepareDir(dir, id) {
  fs.mkdirSync(dir, { recursive: true });
  if (ENABLED && id) {
    const u = uidFor(id);
    try { fs.chownSync(dir, u, u); fs.chmodSync(dir, 0o750); } catch (e) { console.error('sandbox chown failed:', e.message); }
  }
}

// Start a customer command. `env` is merged onto a minimal, safe base. Platform secrets are never passed.
function spawnJob(cmd, args, { cwd, env = {}, detached = true, id } = {}) {
  const merged = {
    PATH: process.env.PATH,
    LANG: 'C.UTF-8',
    CI: 'true',
    FORCE_COLOR: '0',
    npm_config_fund: 'false',
    npm_config_audit: 'false',
    npm_config_update_notifier: 'false',
    ...env
  };
  let uid;
  if (id) {
    uid = uidFor(id);
    const cache = path.join('/tmp', 'mh-npm', String(uid));
    fs.mkdirSync(cache, { recursive: true });
    if (ENABLED) { try { fs.chownSync(cache, uid, uid); } catch {} }
    merged.npm_config_cache = cache; // npm cache must be writable by the project's user
  }
  const opts = { cwd, env: merged, detached, stdio: ['ignore', 'pipe', 'pipe'] };
  if (ENABLED && uid !== undefined) { opts.uid = uid; opts.gid = uid; }
  return spawn(cmd, args, opts);
}

if (!ENABLED) console.warn('SANDBOX OFF: customer builds run as the server user. Check that the server runs as root on your host.');
else console.log('Sandbox: ON (each project runs as its own system user)');

module.exports = { spawnJob, prepareDir, uidFor, SANDBOX: ENABLED };
