// Runs customer builds and customer services in their own Linux namespaces, without needing root.
// Each job gets:
//  - its own user id mapping (unprivileged)
//  - its own PID namespace, so it cannot see or read the environment of the server or of other jobs
//  - a minimal environment: platform secrets (DATABASE_URL, JWT_SECRET, Paystack) are never passed in
// If the host does not allow unprivileged namespaces, the sandbox turns OFF and the server says so in the logs.
const { spawn, spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const SHARED_NPM_CACHE = process.env.NPM_CACHE_DIR || path.join('/tmp', 'mh-npm-cache');
fs.mkdirSync(SHARED_NPM_CACHE, { recursive: true });
const NS_FLAGS = ['--user', '--map-root-user', '--pid', '--fork', '--kill-child', '--mount-proc'];

// Probe once at startup: can this host create the namespaces? If not, do not pretend we are isolated.
const PROBE = (() => {
  if (process.env.SANDBOX === '0') return false;
  try {
    const r = spawnSync('unshare', [...NS_FLAGS, '--', 'true'], { timeout: 8000 });
    return r.status === 0;
  } catch { return false; }
})();
const ENABLED = PROBE;

if (ENABLED) console.log('Sandbox: ON (customer jobs run in their own process namespace)');
else console.warn('SANDBOX OFF: this host does not allow unprivileged namespaces, so customer jobs are NOT isolated from each other.');

// Kept for compatibility with engine.js. Directories are plain folders in this mode.
function prepareDir(dir) { fs.mkdirSync(dir, { recursive: true }); }

// Start a customer command. `env` is merged onto a minimal base. Platform secrets are never passed.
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
  // One shared npm cache for all builds: packages already downloaded are reused, which makes installs much faster.
  merged.npm_config_cache = SHARED_NPM_CACHE;
  const opts = { cwd, env: merged, detached, stdio: ['ignore', 'pipe', 'pipe'] };
  if (ENABLED) return spawn('unshare', [...NS_FLAGS, '--', cmd, ...args], opts);
  return spawn(cmd, args, opts);
}

module.exports = { spawnJob, prepareDir, SANDBOX: ENABLED };
