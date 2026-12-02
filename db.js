// Data layer. With DATABASE_URL (Render Postgres) data is stored in a Postgres table.
// Without it a local JSON file is used (development only: Render free wipes local files).
// Everything is kept in memory for fast reads; changed documents are written back.
const fs = require('fs');
const path = require('path');

const DATA = path.resolve(process.env.DATA_DIR || path.join(__dirname, 'data'));
fs.mkdirSync(DATA, { recursive: true });
const FILE = path.join(DATA, 'db.json');
const COLS = ['users', 'projects', 'payments']; // arrays of documents, each with a unique string "id"

const db = { users: [], projects: [], payments: [], settings: {}, pending: {} };
let mode = 'json', pool = null, hashes = {}, kvHash = {}, timer = null, flushing = null, again = false;

// Render's internal database URL has no domain and needs no SSL; external hosts need SSL.
// Override with DATABASE_SSL=1 (force on) or DATABASE_SSL=0 (force off).
function sslFor(url) {
  if (process.env.DATABASE_SSL === '1') return { rejectUnauthorized: false };
  if (process.env.DATABASE_SSL === '0') return false;
  return /\.(render\.com|neon\.tech|supabase\.co)/.test(url) ? { rejectUnauthorized: false } : false;
}

const UPSERT = `INSERT INTO mh_docs (col, id, data) VALUES ($1, $2, $3)
                ON CONFLICT (col, id) DO UPDATE SET data = EXCLUDED.data`;

async function init() {
  if (process.env.DATABASE_URL) {
    const { Pool } = require('pg');
    pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: sslFor(process.env.DATABASE_URL), max: 5 });
    await pool.query(`CREATE TABLE IF NOT EXISTS mh_docs (
      col text NOT NULL, id text NOT NULL, data jsonb NOT NULL, PRIMARY KEY (col, id))`);
    for (const c of COLS) {
      const r = await pool.query('SELECT data FROM mh_docs WHERE col = $1', [c]);
      db[c] = r.rows.map(x => x.data);
      hashes[c] = new Map(db[c].map(x => [x.id, JSON.stringify(x)]));
    }
    for (const k of ['settings', 'pending']) {
      const r = await pool.query('SELECT data FROM mh_docs WHERE col = $1 AND id = $2', ['kv', k]);
      db[k] = r.rows[0] ? r.rows[0].data : {};
      kvHash[k] = JSON.stringify(db[k]);
    }
    mode = 'postgres';
  } else if (fs.existsSync(FILE)) {
    Object.assign(db, JSON.parse(fs.readFileSync(FILE, 'utf8')));
  }
  return mode;
}

async function flushPostgres() {
  const client = await pool.connect();
  const nextHashes = {}, nextKv = {};
  try {
    await client.query('BEGIN');
    for (const c of COLS) {
      const prev = hashes[c], next = new Map(), seen = new Set();
      for (const doc of db[c]) {
        seen.add(doc.id);
        const h = JSON.stringify(doc);
        next.set(doc.id, h);
        if (prev.get(doc.id) !== h) await client.query(UPSERT, [c, doc.id, doc]);
      }
      for (const id of prev.keys()) {
        if (!seen.has(id)) await client.query('DELETE FROM mh_docs WHERE col = $1 AND id = $2', [c, id]);
      }
      nextHashes[c] = next;
    }
    for (const k of ['settings', 'pending']) {
      const h = JSON.stringify(db[k]);
      if (h !== kvHash[k]) await client.query(UPSERT, ['kv', k, db[k]]);
      nextKv[k] = h;
    }
    await client.query('COMMIT');
    // remember what is saved only after the transaction succeeded
    Object.assign(hashes, nextHashes);
    Object.assign(kvHash, nextKv);
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
}

function flushJson() {
  const tmp = FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db));
  fs.renameSync(tmp, FILE);
}

async function flush() {
  if (flushing) { again = true; return flushing; }
  flushing = (async () => {
    try { if (mode === 'postgres') await flushPostgres(); else flushJson(); }
    catch (e) { console.error('DB write failed (will retry):', e.message); again = true; }
    flushing = null;
    if (again) { again = false; setTimeout(save, 2000); }
  })();
  return flushing;
}

function save() { clearTimeout(timer); timer = setTimeout(flush, 300); }
async function close() { clearTimeout(timer); await flush(); if (flushing) await flushing; if (pool) await pool.end(); }

module.exports = { db, save, flush, close, init, DATA, mode: () => mode };
