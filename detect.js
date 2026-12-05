// Reads a repository and decides how to install, build, run and publish it, without the user typing anything.
// It looks at the whole file list (root and sub-folders such as frontend/, backend/, client/, server/, apps/*),
// reads package.json, lockfiles, Procfile, render.yaml, vercel.json and netlify.toml when they exist,
// and returns the settings that the New Project screen fills in.

const STATIC_FW = [
  ['vite', 'dist', 'Vite'], ['react-scripts', 'build', 'Create React App'], ['@vue/cli-service', 'dist', 'Vue CLI'],
  ['astro', 'dist', 'Astro'], ['@sveltejs/kit', 'build', 'SvelteKit'], ['parcel', 'dist', 'Parcel'],
  ['gatsby', 'public', 'Gatsby'], ['@11ty/eleventy', '_site', 'Eleventy']
];
const BOT_DEPS = ['@whiskeysockets/baileys', 'baileys', '@adiwajshing/baileys', 'whatsapp-web.js', 'telegraf', 'node-telegram-bot-api', 'grammy', 'discord.js', 'eris'];
const SKIP = /(^|\/)(node_modules|\.git|dist|build|out|coverage|\.next|\.cache|vendor|__pycache__|\.output)(\/|$)/;
const WEB_HINT = /(^|\/)(frontend|client|web|website|site|ui|dashboard|app)(\/|$)/i;
const API_HINT = /(^|\/)(backend|server|api|bot|worker)(\/|$)/i;
const STATIC_OUT = ['', 'public', 'dist', 'build', 'out', 'docs', '_site'];

const dirOf = p => { const i = p.lastIndexOf('/'); return i < 0 ? '' : p.slice(0, i); };
const join = (dir, rel) => (dir ? dir + '/' + rel : rel);
const cdTo = dir => (dir ? `cd ${dir} && ` : '');
const has = (deps, n) => Object.prototype.hasOwnProperty.call(deps, n);

function frameworkOf(pkg) {
  const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
  const fw = STATIC_FW.find(f => has(deps, f[0]));
  return { deps, fw: fw ? { outputDir: fw[1], name: fw[2] } : null };
}

// Find the folder whose package.json is the real application.
function pickApp(pkgs) {
  let best = null;
  for (const x of pkgs) {
    const { deps, fw } = frameworkOf(x.pkg);
    const sc = x.pkg.scripts || {};
    let score = 0;
    if (x.dir === '') score += 3;
    if (WEB_HINT.test(x.dir + '/')) score += 2;
    if (API_HINT.test(x.dir + '/')) score += 2;
    if (fw) score += 4;
    if (BOT_DEPS.some(b => has(deps, b))) score += 4;
    if (has(deps, 'next') || has(deps, 'express')) score += 3;
    if (sc.build) score += 1;
    if (sc.start) score += 1;
    if (!best || score > best.score || (score === best.score && x.dir.length < best.dir.length)) best = { ...x, score };
  }
  return best;
}

async function analyze(paths, readFile) {
  const files = paths.filter(p => !SKIP.test(p));
  const fileSet = new Set(files);
  const found = [];
  const notes = [];

  // 1. every package.json in the repository (up to 3 folders deep)
  const pkgPaths = files.filter(p => p.split('/').pop() === 'package.json' && p.split('/').length <= 4).slice(0, 8);
  const pkgs = [];
  for (const p of pkgPaths) {
    const txt = await readFile(p);
    if (!txt) continue;
    try { pkgs.push({ dir: dirOf(p), path: p, pkg: JSON.parse(txt) }); } catch { notes.push(`${p} is not valid JSON, so it was skipped.`); }
  }
  const app = pkgs.length ? pickApp(pkgs) : null;
  const dir = app ? app.dir : '';
  const pkg = app ? app.pkg : null;
  if (app) found.push(app.path);

  // 2. lockfile decides the install command
  const has2 = name => fileSet.has(join(dir, name));
  let install = 'npm install';
  if (has2('pnpm-lock.yaml')) install = 'npx --yes pnpm install';
  else if (has2('yarn.lock')) install = 'npx --yes yarn install';
  if (has2('pnpm-lock.yaml') || has2('yarn.lock') || has2('package-lock.json')) found.push(join(dir, has2('pnpm-lock.yaml') ? 'pnpm-lock.yaml' : has2('yarn.lock') ? 'yarn.lock' : 'package-lock.json'));

  const result = { kind: 'static', framework: 'Static HTML', installCmd: '', buildCmd: '', startCmd: '', outputDir: '.', exposeWeb: false, notes, found, appDir: dir };

  if (pkg) {
    const sc = pkg.scripts || {};
    const { deps, fw } = frameworkOf(pkg);
    const bot = BOT_DEPS.find(b => has(deps, b));
    const cd = cdTo(dir);
    result.installCmd = cd + install;
    result.buildCmd = sc.build ? cd + (install.startsWith('npx') ? install.split(' ').slice(0, 2).join(' ') + ' run build' : 'npm run build') : '';
    if (sc.build) found.push(join(dir, 'package.json') + ' (build script)');
    const startScript = sc.start ? cd + 'npm start' : '';
    if (has(deps, 'next')) {
      Object.assign(result, { kind: 'service', framework: 'Next.js', buildCmd: cd + 'npm run build', startCmd: cd + 'npm start', exposeWeb: true, outputDir: '' });
      notes.push('Next.js builds need about 2 GB of memory.');
    } else if (bot) {
      Object.assign(result, { kind: 'service', framework: 'Bot (' + bot + ')', startCmd: startScript || cd + 'node ' + (pkg.main || 'index.js'), exposeWeb: false, outputDir: '' });
    } else if (fw && !sc.start) {
      Object.assign(result, { framework: fw.name, outputDir: join(dir, fw.outputDir).replace(/\/$/, '') || '.' });
    } else if (sc.start && !fw) {
      Object.assign(result, { kind: 'service', framework: has(deps, 'express') ? 'Express' : 'Node.js', startCmd: startScript, exposeWeb: true, outputDir: '' });
    } else if (fw && sc.start) {
      Object.assign(result, { kind: 'service', framework: fw.name + ' + server', startCmd: startScript, exposeWeb: true, outputDir: '' });
    } else if (sc.build) {
      Object.assign(result, { framework: 'Static build', outputDir: join(dir, existingOut(files, dir)) });
    } else if (pkg.main) {
      Object.assign(result, { kind: 'service', framework: 'Node.js', startCmd: cd + 'node ' + pkg.main, exposeWeb: true, outputDir: '' });
    }
    if (dir) notes.push(`Found the app in "${dir}/" and set every command to run there.`);
  }

  // 3. static sites without package.json: find the folder that holds index.html
  if (result.kind === 'static' && !pkg) {
    const out = STATIC_OUT.find(d => fileSet.has(join(d, 'index.html')));
    if (out !== undefined) { result.outputDir = out || '.'; found.push(join(out, 'index.html')); }
    else notes.push('No index.html found. Set the Output Directory in the settings.');
  }

  // 4. platform files: they can override what we guessed
  const readIf = async name => (fileSet.has(name) ? await readFile(name) : null);
  const procfile = await readIf('Procfile');
  if (procfile) {
    const m = procfile.match(/^web:\s*(.+)$/m);
    found.push('Procfile');
    if (m && result.kind === 'service') { result.startCmd = m[1].trim(); result.exposeWeb = true; notes.push('Start command taken from Procfile.'); }
    else if (m) { result.startCmd = m[1].trim(); notes.push('The Procfile starts a server. This project is a static site, so it is published as a website. Choose Web service if you want the server to run.'); }
  }
  const render = await readIf('render.yaml');
  if (render) {
    const b = render.match(/buildCommand:\s*(.+)/), s = render.match(/startCommand:\s*(.+)/);
    if (b) result.buildCmd = b[1].trim();
    if (s) { result.startCmd = s[1].trim(); result.kind = 'service'; result.exposeWeb = true; }
    found.push('render.yaml');
  }
  const vercel = await readIf('vercel.json');
  if (vercel) {
    try {
      const v = JSON.parse(vercel);
      if (v.buildCommand) result.buildCmd = v.buildCommand;
      if (v.outputDirectory) { result.outputDir = v.outputDirectory; result.kind = 'static'; }
      found.push('vercel.json');
    } catch { notes.push('vercel.json is not valid JSON.'); }
  }
  const netlify = await readIf('netlify.toml');
  if (netlify) {
    const c = netlify.match(/command\s*=\s*"([^"]+)"/), p = netlify.match(/publish\s*=\s*"([^"]+)"/);
    if (c) result.buildCmd = c[1];
    if (p) { result.outputDir = p[1]; result.kind = 'static'; }
    found.push('netlify.toml');
  }

  if (!found.length) notes.push('Nothing recognised. Choose the project type and set the commands yourself.');
  result.found = [...new Set(found)];
  return result;
}

// The build folder that really exists under dir (dist, build, out, public, _site).
function existingOut(files, dir) {
  for (const d of ['dist', 'build', 'out', 'public', '_site']) {
    if (files.some(f => f.startsWith(join(dir, d) + '/') && f.endsWith('index.html'))) return d;
  }
  return 'dist';
}

module.exports = { analyze };
