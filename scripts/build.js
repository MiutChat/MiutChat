#!/usr/bin/env node
'use strict';

const fs    = require('fs');
const path  = require('path');
const zlib  = require('zlib');
const crypto= require('crypto');
const { spawnSync } = require('child_process');

const ROOT   = path.resolve(__dirname, '..');
const DIST   = path.join(ROOT, 'dist');
const isProd  = process.env.NODE_ENV !== 'development';
// --debug: minifies (to catch any minification-specific issues) but keeps
// console.* calls and debugger statements so _log() output reaches DevTools.
// Use: node build.js --debug
// Deploy this build to Cloudflare to diagnose production-only permission errors.
const isDebug = process.argv.includes('--debug');
const START  = Date.now();
const ESB    = path.join(ROOT, 'node_modules/.bin/esbuild');

const { getVersion } = require('./version.js');
// Single source of truth for the app version — see version.js. build.js only
// READS it here; the automatic bump itself happens in the GitHub Action at
// .github/workflows/bump-version.yml, which commits the new number back to
// the repo on every push. (An earlier version of this file tried bumping
// during the build itself — that didn't persist across separate CI builds,
// see version.js for why.) Every file below that shows/embeds a version
// gets THIS value stamped in, so they can never drift out of sync again.
const VERSION = getVersion();

const C = { reset:'\x1b[0m',bold:'\x1b[1m',green:'\x1b[32m',teal:'\x1b[36m',red:'\x1b[31m',gray:'\x1b[90m',yellow:'\x1b[33m' };
const log = (tag, msg, col) => {
  col = col||C.teal;
  const ts = ((Date.now()-START)/1000).toFixed(2).padStart(5);
  process.stdout.write(C.gray+'['+ts+'s]'+C.reset+' '+col+C.bold+tag.padEnd(10)+C.reset+' '+msg+'\n');
};
const die = msg => { log('ERROR', msg, C.red); process.exit(1); };

if (!fs.existsSync(ESB)) die('esbuild not found — run: npm install');

const SOURCE_ROOTS = ['src', 'public', 'config'];
const SOURCE_SKIP_DIRS = new Set(['icons', 'learn']);
const SOURCE_INDEX = new Map();
(function indexSources() {
  const walk = dir => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) { if (!SOURCE_SKIP_DIRS.has(e.name)) walk(p); continue; }
      if (e.name.startsWith('.')) continue;
      if (SOURCE_INDEX.has(e.name)) die('duplicate source file name: ' + path.relative(ROOT, SOURCE_INDEX.get(e.name)) + ' and ' + path.relative(ROOT, p));
      SOURCE_INDEX.set(e.name, p);
    }
  };
  for (const r of SOURCE_ROOTS) if (fs.existsSync(path.join(ROOT, r))) walk(path.join(ROOT, r));
})();
const srcPath = name => (!name.includes('/') && SOURCE_INDEX.get(name)) || path.join(ROOT, name);

if (fs.existsSync(DIST)) fs.rmSync(DIST, { recursive: true, force: true });
fs.mkdirSync(path.join(DIST, 'functions', 'api'), { recursive: true });
log('CLEAN', 'dist/ wiped');
log('VERSION', VERSION + '  (bumped by the GitHub Action on push, not by this build step)');

// TEMPORARY: console/debugger dropping is disabled outright right now so
// the [MIUT ...] diagnostic logging added to track down the "access
// denied" / "room not found" reports is guaranteed visible in whatever
// build Cloudflare actually deploys — not just in a local `--debug` build,
// since the real deploy pipeline doesn't pass that flag. Re-enable the
// commented-out line below once the current investigation is done; the
// --debug flag mechanism (isDebug, above) still works as a scoped
// alternative to leaving this on permanently.
const baseFlags =
  '--bundle=false --minify --minify-whitespace --minify-identifiers --minify-syntax'+
  ' --tree-shaking=true --charset=utf8'+
  // (isProd && !isDebug ? ' --drop:console --drop:debugger' : '')+
  ''+
  (!isProd ? ' --sourcemap=inline' : '');

// Derived from baseFlags itself, not a separate isProd/isDebug guess — the
// previous version of this line hardcoded its message from those flags
// directly, so when console-dropping was disabled above without updating
// this line too, it kept reporting "console stripped" on every deploy
// while console output was, in fact, fully intact. Reading the real flag
// string means this can't silently drift out of sync again.
const _consoleDropped = / --drop:console\b/.test(baseFlags);
log('MODE', (isProd ? 'production' : 'development') + (_consoleDropped ? ' (console stripped)' : ' (console kept)'), _consoleDropped ? C.yellow : C.green);

function run(cmd) {
  const r = spawnSync(cmd, { shell:true, stdio:['ignore','pipe','pipe'] });
  if (r.status !== 0) die('esbuild:\n'+(r.stderr||r.stdout||Buffer.alloc(0)).toString().slice(0,800));
  return (r.stdout||Buffer.alloc(0)).toString();
}

function sha256(data) { return 'sha256-'+crypto.createHash('sha256').update(data).digest('base64'); }

function stripBlockComments(src) {
  return src
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/\n{3,}/g, '\n')
    .replace(/^\s*\n/gm, '')
    .trimStart();
}

function prepTmp(relPath, transform) {
  let txt = fs.readFileSync(srcPath(relPath), 'utf8');
  if (transform) txt = transform(txt);
  txt = stripBlockComments(txt);
  const tmp = path.join(ROOT, '_tmp_'+path.basename(relPath));
  fs.writeFileSync(tmp, txt, 'utf8');
  return tmp;
}

// Lazy modules get flattened to ROOT/_tmp_<name>.js before bundling (see
// prepTmp above), so esbuild resolves any `from './sibling.js'` (or
// `from '../../some/dir/sibling.js'`) import in them against ROOT/, not
// the module's real source directory. Without this, a lazy module
// importing a local (non-app.js) sibling — same directory or not — fails
// bundling with "Could not resolve '...'" even though the file exists;
// it's just not sitting where the flattened tmp copy's relative import
// now points. Rewrites every such import to the sibling's flat basename
// (e.g. '../../crypto/b64.js' -> './b64.js') and copies that sibling to
// ROOT/<basename>.js to match, so esbuild's bundler can find it. Returns
// the (possibly rewritten) text and the copied paths, so the caller can
// write the former back to the tmp file and register the latter for the
// usual tmp cleanup. Sibling basenames must stay unique across src/ for
// this to work — same requirement SOURCE_INDEX already relies on.
function copyLocalSiblingImports(txt, excludeFile) {
  const re = /from\s+'((?:\.\.?\/)[\w./-]*\.js)'/g;
  const copied = [];
  const rewrittenTxt = txt.replace(re, (whole, relPath) => {
    const name = path.basename(relPath);
    if (name === excludeFile) return whole; // externalized target (e.g. app.min.js) — never a real source file
    const dest = path.join(ROOT, name);
    if (!fs.existsSync(dest)) {
      fs.copyFileSync(srcPath(name), dest);
      copied.push(dest);
    }
    return `from './${name}'`;
  });
  return { rewrittenTxt, copied };
}

function fmt(b) { return (b/1024).toFixed(1)+' KB'; }
function pct(o,n) { return C.green+'-'+(((o-n)/o)*100).toFixed(0)+'%'+C.reset; }

function copyDir(src, dest) {
  if (!fs.existsSync(src)) return;
  fs.mkdirSync(dest, { recursive: true });
  for (const f of fs.readdirSync(src)) {
    const s=path.join(src,f), d=path.join(dest,f);
    fs.statSync(s).isDirectory() ? copyDir(s,d) : fs.copyFileSync(s,d);
  }
}

function compress(fp) {
  const d = fs.readFileSync(fp);
  fs.writeFileSync(fp+'.gz', zlib.gzipSync(d, { level:9 }));
  fs.writeFileSync(fp+'.br', zlib.brotliCompressSync(d, {
    params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 11 }
  }));
}

const tmps = [];
const sri  = {};

log('BUILD JS', 'browser bundles');
const JS_JOBS = [
  ['db-manager.js',          'db-manager.min.js',          'es2020'],
  ['crypto-engine.js',       'crypto-engine.min.js',       'es2020'],
  ['crypto-bridge.js',       'crypto-bridge.min.js',       'es2020'],
  ['placeholder-rotator.js', 'placeholder-rotator.min.js', 'es2017'],
  ['security.js',            'security.min.js',            'es2020'],
  ['screen-transition.js',   'screen-transition.min.js',   'es2020'],
  ['self-heal.js',           'self-heal.min.js',           'es2020'],
  ['qr.js',                  'qr.min.js',                  'es2020'],
  ['domain-lock.js',         'domain-lock.min.js',         'es5'],
];
const APP_CHUNKS = [];
{
  const stampApp = t => {
    t = t.replace(/const APP_VERSION\s*=\s*'[^']*';/, `const APP_VERSION = '${VERSION}';`);
    if (isDebug) t = t.replace(
      "const APP_VERSION = '" + VERSION + "';",
      "const APP_VERSION = '" + VERSION + "';" + "\nconst MIUT_DEBUG_BUILD = true;"
    );
    return t;
  };
  const LAZY_MODULES = ['file-transfer.js', 'feedback.js', 'announcement.js', 'moderation.js'];
  const chunkNames = {};
  for (const mod of LAZY_MODULES) {
    if (!fs.existsSync(srcPath(mod))) continue;
    const modTmp = prepTmp(mod, t => t.replace(/from\s+'\.{1,2}\/app\.js'/g, "from './app.min.js'"));
    tmps.push(modTmp);
    const { rewrittenTxt, copied } = copyLocalSiblingImports(fs.readFileSync(modTmp, 'utf8'), 'app.min.js');
    fs.writeFileSync(modTmp, rewrittenTxt, 'utf8');
    tmps.push(...copied);
    const modOut = path.join(DIST, '_lazy_build.js');
    run(ESB+' '+modTmp+' '+baseFlags.replace('--bundle=false', '--bundle --format=esm')+
        ' --external:./app.min.js --target=es2020 --platform=browser --outfile='+modOut);
    const body = fs.readFileSync(modOut);
    const name = 'lz-' + path.basename(mod, '.js') + '-' + crypto.createHash('sha256').update(body).digest('hex').slice(0, 10) + '.js';
    fs.renameSync(modOut, path.join(DIST, name));
    chunkNames[mod] = name;
    APP_CHUNKS.push(name);
  }
  const tmp = prepTmp('app.js', t => {
    t = stampApp(t);
    for (const [mod, name] of Object.entries(chunkNames)) {
      const ref = "./lazy/" + mod;
      if (!t.includes(ref)) die("app.js has no '" + ref + "' import to point at the built chunk");
      t = t.split(ref).join("./" + name);
    }
    return t;
  });
  tmps.push(tmp);
  const orig = fs.statSync(srcPath('app.js')).size;
  run(ESB+' '+tmp+' '+baseFlags+' --target=es2020 --platform=browser --outfile='+DIST+'/app.min.js');
  const min = fs.statSync(DIST+'/app.min.js').size;
  log('  js', 'app.js  '+fmt(orig)+' -> '+fmt(min)+' '+pct(orig,min));
  for (const [mod, name] of Object.entries(chunkNames)) log('  chunk', mod+' -> '+name+'  '+fmt(fs.statSync(DIST+'/'+name).size)+' (lazy)');
}

for (const [inp, out, tgt] of JS_JOBS) {
  if (!fs.existsSync(srcPath(inp))) { log('  skip', inp+' not found', C.yellow); continue; }
  // app.js declares `const APP_VERSION = '...'` — stamp the unified VERSION
  // in at build time so it's never hand-edited out of sync (see version.js).
  // crypto-bridge.js loads its worker by the UNMINIFIED filename at
  // runtime (`new Worker('crypto-worker.js')`) — that file is only ever
  // emitted here as crypto-worker.min.js (see the worker build step
  // below), so without this rewrite every production load 404s on
  // crypto-worker.js, the worker never initializes, and every encrypt/
  // decrypt call that goes through it fails with "Worker error:
  // undefined" — which looks exactly like a corrupted/undecryptable
  // message but is actually just a missing file.
  const versionTransform = inp === 'app.js'
    ? t => {
        t = t.replace(/const APP_VERSION\s*=\s*'[^']*';/, `const APP_VERSION = '${VERSION}';`);
        // Stamp a MIUT_DEBUG_BUILD constant so the app can surface a visual
        // indicator that this is a debug build (avoids accidentally leaving
        // debug builds in production unnoticed).
        if (isDebug) t = t.replace(
          "const APP_VERSION = '" + VERSION + "';",
          "const APP_VERSION = '" + VERSION + "';" + "\nconst MIUT_DEBUG_BUILD = true;"
        );
        return t;
      }
    : inp === 'crypto-bridge.js'
    ? t => t.replace(/'crypto-worker\.js'/g, "'crypto-worker.min.js'").replace(/"crypto-worker\.js"/g, '"crypto-worker.min.js"')
    : undefined;
  const tmp = prepTmp(inp, versionTransform); tmps.push(tmp);
  const orig = fs.statSync(srcPath(inp)).size;
  run(ESB+' '+tmp+' '+baseFlags+' --target='+tgt+' --platform=browser --outfile='+DIST+'/'+out);
  const min = fs.statSync(DIST+'/'+out).size;
  log('  js', inp+'  '+fmt(orig)+' -> '+fmt(min)+' '+pct(orig,min));
}

log('BUILD SW', 'service worker');
const swFiles = [
  ['sw.js', 'sw.min.js', 'es2020'],
];
for (const [inp, out, tgt] of swFiles) {
  if (!fs.existsSync(srcPath(inp))) { log('  skip', inp, C.yellow); continue; }
  const tmp = prepTmp(inp, t => t
    .replace(/const SW_VERSION\s*=\s*'[^']*';/, `const SW_VERSION = '${VERSION}';`)
    .replace("BASE + 'offline.html',", "BASE + 'offline.html',"+APP_CHUNKS.map(c => " BASE + '"+c+"',").join('')));
  tmps.push(tmp);
  const orig = fs.statSync(srcPath(inp)).size;
  run(ESB+' '+tmp+' '+baseFlags+' --target='+tgt+' --platform=browser --outfile='+DIST+'/'+out);
  const min = fs.statSync(DIST+'/'+out).size;
  log('  sw', inp+'  '+fmt(orig)+' -> '+fmt(min)+' '+pct(orig,min));
}

const brTmp = prepTmp('sw-bridge.js', t =>
  t.replace(/'sw\.js'/g,"'sw.min.js'").replace(/"sw\.js"/g,'"sw.min.js"')
   .replace(/'crypto-engine\.js'/g,"'crypto-engine.min.js'")
);
tmps.push(brTmp);
run(ESB+' '+brTmp+' '+baseFlags+' --target=es2017 --platform=browser --outfile='+DIST+'/sw-bridge.min.js');
log('  sw', 'sw-bridge.js -> sw-bridge.min.js');

if (fs.existsSync(srcPath('crypto-worker.js'))) {
  const cwTmp = prepTmp('crypto-worker.js', t =>
    t.replace(/'crypto-engine\.js'/g,"'crypto-engine.min.js'")
  );
  tmps.push(cwTmp);
  run(ESB+' '+cwTmp+' '+baseFlags+' --target=es2020 --platform=browser --outfile='+DIST+'/crypto-worker.min.js');
  log('  worker', 'crypto-worker.js -> crypto-worker.min.js');
}

log('BUILD CSS', 'style.css');
const cssTmp = prepTmp('style.css'); tmps.push(cssTmp);
const cssO = fs.statSync(srcPath('style.css')).size;
run(ESB+' '+cssTmp+' --bundle=false --minify --outfile='+DIST+'/style.min.css');
const cssM = fs.statSync(DIST+'/style.min.css').size;
log('  css', fmt(cssO)+' -> '+fmt(cssM)+' '+pct(cssO,cssM));

log('BUILD CF', 'edge functions');
const CF_JOBS = [
  'functions/api/rate-limit.js',
  'functions/api/csp-report.js',
  'functions/api/health.js',
  'functions/api/canary.js',
  'functions/api/notify.js',
];
for (const f of CF_JOBS) {
  if (!fs.existsSync(path.join(ROOT, f))) continue;
  // health.js reports its own baked-in BUILD_VERSION constant rather than
  // an env var (see the comment in that file for why env.MIUT_VERSION is
  // unreliable here) — stamp the real version into that literal.
  const versionTransform = f.endsWith('health.js')
    ? t => t.replace(/const BUILD_VERSION\s*=\s*'[^']*';/, `const BUILD_VERSION = '${VERSION}';`)
    : undefined;
  const tmp = prepTmp(f, versionTransform); tmps.push(tmp);
  run(ESB+' '+tmp+' --bundle=false --minify --platform=neutral --format=esm --target=es2020 --outfile='+DIST+'/'+f);
  log('  cf', f.replace('functions/api/',''));
}

log('HASH', 'SRI sha256');
const SRI_FILES = [
  'app.min.js','db-manager.min.js','sw-bridge.min.js','placeholder-rotator.min.js',
  'style.min.css','crypto-engine.min.js','crypto-bridge.min.js',
  'crypto-worker.min.js','security.min.js','self-heal.min.js','qr.min.js','domain-lock.min.js',
];
for (const f of SRI_FILES) {
  const fp = DIST+'/'+f;
  if (fs.existsSync(fp)) sri[f] = sha256(fs.readFileSync(fp));
}
fs.writeFileSync(DIST+'/sri-manifest.json', JSON.stringify({ ts: new Date().toISOString(), hashes: sri }, null, 2));
log('  done', Object.keys(sri).length+' hashes');

log('PATCH', 'index.html + create.html + enter.html');
const rawIndexHtml = fs.readFileSync(srcPath('index.html'),'utf8');

// /create and /enter are dedicated, crawlable entry points — see src/app/app.js's
// clean-URL routing (pathname check in _routeAfterSplash) and public/_redirects
// (the /create → /create.html, /enter → /enter.html 200 rewrites that keep the
// address bar clean). Both ship the EXACT SAME app bundle as index.html — only
// the <head> metadata differs, so search engines and link previews see content
// tailored to "create a room" vs "join a room" instead of the generic homepage
// description either way. No separate build of app.js/app.min.js needed: the
// routing lives in the one shared bundle, keyed off window.location.pathname.
const BASE_URL = 'https://miutchat.pages.dev';
const HEAD_VARIANTS = {
  'index.html':  null, // unmodified — the original head as authored
  'create.html': {
    path: '/create',
    title:              'Create a Secure Chat Room — MiutChat',
    description:        'Start a new encrypted, anonymous MiutChat room in seconds. Pick a room code, share it privately, and chat with no accounts and no tracking.',
    ogTitle:            'Create a Secure Chat Room — MiutChat',
    ogDescription:      'Start a new encrypted, anonymous chat room. No accounts, no tracking, no digital footprint.',
    twitterTitle:       'Create a Secure Chat Room — MiutChat',
    twitterDescription: 'Start a new encrypted, anonymous chat room in seconds.',
  },
  'enter.html': {
    path: '/enter',
    title:              'Join a Chat Room — MiutChat',
    description:        'Enter an existing MiutChat room code to join an encrypted, anonymous conversation. No accounts, no tracking.',
    ogTitle:            'Join a Chat Room — MiutChat',
    ogDescription:      'Enter a room code to join an encrypted, anonymous MiutChat conversation.',
    twitterTitle:       'Join a Chat Room — MiutChat',
    twitterDescription: 'Enter a room code to join an encrypted, anonymous conversation.',
  },
};

function applyHeadVariant(rawHtml, variant) {
  if (!variant) return rawHtml;
  return rawHtml
    .replace(/<title>[^<]*<\/title>/,                                  `<title>${variant.title}</title>`)
    .replace(/(<meta name="description"\s+content=")[^"]*(")/,         `$1${variant.description}$2`)
    .replace(/(<link rel="canonical"\s+href=")[^"]*(")/,               `$1${BASE_URL}${variant.path}$2`)
    .replace(/(<meta property="og:url"\s+content=")[^"]*(")/,          `$1${BASE_URL}${variant.path}$2`)
    .replace(/(<meta property="og:title"\s+content=")[^"]*(")/,        `$1${variant.ogTitle}$2`)
    .replace(/(<meta property="og:description"\s+content=")[^"]*(")/,  `$1${variant.ogDescription}$2`)
    .replace(/(<meta name="twitter:title"\s+content=")[^"]*(")/,       `$1${variant.twitterTitle}$2`)
    .replace(/(<meta name="twitter:description"\s+content=")[^"]*(")/, `$1${variant.twitterDescription}$2`);
}

for (const [outName, variant] of Object.entries(HEAD_VARIANTS)) {
  let html = applyHeadVariant(rawIndexHtml, variant);
  html = html
    .replace(/href="style\.css"/g,             'href="style.min.css"')
    .replace(/src="app\.js"/g,                 'src="app.min.js"')
    .replace(/src="db-manager\.js"/g,          'src="db-manager.min.js"')
    .replace(/src="sw-bridge\.js"/g,           'src="sw-bridge.min.js"')
    .replace(/src="placeholder-rotator\.js"/g, 'src="placeholder-rotator.min.js"')
    .replace(/src="crypto-engine\.js"/g,       'src="crypto-engine.min.js"')
    .replace(/src="crypto-bridge\.js"/g,       'src="crypto-bridge.min.js"')
    .replace(/src="security\.js"/g,            'src="security.min.js"');

  if (isProd) {
    for (const [f, h] of Object.entries(sri)) {
      const e = f.replace(/\./g,'\\.').replace(/\//g,'\\/');
      html = html
        .replace(new RegExp('(src="'+e+'")', 'g'), '$1 integrity="'+h+'" crossorigin="anonymous"')
        .replace(new RegExp('(href="'+e+'")', 'g'), '$1 integrity="'+h+'" crossorigin="anonymous"');
    }
  }
  html = html
    .replace(/<!--[\s\S]*?-->/g,'')
    .replace(/[ \t]{2,}/g,' ')
    .replace(/>\s+</g,'><')
    .trim()+'\n';
  // Stamp version into HTML
  html = html.replace(/<meta name="application-version"[^>]*\/>/,
    `<meta name="application-version" content="${VERSION}"/>`);
  // Stamp any {{APP_VERSION}} placeholders too (e.g. a visible "vX.Y.Z" label)
  html = html.replace(/\{\{APP_VERSION\}\}/g, VERSION);
  fs.writeFileSync(DIST+'/'+outName, html);
  log('  stamp', outName+': version '+VERSION+' applied'+(variant ? ' (dedicated SEO head)' : ''));
}

log('STATIC', 'copy assets');
const STATIC = [
  'manifest.json','offline.html','.nojekyll','firestore.rules',
  '_headers','_redirects','_middleware.js','config.js','privacy.html','landing.html',
  'terms.html','about.html','404.html','maintenance.html',
  'secure-chat-for-journalists.html','ephemeral-chat-for-support-groups.html',
  'robots.txt','wrangler.toml','CNAME', // sitemap.xml generated at build time below
];
// Files that need the unified VERSION text-stamped in rather than a plain
// byte copy. manifest.json/wrangler.toml carry their own version fields;
// the marketing pages get a {{APP_VERSION}} placeholder replaced (same
// convention as index.html above) wherever a "vX.Y.Z" credit is shown.
const VERSIONED_STATIC = new Set([
  'manifest.json', 'wrangler.toml',
  'privacy.html', 'landing.html', 'terms.html', 'about.html',
]);
let nc = 0;
for (const f of STATIC) {
  const s = srcPath(f);
  if (!fs.existsSync(s)) continue;
  if (VERSIONED_STATIC.has(f)) {
    let txt = fs.readFileSync(s, 'utf8');
    txt = txt.replace(/\{\{APP_VERSION\}\}/g, VERSION);
    if (f === 'manifest.json') {
      txt = txt
        .replace(/"version"\s*:\s*"[^"]*"/, `"version": "${VERSION}"`)
        .replace(/MiutChat v[\d.]+/g, `MiutChat v${VERSION}`);
    } else if (f === 'wrangler.toml') {
      txt = txt.replace(/MIUT_VERSION\s*=\s*"[^"]*"/, `MIUT_VERSION  = "${VERSION}"`);
    }
    fs.writeFileSync(DIST + '/' + f, txt);
  } else {
    fs.copyFileSync(s, DIST + '/' + f);
  }
  nc++;
}
copyDir(path.join(ROOT,'public','icons'), DIST+'/icons');
// Any other static content directory of pages (e.g. learn/ — long-form SEO
// articles) is copied the same way, then gets the same {{APP_VERSION}}
// stamp the flat marketing pages above get, so new subdirectories of pages
// don't need their own bespoke build.js wiring just to pick up the version
// footer. Add a directory name here and everything else (including the
// sitemap scan below) handles it automatically.
const PAGE_DIRS = ['learn'];
for (const d of PAGE_DIRS) {
  const src = path.join(ROOT, 'src', 'pages', d);
  if (!fs.existsSync(src)) continue;
  copyDir(src, DIST + '/' + d);
  for (const f of fs.readdirSync(DIST + '/' + d)) {
    if (!f.endsWith('.html')) continue;
    const fp = DIST + '/' + d + '/' + f;
    fs.writeFileSync(fp, fs.readFileSync(fp, 'utf8').replace(/\{\{APP_VERSION\}\}/g, VERSION));
  }
}
// Copy functions/ raw EXCEPT the files CF_JOBS already built above (minified
// + version-stamped for health.js) — a plain copyDir here used to silently
// clobber that work by overwriting it with the untouched source right after,
// which meant every edge function was always shipping unminified and, for
// health.js specifically, with a stale hardcoded version fallback no matter
// what build.js stamped in above.
const CF_JOBS_SET = new Set(CF_JOBS.map(f => path.join(ROOT, f)));
function copyDirExcept(src, dest, exclude) {
  if (!fs.existsSync(src)) return;
  fs.mkdirSync(dest, { recursive: true });
  for (const f of fs.readdirSync(src)) {
    const s = path.join(src, f), d = path.join(dest, f);
    if (fs.statSync(s).isDirectory()) { copyDirExcept(s, d, exclude); continue; }
    if (exclude.has(s)) continue; // already built by CF_JOBS — don't clobber it
    fs.copyFileSync(s, d);
  }
}
copyDirExcept(path.join(ROOT,'functions'), DIST+'/functions', CF_JOBS_SET);
log('  done', nc+' files + icons/ + functions/');

// ── Generate sitemap.xml by scanning the actual dist/ output ──────────────
// Two deliberate decisions here, both by request:
//
// 1. EVERY url gets lastmod = today's build date, full stop. This build has
//    no reliable way to know which specific pages actually changed since
//    the last deploy (that would mean diffing against git history, previous
//    builds, etc.) — rather than guess wrong, or leave stale dates sitting
//    around that under-represent how fresh the site actually is, every URL
//    in a given build is stamped with that build's date. Simpler and never
//    actually a lie: the page WAS current as of this date, whether or not
//    its content literally differs from the last deploy.
//
// 2. Pages are DISCOVERED, not hand-listed. This used to be a hardcoded
//    array that needed a manual edit for every new page (and silently kept
//    listing pages like a removed maintenance.html if nobody remembered to
//    delete the entry). Instead this walks the real dist/ output — so a
//    page that didn't actually build can't end up in the sitemap, and a
//    new page (e.g. another article dropped into learn/) is picked up
//    automatically on the next build with zero changes needed here.
{
  const today = new Date().toISOString().slice(0, 10); // YYYY-MM-DD
  const BASE  = 'https://miutchat.pages.dev';

  // Pages that exist in dist/ but should never be indexed (error/offline/
  // maintenance shells, not real content) — excluded by filename, root level only.
  const EXCLUDE_ROOT = new Set(['404.html', 'offline.html', 'maintenance.html']);
  // Known top-level pages get a deliberate, hand-tuned priority/changefreq;
  // anything not listed here (a new root page, or anything found in a
  // PAGE_DIRS subdirectory like learn/) falls through to sensible defaults
  // below instead of needing an entry added here first.
  const KNOWN = {
    'index.html':   { loc: '/',             priority: '0.9', changefreq: 'weekly'  },
    'landing.html': { loc: '/landing.html', priority: '1.0', changefreq: 'monthly' },
    'about.html':   { loc: '/about.html',   priority: '0.8', changefreq: 'monthly' },
    'privacy.html': { loc: '/privacy.html', priority: '0.7', changefreq: 'monthly' },
    'terms.html':   { loc: '/terms.html',   priority: '0.7', changefreq: 'monthly' },
    // Clean loc (no .html) — that's the canonical, shareable form; public/_redirects
    // rewrites it to the .html file actually sitting in dist/ (see the PATCH step above).
    'create.html':  { loc: '/create',       priority: '0.85', changefreq: 'weekly' },
    'enter.html':   { loc: '/enter',        priority: '0.85', changefreq: 'weekly' },
  };
  const NEVER_WALK = new Set(['functions', 'icons']); // not page directories

  const pages = [];
  function scan(dir, relDir) { // relDir: '' at dist root, 'learn/' one level in, etc.
    if (!fs.existsSync(dir)) return;
    for (const f of fs.readdirSync(dir).sort()) {
      const fp = path.join(dir, f);
      if (fs.statSync(fp).isDirectory()) {
        if (relDir === '' && NEVER_WALK.has(f)) continue;
        if (relDir === '') scan(fp, f + '/'); // one level of subdirectories deep is enough for this site
        continue;
      }
      if (!f.endsWith('.html')) continue;
      if (relDir === '' && EXCLUDE_ROOT.has(f)) continue;
      const rel = relDir + f;
      if (KNOWN[rel]) { pages.push(KNOWN[rel]); continue; }
      // Any other page — a new article, a future landing page — at a
      // sane default: root-level pages slightly outrank nested ones.
      pages.push({ loc: '/' + rel, priority: relDir ? '0.6' : '0.65', changefreq: 'monthly' });
    }
  }
  scan(DIST, '');

  const urls = pages.map(p =>
    `  <url>\n    <loc>${BASE}${p.loc}</loc>\n    <changefreq>${p.changefreq}</changefreq>\n    <priority>${p.priority}</priority>\n    <lastmod>${today}</lastmod>\n  </url>`
  ).join('\n');
  const xml = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls}\n</urlset>\n`;
  fs.writeFileSync(DIST + '/sitemap.xml', xml);
  log('  stamp', `sitemap.xml generated (lastmod ${today}, ${pages.length} URLs, auto-discovered)`);
}
log('  stamp', 'version '+VERSION+' applied to manifest.json, wrangler.toml, marketing pages');

if (isProd) {
  log('COMPRESS', 'brotli-11 + gzip-9');
  const re = /\.(js|css|html|json|xml|txt|svg|webmanifest)$/;
  let nz = 0;
  function compressDir(dir) {
    for (const f of fs.readdirSync(dir)) {
      const fp = path.join(dir, f);
      if (fs.statSync(fp).isDirectory()) { compressDir(fp); continue; }
      if (re.test(f) && !/\.(gz|br)$/.test(f)) { compress(fp); nz++; }
    }
  }
  compressDir(DIST);
  log('  done', nz+' files compressed');
}

for (const t of tmps) { try { fs.unlinkSync(t); } catch {} }

const elapsed = ((Date.now()-START)/1000).toFixed(2);
console.log('');
log('REPORT', elapsed+'s total', C.green);
console.log('');

const rows = [];
function collectRows(dir, prefix) {
  for (const f of fs.readdirSync(dir).sort()) {
    const fp = path.join(dir, f);
    const rel = prefix ? prefix+'/'+f : f;
    if (fs.statSync(fp).isDirectory()) { collectRows(fp, rel); continue; }
    if (/\.(gz|br)$/.test(f)) continue;
    const size = fs.statSync(fp).size;
    const brp = fp+'.br';
    const br = fs.existsSync(brp) ? fs.statSync(brp).size : null;
    rows.push({ f: rel, size, br });
  }
}
collectRows(DIST, '');
const w = Math.max(...rows.map(r=>r.f.length)) + 2;
const totalDist = rows.reduce((s,r)=>s+r.size,0);
for (const r of rows) {
  const brStr  = r.br ? '  '+C.green+'br:'+fmt(r.br)+C.reset : '';
  const sriStr = sri[r.f] ? '  '+C.gray+'[sri]'+C.reset : '';
  console.log('  '+C.teal+r.f.padEnd(w)+C.reset+fmt(r.size).padStart(9)+brStr+sriStr);
}
console.log('');
log('TOTAL', fmt(totalDist)+' uncompressed dist', C.green);
log('DONE', C.green+C.bold+'Build successful'+C.reset, C.green);
