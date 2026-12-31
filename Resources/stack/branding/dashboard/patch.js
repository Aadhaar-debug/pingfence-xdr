// Applies the Pingfence XDR branding to the upstream Wazuh dashboard while the image is built.
// Run with: node --expose-internals patch.js   (uses the JavaScript tokenizer bundled with Node)
//
// Only text inside string and template literals is changed, never identifiers, so code keeps working.
// The build fails if nothing matches, which means upstream changed and this file needs a review.
const fs = require('fs'), path = require('path'), zlib = require('zlib'), crypto = require('crypto');
const acorn = require('internal/deps/acorn/acorn/dist/acorn');

const ROOT = '/usr/share/wazuh-dashboard', ART = path.join(__dirname, 'assets');
const NAME = 'Pingfence XDR';

function walk(dir, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) { if (e.name !== 'node_modules') walk(p, out); } else if (e.isFile()) out.push(p);
  }
  return out;
}
const md5 = f => crypto.createHash('md5').update(fs.readFileSync(f)).digest('hex');
const write = (f, data) => {
  fs.writeFileSync(f, data);
  // The server prefers precompressed copies, so refresh the ones that exist.
  if (fs.existsSync(f + '.gz')) fs.writeFileSync(f + '.gz', zlib.gzipSync(data, { level: 9 }));
  if (fs.existsSync(f + '.br')) fs.writeFileSync(f + '.br', zlib.brotliCompressSync(data, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 9 } }));
};

// ---- Text -----------------------------------------------------------------------------------------
// Literals that must stay as they are: IDs, values the code compares against, commands that run on
// agents, sample log data, cookie names, and copyright/license notices.
const KEEP = [/^Wazuh-/, /^Wazuh v$/, /^NET START Wazuh$/, /Copyright/, /^Wazuh Agent Service$/, /\/\* Wazuh \*\//];
const files = [...walk(ROOT + '/plugins'), ...walk(ROOT + '/src')];
let changed = 0;
for (const f of files.filter(f => f.endsWith('.js') && !f.includes('/sample-data/'))) {
  const src = fs.readFileSync(f, 'utf8');
  if (!/\bWazuh\b/.test(src)) continue;
  let out = '', last = 0;
  for (const t of acorn.tokenizer(src, { ecmaVersion: 'latest', sourceType: 'module', allowHashBang: true })) {
    if (t.type.label !== 'string' && t.type.label !== 'template') continue;
    if (!/\bWazuh\b/.test(t.value) || KEEP.some(k => k.test(t.value))) continue;
    const raw = src.slice(t.start, t.end);
    out += src.slice(last, t.start) + raw.replace(/\bWazuh\b/g, NAME);
    last = t.end; changed++;
  }
  if (last) { write(f, out + src.slice(last)); console.log('text  ', f.slice(ROOT.length + 1)); }
}
if (changed < 20) throw new Error(`only ${changed} strings matched; review patch.js against this Wazuh version`);

// Names of generated PDF reports.
const reporting = ROOT + '/plugins/wazuh/server/controllers/wazuh-reporting.js';
const code = fs.readFileSync(reporting, 'utf8');
const renamed = code.replace(/`wazuh-(?=(module|group-configuration|agent-configuration)-)/g, '`pingfence-xdr-');
if (renamed === code) throw new Error('report file names not found');
write(reporting, renamed);

// ---- Artwork --------------------------------------------------------------------------------------
// Upstream logos are copied into several plugins under hashed names; match every copy by content.
const CORE = ROOT + '/src/core/server/core_app/assets/';
const art = {
  'wazuh_logo.svg': 'login-logo.svg', 'wazuh_login_bg.svg': 'login-bg.svg',
  'logos/icon_light.svg': 'mark.svg', 'logos/icon_dark.svg': 'mark.svg',
  'logos/spinner_on_light.svg': 'spinner-on-light.svg', 'logos/spinner_on_dark.svg': 'spinner-on-dark.svg',
  'logos/wazuh_dashboards.svg': 'lockup-on-light.svg', 'logos/wazuh_dashboards_on_light.svg': 'lockup-on-light.svg',
  'logos/wazuh_dashboards_on_dark.svg': 'lockup-on-dark.svg', 'favicons/safari-pinned-tab.svg': 'mark-mono.svg',
};
for (const n of ['wazuh', 'wazuh_mark', 'wazuh_center_mark'])
  for (const v of ['', '_on_light', '_on_dark']) art[`logos/${n}${v}.svg`] = 'mark.svg';
for (const n of fs.readdirSync(ART).filter(n => /^(favicon|android-chrome|apple-touch|mstile)/.test(n))) art['favicons/' + n] = n;

const byHash = {};
for (const [k, v] of Object.entries(art)) byHash[md5(CORE + k)] = v;
let images = 0;
for (const f of files.filter(f => /\.(svg|png|ico)$/.test(f))) {
  const to = byHash[md5(f)];
  if (to) { write(f, fs.readFileSync(path.join(ART, to))); images++; console.log('image ', f.slice(ROOT.length + 1)); }
}
if (images < Object.keys(art).length) throw new Error('some upstream logos were not found');
write(ROOT + '/plugins/wazuh/public/assets/images/logo_reports.png', fs.readFileSync(ART + '/logo_reports.png'));

const manifest = JSON.parse(fs.readFileSync(CORE + 'favicons/manifest.json'));
Object.assign(manifest, { name: NAME, short_name: 'Pingfence', theme_color: '#1B2A10', background_color: '#FFFFFF' });
write(CORE + 'favicons/manifest.json', JSON.stringify(manifest, null, 2));

// Login button in the brand color (the login page only).
fs.appendFileSync(CORE + 'legacy_light_theme.css', `
.wz-login .btn-login { background-color: #B5E51D !important; border-color: #B5E51D !important; color: #14210A !important; }
`);

// Asset URLs contain the build number and are cached forever; a new number makes browsers fetch the new files.
const pkg = JSON.parse(fs.readFileSync(ROOT + '/package.json'));
pkg.build.number = String(Number(pkg.build.number) * 10 + 1);
fs.writeFileSync(ROOT + '/package.json', JSON.stringify(pkg, null, 2));

console.log(`${changed} strings, ${images} images`);
