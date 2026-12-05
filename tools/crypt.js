#!/usr/bin/env node
// Sophia的电子护肤品柜：把明文页面加密成 index.html，或者把 index.html 解回明文。
//   SKC_PW=密码 node tools/crypt.js unpack index.html src.html
//   SKC_PW=密码 node tools/crypt.js pack src.html index.html
// 不设 SKC_PW 而且 index.html 还不存在时，pack 会生成一个新密码并打印出来。
// PBKDF2-SHA256（600000 次）从密码派生 AES-GCM-256 密钥。pack 会沿用 index.html 里已有的 salt，
// 这样各设备记住的密钥、data 分支里加密的同步记录都还能解开。明文 src.html 不要提交到仓库。
const fs = require('fs');
const { webcrypto: wc } = require('crypto');
const N = 600000;
const A = 'abcdefghjkmnpqrstuvwxyz23456789';
const norm = s => String(s || '').toLowerCase().replace(/[^a-z0-9]/g, '');
const b64 = u => Buffer.from(u).toString('base64');
const unb64 = s => new Uint8Array(Buffer.from(s, 'base64'));

function newPassword() {
  let s = '';
  while (s.length < 16) { const b = wc.getRandomValues(new Uint8Array(1))[0]; if (b < 248) s += A[b % 31]; }
  return s.match(/.{4}/g).join('-');
}
async function deriveKey(pw, salt, n, usage) {
  const base = await wc.subtle.importKey('raw', new TextEncoder().encode(norm(pw)), 'PBKDF2', false, ['deriveBits']);
  const raw = await wc.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: n, hash: 'SHA-256' }, base, 256);
  return wc.subtle.importKey('raw', raw, 'AES-GCM', false, usage);
}
const readE = html => { const m = /const E=(\{[^\n]*?\});/.exec(html); return m ? JSON.parse(m[1]) : null; };

const HEAD = `<!--skc:head-->
<meta name="robots" content="noindex,nofollow">
<link rel="manifest" href="manifest.webmanifest">
<link rel="icon" type="image/png" sizes="192x192" href="icon-192.png">
<link rel="apple-touch-icon" href="apple-touch-icon.png">
<meta name="theme-color" content="#6d1c3e" media="(prefers-color-scheme: light)">
<meta name="theme-color" content="#440f28" media="(prefers-color-scheme: dark)">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-title" content="护肤品柜">
<!--/skc:head-->`;

const CSS = `/*skc:css*/
html.locked body{background:var(--band)}
html.locked body>header,html.locked body>main,html.locked .toast{display:none}
#lock{min-height:100vh;min-height:100dvh;display:grid;place-items:center;padding:24px;color:var(--bandInk)}
#lock[hidden]{display:none}
.lk{width:min(360px,100%);display:grid;gap:14px;text-align:center}
.lk h1{margin:0 0 4px;font:700 clamp(24px,7.4vw,34px)/1.2 var(--serif);text-wrap:balance}
.lk p{margin:0;color:var(--bandMute);font-size:15px}
.lk input{font:inherit;font-size:18px;text-align:center;letter-spacing:.04em;min-height:52px;border-radius:12px;border:1px solid rgba(255,255,255,.32);background:rgba(255,255,255,.12);color:#fff;padding:8px 14px;width:100%}
.lk input::placeholder{color:rgba(255,255,255,.62);letter-spacing:0}
.lk .btn{min-height:52px;background:#fff;border-color:#fff;color:var(--band);font-size:17px}
.lk .btn:disabled{opacity:.7}
.lk .lkerr{color:#ffd2c4;min-height:1.5em;font-size:14px}
/*/skc:css*/`;

const LOCK = `<!--skc:lock-->
<div id="lock" hidden><form id="lockf" class="lk">
 <h1>Sophia的电子护肤品柜</h1>
 <p>清单已加密。输入密码解锁，这台设备会记住。</p>
 <input id="lockpw" name="password" type="password" autocomplete="current-password" placeholder="密码" autocapitalize="none" autocorrect="off" spellcheck="false" aria-label="密码">
 <button class="btn" type="submit">解锁</button>
 <p class="lkerr" id="lockerr" role="alert"></p>
</form></div>
<!--/skc:lock-->`;

const LOADER = String.raw`(()=>{
const E=__E__;
const KS='skincab-key',q=s=>document.querySelector(s);
const d64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const e64=u=>{let x='';for(let i=0;i<u.length;i+=32768)x+=String.fromCharCode.apply(null,u.subarray(i,i+32768));return btoa(x)};
const norm=s=>String(s||'').toLowerCase().replace(/[^a-z0-9]/g,'');
async function derive(pw){const b=await crypto.subtle.importKey('raw',new TextEncoder().encode(norm(pw)),'PBKDF2',false,['deriveBits']);return new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',salt:d64(E.s),iterations:E.n,hash:'SHA-256'},b,256))}
async function unlock(raw){const key=await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['encrypt','decrypt']);const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:d64(E.iv)},key,d64(E.ct));return{key,code:new TextDecoder().decode(pt)}}
function keep(raw){try{localStorage.setItem(KS,e64(raw))}catch(e){}}
function run(r){window.SKC={key:r.key};q('#lock').hidden=true;document.documentElement.classList.remove('locked');const s=document.createElement('script');s.textContent=r.code;document.body.appendChild(s)}
function ask(msg){q('#lock').hidden=false;q('#lockerr').textContent=msg||'';setTimeout(()=>q('#lockpw').focus(),60)}
q('#lockf').addEventListener('submit',async ev=>{ev.preventDefault();const i=q('#lockpw'),b=q('#lockf button'),er=q('#lockerr');if(!norm(i.value)){er.textContent='先输入密码';return}b.disabled=true;b.textContent='解锁中…';er.textContent='';try{const raw=await derive(i.value);const r=await unlock(raw);keep(raw);run(r)}catch(e){er.textContent='密码不对，再试一次';b.disabled=false;b.textContent='解锁';i.select()}});
(async()=>{
 if(!window.crypto||!crypto.subtle){ask('这个浏览器打不开加密内容，换 Safari 或 Chrome 试试。');return}
 let pw=null;const m=/^#k=([^&]*)/.exec(location.hash);
 if(m){try{pw=decodeURIComponent(m[1])}catch(e){pw=m[1]}try{history.replaceState(null,'',location.pathname+location.search)}catch(e){}}
 let raw=null;try{const v=localStorage.getItem(KS);if(v)raw=d64(v)}catch(e){}
 if(raw){try{run(await unlock(raw));return}catch(e){}}
 if(pw){try{const k=await derive(pw);const r=await unlock(k);keep(k);run(r);return}catch(e){ask('链接里的密码不对，手动输入试试。');return}}
 ask();
})();
if('serviceWorker' in navigator&&(location.protocol==='https:'||location.hostname==='localhost'))addEventListener('load',()=>navigator.serviceWorker.register('sw.js').catch(()=>{}));
try{if(navigator.storage&&navigator.storage.persist)navigator.storage.persist().catch(()=>{})}catch(e){}
})();`;

async function pack(src, out) {
  let html = fs.readFileSync(src, 'utf8');
  const m = /<script>\n([\s\S]*?)\n<\/script>/.exec(html);
  if (!m) throw new Error('src.html 里没找到 <script> 段');
  const old = fs.existsSync(out) ? readE(fs.readFileSync(out, 'utf8')) : null;
  let pw = process.env.SKC_PW, made = false;
  if (!pw) { if (old) throw new Error('index.html 已经加密过：请用 SKC_PW 提供原来的密码'); pw = newPassword(); made = true; }
  const salt = old ? unb64(old.s) : wc.getRandomValues(new Uint8Array(16));
  const n = old ? old.n : N;
  const key = await deriveKey(pw, salt, n, ['encrypt', 'decrypt']);
  if (old) await wc.subtle.decrypt({ name: 'AES-GCM', iv: unb64(old.iv) }, key, unb64(old.ct)); // 密码不对会在这里报错
  const iv = wc.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await wc.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(m[1])));
  const E = JSON.stringify({ s: b64(salt), n, iv: b64(iv), ct: b64(ct) });
  const loader = '<!--skc:loader--><script>\n' + LOADER.replace('__E__', () => E) + '\n</script><!--/skc:loader-->';
  html = html.replace(m[0], () => loader)
    .replace('<html lang="zh-CN">', '<html lang="zh-CN" class="locked">')
    .replace(/<title>[^<]*<\/title>/, t => t + '\n' + HEAD)
    .replace('</style>', () => CSS + '\n</style>')
    .replace('<body>\n', () => '<body>\n' + LOCK + '\n');
  fs.writeFileSync(out, html);
  console.log(JSON.stringify(made ? { password: pw, salt: b64(salt), bytes: html.length } : { salt: b64(salt), bytes: html.length }));
}

async function unpack(inp, out) {
  const pw = process.env.SKC_PW; if (!pw) throw new Error('需要 SKC_PW');
  let html = fs.readFileSync(inp, 'utf8');
  const E = readE(html); if (!E) throw new Error('index.html 里没找到密文');
  const key = await deriveKey(pw, unb64(E.s), E.n, ['decrypt']);
  const code = new TextDecoder().decode(await wc.subtle.decrypt({ name: 'AES-GCM', iv: unb64(E.iv) }, key, unb64(E.ct)));
  html = html.replace(/<!--skc:loader-->[\s\S]*?<!--\/skc:loader-->/, () => '<script>\n' + code + '\n</script>')
    .replace(/\n<!--skc:head-->[\s\S]*?<!--\/skc:head-->/, '')
    .replace(/\/\*skc:css\*\/[\s\S]*?\/\*\/skc:css\*\/\n/, '')
    .replace(/<!--skc:lock-->[\s\S]*?<!--\/skc:lock-->\n/, '')
    .replace('<html lang="zh-CN" class="locked">', '<html lang="zh-CN">');
  fs.writeFileSync(out, html);
  console.log('已解开：' + out);
}

const [cmd, a, b] = process.argv.slice(2);
(cmd === 'pack' ? pack(a, b) : cmd === 'unpack' ? unpack(a, b) : Promise.reject(new Error('用法见文件开头')))
  .catch(e => { console.error(e.message || e); process.exit(1); });
