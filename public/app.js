'use strict';
// وصلة: الواجهة. JavaScript عادي من غير فريم ورك، ومفيش سكريبت inline (الـ CSP بيسمح بالملف ده بس).
// الشات الخاص متشفر من المتصفح: مفاتيح ECDH P-256، والرسايل والفويس AES-GCM.
// المفتاح الخاص بيتلف بمفتاح PBKDF2 من الباسورد وله salt لوحده، ومختلف عن الهاش اللي بيتخزن للدخول.
// بعض أفكار الحركة والستايل مأخوذة من Moments (guanmo-ai, MIT) واتكتبت من جديد هنا.

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const reduceMotion = () => matchMedia('(prefers-reduced-motion: reduce)').matches;

const ERR = {
  bad_username: 'اسم المستخدم لازم يكون حروف إنجليزي صغيرة أو أرقام أو _ (من 3 لـ 20)',
  bad_password: 'الباسورد لازم يكون 8 حروف على الأقل، فيه حروف وأرقام',
  username_taken: 'الاسم ده متاخد، جرب اسم تاني',
  invalid_credentials: 'الاسم أو الباسورد مش صح',
  too_many: 'محاولات كتير، استنى شوية وجرب تاني',
  not_signed_in: 'لازم تدخل تاني',
  not_found: 'مش لاقيين الحاجة دي',
  user_not_found: 'مش لاقيين الشخص ده',
  not_contact: 'الشخص ده مش في جهات اتصالك',
  bad_text: 'الكلام فاضي أو مش مقبول',
  bad_voice: 'الرسالة الصوتية مش جاهزة، سجلها تاني',
  bad_keys: 'مفاتيح الشات مش صح، جرب تاني',
  keys_exist: 'مفاتيح الشات موجودة بالفعل',
  too_large: 'الملف كبير أوي',
  empty_file: 'الملف فاضي',
  not_image: 'لازم تختار صورة (JPG أو PNG أو GIF أو WEBP)',
  bad_email: 'الإيميل مش صح',
  email_taken: 'الإيميل ده متربط بحساب تاني',
  email_linked: 'الحساب ده متربط بإيميل، فمش هيتحذف',
  mail_failed: 'مقدرناش نبعت الكود دلوقتي، جرب بعد شوية',
  bad_code: 'الكود مش صح',
  code_expired: 'الكود خلص، اطلب كود جديد',
  server_error: 'حصلت مشكلة في السيرفر، جرب تاني',
  blocked: 'الحظر مانع الإجراء ده',
  not_yours: 'ده مش بتاعك',
  bad_target: 'مينفعش تعمل كده على حسابك',
  user_not_found: 'الحساب ده مش موجود',
};
const errText = e => (e && e.network) ? 'مفيش اتصال بالإنترنت' : (ERR[e && e.data && e.data.error] || ERR.server_error);

// ---------- helpers ----------
function el(tag, attrs = {}, kids = []) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'class') n.className = v;
    else if (k === 'text') n.textContent = v;
    else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? '' : String(v));
  }
  for (const c of [].concat(kids)) if (c !== null && c !== undefined) n.append(c);
  return n;
}
const b64 = bytes => { const u = new Uint8Array(bytes); let s = ''; for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(s); };
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const concat = (a, b) => { const r = new Uint8Array(a.length + b.length); r.set(a); r.set(b, a.length); return r; };
const uid = () => Math.random().toString(36).slice(2, 10) + Date.now().toString(36);
const initial = name => (name || '?').trim().charAt(0).toUpperCase() || '?';
const fmtTime = ts => new Date(ts).toLocaleTimeString('ar-EG', { hour: '2-digit', minute: '2-digit' });
const fmtDay = ts => new Date(ts).toLocaleDateString('ar-EG', { day: 'numeric', month: 'short' });
const fmtDur = s => { s = Math.max(0, Math.round(s || 0)); return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0'); };
const enc_ = new TextEncoder(), dec_ = new TextDecoder();
const ECDH = { name: 'ECDH', namedCurve: 'P-256' };
const PBKDF2_ITER = 310000;
const VOICE_MAX_BYTES = 300 * 1024;   // the server takes up to 400 KB per voice note
const VOICE_MAX_SEC = 60;

let toastTimer = null;
function toast(msg) {
  const t = $('#toast');
  t.textContent = msg;
  t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), 2600);
}
function setVh() {
  document.documentElement.style.setProperty('--vh', (window.visualViewport ? window.visualViewport.height : innerHeight) + 'px');
}

// Sync a container's children with a list, keeping nodes whose signature did not change
// (so voice players, open comment boxes and scroll positions survive new data).
function syncList(box, items, keyFn, sigFn, build) {
  const have = new Map();
  for (const n of box.children) have.set(n.dataset.key, n);
  let ref = box.firstElementChild;
  for (const it of items) {
    const k = keyFn(it), sig = sigFn(it);
    const n = have.get(k);
    have.delete(k);
    if (n && n.dataset.sig === sig) {
      if (n === ref) ref = ref.nextElementSibling; else box.insertBefore(n, ref);
    } else {
      const nn = build(it);
      nn.dataset.key = k; nn.dataset.sig = sig;
      if (n && n === ref) ref = ref.nextElementSibling;
      box.insertBefore(nn, ref);
      if (n) n.remove();
    }
  }
  for (const n of have.values()) n.remove();
}

// ---------- API ----------
async function api(method, url, body) {
  return WaslaBackend.api(method, url, body);
}

// ---------- end-to-end encryption (Web Crypto) ----------
async function wrapKeyFromPassword(password, salt) {
  const base = await crypto.subtle.importKey('raw', enc_.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: PBKDF2_ITER, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

// New key pair. Returns the locked (non-extractable) private key, the public key JWK and the wrapped blob.
async function makeKeys(password) {
  const pair = await crypto.subtle.generateKey(ECDH, true, ['deriveKey', 'deriveBits']);
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  const pubJwk = { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y };
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const wk = await wrapKeyFromPassword(password, salt);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, wk, pkcs8));
  const priv = await crypto.subtle.importKey('pkcs8', pkcs8, ECDH, false, ['deriveKey', 'deriveBits']);
  pkcs8.fill(0);
  return { priv, pubJwk, wrapped: { v: 1, salt: b64(salt), iv: b64(iv), ct: b64(ct) } };
}

// Unwraps the private key with the password. A wrong password fails here (AES-GCM check).
async function unlockKey(password, wrapped) {
  const wk = await wrapKeyFromPassword(password, unb64(wrapped.salt));
  const pkcs8 = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(wrapped.iv) }, wk, unb64(wrapped.ct)));
  const priv = await crypto.subtle.importKey('pkcs8', pkcs8, ECDH, false, ['deriveKey', 'deriveBits']);
  pkcs8.fill(0);
  return priv;
}

// The locked private key is kept in IndexedDB so a reload does not ask for the password again.
const idb = {
  open() {
    return new Promise((res, rej) => {
      const r = indexedDB.open('wasla-keys', 1);
      r.onupgradeneeded = () => r.result.createObjectStore('k');
      r.onsuccess = () => res(r.result);
      r.onerror = () => rej(r.error);
    });
  },
  async run(mode, fn) {
    const db = await this.open();
    return new Promise((res, rej) => {
      const tx = db.transaction('k', mode);
      const req = fn(tx.objectStore('k'));
      tx.oncomplete = () => { db.close(); res(req ? req.result : undefined); };
      tx.onerror = () => { db.close(); rej(tx.error); };
    });
  },
  get: key => idb.run('readonly', s => s.get(key)),
  put: (key, val) => idb.run('readwrite', s => s.put(val, key)),
  del: key => idb.run('readwrite', s => s.delete(key)),
};

const S = {
  me: null, meKeys: null, timers: new Map(), ctx: null, priv: null, online: new Set(), contacts: [], contactInfo: new Map(),
  chat: null, msgs: new Map(), loaded: new Set(), byId: new Map(), peerPub: new Map(), shared: new Map(),
  typingUntil: 0, typingFrom: null, lastTypingSent: 0, ws: null, wsRetry: 0, wsTimer: null, wsReconnectTimer: null, queue: [], historyBusy: new Set(),
  feed: [], feedMore: true, feedBusy: false, openComments: new Set(), profileUser: null,
  storyGroups: [], storyTimer: null, mode: 'login', resetStep: 1, recording: false, pendingDelete: false,
};

async function sharedKey(peer) {
  if (S.shared.has(peer)) return S.shared.get(peer);
  let jwk = S.peerPub.get(peer);
  if (!jwk) {
    const r = await api('GET', '/api/keys/' + encodeURIComponent(peer));
    if (!r.publicKey) throw Object.assign(new Error('nokey'), { nokey: true });
    jwk = r.publicKey;
    S.peerPub.set(peer, jwk);
  }
  const pub = await crypto.subtle.importKey('jwk', jwk, ECDH, false, []);
  const k = await crypto.subtle.deriveKey({ name: 'ECDH', public: pub }, S.priv, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  S.shared.set(peer, k);
  return k;
}
async function seal(peer, obj) {
  const k = await sharedKey(peer);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, enc_.encode(JSON.stringify(obj))));
  return b64(concat(iv, ct));
}
async function openSealed(peer, text) {
  const k = await sharedKey(peer);
  const raw = unb64(text);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.slice(0, 12) }, k, raw.slice(12));
  return JSON.parse(dec_.decode(pt));
}
async function ensureDec(m) {
  if (m.dec) return;
  if (!m.enc) { m.dec = { t: m.text || '' }; return; }
  const peer = m.from === S.me ? m.to : m.from;
  try { m.dec = await openSealed(peer, m.text); }
  catch (e) { m.dec = { t: 'الرسالة دي مش مفتوحة على الجهاز ده' }; m.failed = true; }
}

// ---------- sign-in, sign-up, keys ----------
function showOnly(id) {
  for (const s of $$('.screen')) s.classList.toggle('hidden', s.id !== id);
}

function setMode(mode) {
  S.mode = mode;
  $('#tabLogin').classList.toggle('on', mode === 'login');
  $('#tabSignup').classList.toggle('on', mode === 'signup');
  $('#aGo').textContent = mode === 'login' ? 'دخول' : 'اعمل حسابي';
  $('#aPass').autocomplete = mode === 'login' ? 'current-password' : 'new-password';
  $('#aHint').textContent = mode === 'login' ? '' : 'اسم المستخدم من 3 لـ 20 حرف (إنجليزي صغير، أرقام أو _). الباسورد 8 حروف على الأقل فيه حروف وأرقام.';
  $('#aErr').textContent = '';
  $('#resetBox').classList.add('hidden');
  $('#mailStep').classList.add('hidden');
  $('#authTabs').classList.remove('hidden');
  $('#authForm').classList.remove('hidden');
  $('#aEmailField').classList.toggle('hidden', mode !== 'signup');
  $('#aExplain').classList.toggle('hidden', mode !== 'signup');
  $('#aEmail').value = mode === 'signup' ? $('#aEmail').value : '';
  $('#forgot').classList.toggle('hidden', mode !== 'login');
}

// After sign-up: the account exists and the session is open. Offer the optional email code step.
function showMailStep(email) {
  S.mailEmail = email;
  $('#authForm').classList.add('hidden');
  $('#authTabs').classList.add('hidden');
  $('#authSub').textContent = 'حسابك اتعمل. خطوة واحدة بس.';
  $('#mailTo').textContent = email;
  $('#mailCode').value = '';
  $('#mailErr').textContent = '';
  $('#mailStep').classList.remove('hidden');
  setTimeout(() => $('#mailCode').focus(), 50);
}
async function mailResend() {
  $('#mailErr').textContent = '';
  try {
    await api('POST', '/api/account/email/start', { email: S.mailEmail });
    toast('الكود اتبعت تاني');
  } catch (e) { $('#mailErr').textContent = errText(e); }
}
async function mailConfirm() {
  const code = $('#mailCode').value.trim();
  $('#mailErr').textContent = '';
  if (!/^\d{6}$/.test(code)) return ($('#mailErr').textContent = 'الكود 6 أرقام');
  try {
    await api('POST', '/api/account/email/confirm', { code });
    S.meEmail = true;
    S.mailEmail = null;
    enterApp();
  } catch (e) { $('#mailErr').textContent = errText(e); }
}

function showAuth() {
  stopSocket();
  showOnly('auth');
  setMode('login');
}

async function afterSignIn(user, password) {
  S.me = user.username;
  S.meKeys = user.keys;
  if (typeof user.emailLinked === 'boolean') S.meEmail = user.emailLinked;
  if (!user.keys) {
    if (!password) return showUnlock('create');
    const k = await makeKeys(password);
    await api('PUT', '/api/keys', { publicKey: JSON.stringify(k.pubJwk), wrappedKey: JSON.stringify(k.wrapped) });
    S.priv = k.priv;
    await saveLocalKey(k.priv);
  } else {
    let priv = null;
    try { priv = await idb.get('priv:' + S.me); } catch (e) { priv = null; }
    if (priv) S.priv = priv;
    else if (password) { S.priv = await unlockKey(password, user.keys.wrapped); await saveLocalKey(S.priv); }
    else return showUnlock('unlock');
  }
  enterApp();
}
async function saveLocalKey(priv) {
  try { await idb.put('priv:' + S.me, priv); } catch (e) { /* private browsing: the key stays in memory until reload */ }
}

function showUnlock(mode) {
  $('#unlockTitle').textContent = mode === 'create' ? 'جهّز الشات المشفر' : 'اكتب الباسورد عشان نفك رسايلك';
  $('#unlockHint').textContent = mode === 'create' ? 'مرة واحدة بس على الجهاز ده. ده بيعمل مفاتيح الشات.' : 'الباسورد بيفتح المفتاح بتاع الرسايل المشفرة على الجهاز ده بس.';
  $('#unlockPass').value = '';
  $('#unlockErr').textContent = '';
  showOnly('unlock');
  setTimeout(() => $('#unlockPass').focus(), 50);
}

function enterApp() {
  showOnly('app');
  $('#meName').textContent = '@' + S.me;
  connect();
  loadContacts();
  loadStories();
  if (!S.feed.length) loadFeed(true);
  if (!S.chat) renderContacts();
  refreshBell();
}

async function logoutNow() {
  try { await api('POST', '/api/logout'); } catch (e) { /* signed out anyway */ }
  await forgetKey();
  S.me = null; S.priv = null; S.contacts = []; S.msgs.clear(); S.loaded.clear(); S.byId.clear(); S.queue = [];
  S.shared.clear(); S.peerPub.clear(); S.chat = null; S.feed = []; S.openComments.clear();
  $('#contacts').replaceChildren(); $('#feed').replaceChildren(); $('#msgs').replaceChildren();
  $('#sheet').classList.add('hidden');
  showAuth();
}
async function forgetKey() {
  if (!S.me) return;
  try { await idb.del('priv:' + S.me); } catch (e) { /* nothing stored */ }
}

// Logout. Linked accounts just log out. Unlinked accounts get the warning first.
function askLogout() {
  if (S.meEmail) return logoutNow();
  $('#warn').classList.remove('hidden');
  // The warning sits below the buttons in the sheet; bring it into view so the member sees it.
  $('#warn').scrollIntoView({ block: 'nearest', behavior: 'smooth' });
}
async function confirmDelete() {
  $('#warn').classList.add('hidden');
  try {
    await api('DELETE', '/api/account');
    toast('الحساب اتحذف');
    await forgetKey();
    S.me = null; S.priv = null;
    $('#sheet').classList.add('hidden');
    showAuth();
  } catch (e) { toast(errText(e)); }
}

// ---------- auth form ----------
function checkUser(u) { return /^[a-z0-9_]{3,20}$/.test(u); }
function checkPass(p) { return p.length >= 8 && p.length <= 64 && /[A-Za-z]/.test(p) && /\d/.test(p); }

async function submitAuth(ev) {
  ev.preventDefault();
  const username = $('#aUser').value.trim().toLowerCase();
  const password = $('#aPass').value;
  const err = $('#aErr');
  err.textContent = '';
  if (!checkUser(username)) return (err.textContent = ERR.bad_username);
  if (S.mode === 'signup' && !checkPass(password)) return (err.textContent = ERR.bad_password);
  if (S.mode === 'login' && !password) return (err.textContent = ERR.invalid_credentials);
  const email = S.mode === 'signup' ? $('#aEmail').value.trim() : '';
  const btn = $('#aGo');
  btn.disabled = true;
  try {
    if (S.mode === 'signup') {
      const k = await makeKeys(password);
      const r = await api('POST', '/api/signup', { username, password, publicKey: JSON.stringify(k.pubJwk), wrappedKey: JSON.stringify(k.wrapped) });
      S.me = r.user.username;
      S.priv = k.priv;
      await saveLocalKey(k.priv);
      S.meKeys = r.user.keys;
      S.meEmail = false;
      if (email) {
        // Optional: send the code now. If it fails, the member can retry or skip.
        showMailStep(email);
        try { await api('POST', '/api/account/email/start', { email }); toast('الكود اتبعت على الإيميل'); }
        catch (e) { $('#mailErr').textContent = errText(e); }
        return;
      }
      enterApp();
    } else {
      const r = await api('POST', '/api/login', { username, password });
      $('#aPass').value = '';
      await afterSignIn(r.user, password);
    }
  } catch (e) {
    err.textContent = errText(e);
  } finally {
    btn.disabled = false;
  }
}

async function resetStart() {
  const username = $('#rUser').value.trim().toLowerCase();
  if (!checkUser(username)) return ($('#aErr').textContent = ERR.bad_username);
  try {
    await api('POST', '/api/password/reset/start', { username });
    S.resetUser = username;
    $('#rStep1').classList.add('hidden');
    $('#rStep2').classList.remove('hidden');
    toast('لو الحساب متربط بإيميل، الكود هيوصل عليه');
  } catch (e) { $('#aErr').textContent = errText(e); }
}
async function resetConfirm() {
  const code = $('#rCode').value.trim();
  const password = $('#rPass').value;
  if (!checkPass(password)) return ($('#aErr').textContent = ERR.bad_password);
  try {
    await api('POST', '/api/password/reset/confirm', { username: S.resetUser, code, password });
    toast('الباسورد اتغير، ادخل بيه');
    $('#resetBox').classList.add('hidden');
    $('#authForm').classList.remove('hidden');
    $('#aUser').value = S.resetUser;
    $('#aPass').value = '';
    $('#aErr').textContent = '';
    $('#rStep1').classList.remove('hidden');
    $('#rStep2').classList.add('hidden');
  } catch (e) { $('#aErr').textContent = errText(e); }
}

async function submitUnlock(ev) {
  ev.preventDefault();
  const pw = $('#unlockPass').value;
  if (!pw) return;
  const btn = $('#unlockGo');
  btn.disabled = true;
  try {
    const me = await api('GET', '/api/me');
    if (!me.user.keys) {
      const k = await makeKeys(pw);
      await api('PUT', '/api/keys', { publicKey: JSON.stringify(k.pubJwk), wrappedKey: JSON.stringify(k.wrapped) });
      S.priv = k.priv;
    } else {
      S.priv = await unlockKey(pw, me.user.keys.wrapped);
    }
    S.me = me.user.username;
    S.meKeys = me.user.keys;
    await saveLocalKey(S.priv);
    $('#unlockPass').value = '';
    enterApp();
  } catch (e) {
    $('#unlockErr').textContent = e.status ? 'الباسورد مش صح' : errText(e);
  } finally {
    btn.disabled = false;
  }
}

// ---------- realtime socket ----------
function connect() {
  if (S.ws && (S.ws.readyState === 0 || S.ws.readyState === 1)) return;
  clearTimeout(S.wsReconnectTimer);
  const ws = new WaslaSocket();
  S.ws = ws;
  ws.onopen = () => {
    S.wsRetry = 0;
    setConn(true);
    while (S.queue.length && ws.readyState === 1) ws.send(S.queue.shift());
    clearInterval(S.wsTimer);
    S.wsTimer = setInterval(() => wsSend({ type: 'ping' }), 25000);
  };
  ws.onmessage = e => { let d; try { d = JSON.parse(e.data); } catch (err) { return; } onEvent(d); };
  ws.onclose = () => {
    clearInterval(S.wsTimer);
    setConn(false);
    S.ws = null;
    if (!S.me) return;
    const wait = Math.min(15000, 500 * 2 ** S.wsRetry++);
    clearTimeout(S.wsReconnectTimer);
    S.wsReconnectTimer = setTimeout(connect, wait);
  };
}
function stopSocket() {
  clearInterval(S.wsTimer);
  clearTimeout(S.wsReconnectTimer);
  const ws = S.ws;
  S.ws = null;
  if (ws) { ws.onclose = null; try { ws.close(); } catch (e) { /* closed */ } }
}
function wsSend(obj) {
  const data = JSON.stringify(obj);
  if (S.ws && S.ws.readyState === 1) S.ws.send(data);
  else if (obj.type === 'message') S.queue.push(data);
}
function setConn(up) {
  const s = $('#conn');
  s.textContent = up ? '' : 'بنتصل...';
  s.classList.toggle('show', !up);
}

function onEvent(d) {
  switch (d.type) {
    case 'hello':
      S.online = new Set(d.online || []);
      renderContacts();
      if (S.chat) renderChatHead();
      break;
    case 'presence':
      if (d.online) S.online.add(d.user); else S.online.delete(d.user);
      renderContacts();
      if (S.chat === d.user) renderChatHead();
      break;
    case 'typing':
      if (d.from === S.chat) { S.typingUntil = Date.now() + 2500; renderChatHead(); setTimeout(renderChatHead, 2600); }
      break;
    case 'ack': onAck(d); break;
    case 'edit': onEditEvent(d.msg); break;
    case 'deleted': onDeletedEvent(d.msg); break;
    case 'reaction': onReactionEvent(d); break;
    case 'timer': onTimerEvent(d); break;
    case 'gone': onGone(d); break;
    case 'error': onSendError(d); break;
    case 'message': onIncoming(d.msg); break;
    case 'status': onStatus(d); break;
    case 'notification': refreshBell(); break;
    case 'mlike': {
      const m = S.byId.get(d.id);
      if (m) { m.likes = d.likes; patchMsgById(d.id); }
      break;
    }
    default: break;
  }
}

function lastOf(peer) {
  const list = S.msgs.get(peer) || [];
  return list.length ? list[list.length - 1] : null;
}
function peerOf(m) { return m.from === S.me ? m.to : m.from; }
function addMsg(peer, m) {
  if (!S.msgs.has(peer)) S.msgs.set(peer, []);
  S.msgs.get(peer).push(m);
  if (m.id) S.byId.set(m.id, m);
}

async function onIncoming(msg) {
  const peer = msg.from;
  const m = { ...msg, key: 'm' + msg.id, mine: false };
  await ensureDec(m);
  addMsg(peer, m);
  const info = S.contactInfo.get(peer);
  if (S.chat === peer && document.visibilityState === 'visible') {
    wsSend({ type: 'read', with: peer });
    renderMessages(true);
  } else {
    if (info) info.unread = (info.unread || 0) + 1;
    renderContacts();
    if (!S.chat && !info) loadContacts();
    toast('رسالة جديدة من @' + peer);
  }
  setLast(peer, m);
}

function onAck(d) {
  const list = S.msgs.get(S.chat) || [];
  let m = null;
  for (const arr of S.msgs.values()) { const f = arr.find(x => x.cid === d.cid); if (f) { m = f; break; } }
  if (!m) return;
  m.id = d.msg.id;
  m.status = d.msg.status;
  m.ts = d.msg.ts;
  m.from = d.msg.from; m.to = d.msg.to;
  m.voice = d.msg.voice || m.voice;
  m.failed = false;
  S.byId.set(m.id, m);
  if (list.includes(m)) renderMessages(false);
}
function onSendError(d) {
  if (!d.cid) return;
  for (const arr of S.msgs.values()) {
    const m = arr.find(x => x.cid === d.cid);
    if (m) { m.status = 'failed'; m.failReason = d.code; renderMessages(false); }
  }
  toast(d.code === 'not_contact' ? 'الشخص ده مش في جهات اتصالك' : d.code === 'blocked' ? 'الحظر مانع الرسالة دي' : 'الرسالة ما اتبعتتش، جرب تاني');
}
const RANK = { pending: 0, failed: 0, sent: 1, delivered: 2, read: 3 };
function onStatus(d) {
  for (const id of d.ids || []) {
    const m = S.byId.get(id);
    if (m && RANK[d.status] > RANK[m.status]) { m.status = d.status; patchMsgById(id); }
  }
  renderContacts();
}

// ---------- contacts and search ----------
async function loadContacts() {
  try {
    const r = await api('GET', '/api/contacts');
    S.contacts = r.contacts;
    S.contactInfo = new Map(r.contacts.map(c => [c.username, c]));
    for (const c of r.contacts) if (c.online) S.online.add(c.username);
    renderContacts();
    if (S.chat) renderChatHead();
  } catch (e) { /* offline: the list stays as it was */ }
}

function previewOf(c) {
  if (!c.last) return 'ابدأ أول رسالة';
  if (c.last.kind === 'voice') return 'رسالة صوتية';
  if (c.last.enc) return c.lastDec || 'رسالة مشفرة';
  return c.last.text;
}
// Keeps the contact preview in step with the newest message (decrypted text when encrypted).
function setLast(peer, m) {
  const info = S.contactInfo.get(peer);
  if (!info) return;
  info.last = { text: m.text, ts: m.ts, mine: m.from === S.me, status: m.status, enc: !!m.enc, kind: m.kind || 'text' };
  info.lastDec = m.kind === 'voice' ? 'رسالة صوتية' : (m.dec ? m.dec.t : null);
}

function renderContacts() {
  const box = $('#contacts');
  const items = S.contacts;
  syncList(box, items, c => 'c:' + c.username,
    c => [c.online || S.online.has(c.username) ? 1 : 0, c.unread, c.last ? c.last.ts : 0, previewOf(c), S.chat === c.username ? 1 : 0].join('|'),
    c => {
      const online = c.online || S.online.has(c.username);
      const row = el('button', { class: 'contact' + (S.chat === c.username ? ' on' : ''), type: 'button', onclick: () => openChat(c.username) }, [
        el('span', { class: 'avatar' + (online ? ' online' : ''), text: initial(c.name) }),
        el('span', { class: 'cinfo' }, [
          el('b', { text: '@' + c.username + (c.isBot ? ' (بوت)' : '') }),
          el('small', { text: previewOf(c) }),
        ]),
        el('span', { class: 'cmeta' }, [
          c.last ? el('small', { text: fmtTime(c.last.ts) }) : null,
          c.unread ? el('span', { class: 'badge', text: String(c.unread) }) : null,
        ]),
      ]);
      return row;
    });
  $('#contactsEmpty').classList.toggle('hidden', items.length > 0);
  // Encrypted previews are decrypted once per contact, then cached on the contact row.
  for (const c of items) {
    if (c.last && c.last.enc && c.last.kind !== 'voice' && c.lastDec === undefined && !c.decTried) decryptLast(c);
  }
}
async function decryptLast(c) {
  c.decTried = true;
  try {
    const r = await api('GET', '/api/messages?with=' + encodeURIComponent(c.username));
    const m = r.messages[r.messages.length - 1];
    if (!m) return;
    const x = { ...m, mine: m.from === S.me };
    await ensureDec(x);
    c.lastDec = x.dec ? x.dec.t : null;
    renderContacts();
  } catch (e) { c.lastDec = 'رسالة مشفرة'; renderContacts(); }
}

let findTimer = null;
function onFind() {
  clearTimeout(findTimer);
  const q = $('#findInput').value.trim();
  if ([...q].length < 2) { $('#findRes').replaceChildren(); return; }
  findTimer = setTimeout(async () => {
    try {
      const r = await api('GET', '/api/users?q=' + encodeURIComponent(q));
      const box = $('#findRes');
      box.replaceChildren(...r.users.map(u => el('div', { class: 'find-row' }, [
        el('span', { class: 'cinfo' }, [el('b', { text: '@' + u.username }), el('small', { text: u.isContact ? 'في جهات اتصالك' : 'مش في جهات اتصالك' })]),
        el('button', { class: 'mini', type: 'button', text: u.isContact ? 'افتح' : 'ضيف', onclick: () => addContact(u.username) }),
      ])));
      if (!r.users.length) box.append(el('p', { class: 'muted', text: 'مفيش حد بالاسم ده' }));
    } catch (e) { toast(errText(e)); }
  }, 300);
}
async function addContact(username) {
  try {
    await api('POST', '/api/contacts', { username });
    $('#findInput').value = '';
    $('#findRes').replaceChildren();
    await loadContacts();
    openChat(username);
  } catch (e) { toast(errText(e)); }
}

// ---------- chat ----------
function openChat(peer) {
  clearCtx();
  S.chat = peer;
  S.typingUntil = 0;
  const info = S.contactInfo.get(peer);
  if (info) info.unread = 0;
  $('#chatCol').classList.add('open');
  $('#peerName').textContent = '@' + peer;
  $('#peerAv').textContent = initial(peer);
  const bot = info && info.isBot;
  $('#micBtn').disabled = !!bot;
  $('#micBtn').title = bot ? 'البوت مش بيسمع الصوت' : 'سجّل رسالة صوتية';
  $('#msgs').replaceChildren();
  renderChatHead();
  setTimerUi();
  if (!S.loaded.has(peer)) loadHistory(peer);
  else renderMessages(true);
  if (info) wsSend({ type: 'read', with: peer });
  renderContacts();
  setTimeout(() => $('#msgInput').focus({ preventScroll: true }), 60);
}
function closeChat() {
  S.chat = null;
  $('#chatCol').classList.remove('open');
  renderContacts();
}

async function loadHistory(peer) {
  if (S.historyBusy.has(peer)) return;
  S.historyBusy.add(peer);
  try {
    const r = await api('GET', '/api/messages?with=' + encodeURIComponent(peer) + '&limit=50');
    const list = [];
    for (const m of r.messages) {
      const x = { ...m, key: 'm' + m.id, mine: m.from === S.me };
      await ensureDec(x);
      list.push(x);
    }
    const local = (S.msgs.get(peer) || []).filter(x => !x.id);
    S.msgs.set(peer, list.concat(local));
    S.loaded.add(peer);
    if (r.timer !== undefined) S.timers.set(peer, r.timer);
    if (S.chat === peer) setTimerUi();
    for (const x of list) S.byId.set(x.id, x);
    if (S.chat === peer) renderMessages(true);
  } catch (e) { toast(errText(e)); }
  finally { S.historyBusy.delete(peer); }
}

function renderChatHead() {
  if (!S.chat) return;
  const info = S.contactInfo.get(S.chat);
  const online = S.online.has(S.chat) || (info && info.online);
  const typing = Date.now() < S.typingUntil;
  const st = $('#peerState');
  st.textContent = typing ? 'بيكتب...' : (online ? 'متصل' : (info && info.isBot ? 'بوت وصلة' : 'مش متصل'));
  st.classList.toggle('typing', typing);
  $('#peerAv').classList.toggle('online', !!online);
}

function ticksFor(m) {
  if (m.status === 'failed') return { t: '!', c: 'fail' };
  if (!m.id) return { t: '◷', c: 'pending' };
  if (m.status === 'read') return { t: '✓✓', c: 'read' };
  if (m.status === 'delivered') return { t: '✓✓', c: 'delivered' };
  return { t: '✓', c: 'sent' };
}

function msgSig(m) {
  return [m.dec ? 'd' : 'p', m.failed ? 'f' : '', m.deleted ? 'x' : '', m.edited ? 'e' : '', m.photoUrl ? 'i' : '', m.replyTo ? 'r' + m.replyTo : '', (m.reactions || []).map(r => r.emoji + r.count + (r.mine ? 'y' : '')).join(',')].join('|');
}
function buildMsg(m) {
  const mine = m.from === S.me;
  const bubble = el('div', { class: 'bubble' });
  if (m.deleted) {
    bubble.append(el('p', { class: 'txt gone-txt', text: mine ? 'مسحت الرسالة دي' : 'الرسالة دي اتمسحت' }));
  } else {
    if (m.replyTo) bubble.append(el('div', { class: 'quote', text: snippetOf(S.byId.get(m.replyTo)) }));
    if (m.kind === 'voice' && m.dec && m.dec.a) bubble.append(voicePlayer(m));
    else if (m.kind === 'photo' && m.dec && m.dec.p) bubble.append(photoView(m));
    else bubble.append(el('p', { class: 'txt', text: m.dec ? (m.dec.t || '') : '...' }));
  }
  const tk = ticksFor(m);
  if (!m.deleted) { const rx = reactionBar(m); if (rx) bubble.append(rx); }
  bubble.append(el('div', { class: 'meta' }, [
    m.edited && !m.deleted ? el('span', { class: 'edited', text: 'اتعدّلت' }) : null,
    m.expiresAt ? el('span', { class: 'timer-dot', text: '⏱', 'aria-label': 'الرسالة دي هتتمسح', title: 'الرسالة دي هتتمسح' }) : null,
    el('span', { class: 'time', text: fmtTime(m.ts) }),
    mine ? el('span', { class: 'tick ' + tk.c, text: tk.t, 'aria-label': 'حالة الرسالة' }) : null,
    m.deleted ? null : el('button', { class: 'like', type: 'button', onclick: () => toggleMsgLike(m) }, [el('span', { text: '♥' }), el('span', { class: 'n', text: String(m.likes || 0) })]),
  ]));
  if (m.id && !m.deleted) bubble.append(msgActions(m, mine));
  const row = el('div', { class: 'row ' + (mine ? 'mine' : 'theirs') }, [bubble]);
  if (m.id && !m.deleted) bubble.addEventListener('click', e => { if (!e.target.closest('button')) row.classList.toggle('show-acts'); });
  return row;
}
function patchMsg(node, m) {
  const tick = node.querySelector('.tick');
  if (tick) { const tk = ticksFor(m); tick.className = 'tick ' + tk.c; tick.textContent = tk.t; }
  const like = node.querySelector('.like');
  if (like) {
    like.classList.toggle('on', !!m.liked);
    like.setAttribute('aria-pressed', String(!!m.liked));
    like.disabled = !m.id;
    like.querySelector('.n').textContent = String(m.likes || 0);
  }
}
function patchMsgById(id) {
  const m = S.byId.get(id);
  if (!m || S.chat !== peerOf(m)) return;
  const node = $('#msgs').querySelector(`[data-key="m${id}"]`) || $('#msgs').querySelector(`[data-key="c${m.cid}"]`);
  if (node) patchMsg(node, m);
}

function renderMessages(scrollEnd) {
  const box = $('#msgs');
  if (!S.chat) return;
  const list = S.msgs.get(S.chat) || [];
  const nearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 120;
  syncList(box, list, m => m.key || ('m' + m.id), msgSig, buildMsg);
  for (const m of list) {
    const node = box.querySelector(`[data-key="${m.key || ('m' + m.id)}"]`);
    if (node) patchMsg(node, m);
  }
  if (scrollEnd || nearBottom) box.scrollTop = box.scrollHeight;
}

function sendTextNow() {
  const input = $('#msgInput');
  const text = input.value.replace(/\s+$/, '').replace(/^\s+/, '');
  if (!text || !S.chat) return;
  const sending = S.chat;
  if (S.ctx && S.ctx.mode === 'edit') {
    const target = S.ctx.m;
    S.ctx = null;
    $('#ctxBar').classList.add('hidden');
    input.value = '';
    $('#sendBtn').classList.remove('ready');
    editMessage(target, text);
    return;
  }
  input.value = '';
  $('#sendBtn').classList.remove('ready');
  flyPlane();
  queueMessage(sending, text, takeReplyId());
}

async function queueMessage(peer, text, replyTo = null) {
  const info = S.contactInfo.get(peer);
  const cid = uid();
  const m = { key: 'c' + cid, cid, from: S.me, to: peer, text: '', ts: Date.now(), status: 'pending', kind: 'text', enc: !(info && info.isBot), dec: { t: text }, likes: 0, liked: false, mine: true, replyTo };
  addMsg(peer, m);
  setLast(peer, m);
  renderMessages(true);
  try {
    if (!m.enc) { wsSend({ type: 'message', to: peer, text, cid, replyTo }); return; }
    m.text = await seal(peer, { t: text });
    wsSend({ type: 'message', to: peer, text: m.text, enc: 1, cid, replyTo });
  } catch (e) {
    m.status = 'failed';
    renderMessages(false);
    toast(e.nokey ? 'الشخص ده لسه مش جاهز للشات المشفر' : 'الرسالة ما اتبعتتش، جرب تاني');
  }
}

async function toggleMsgLike(m) {
  if (!m.id) return;
  const was = !!m.liked;
  m.liked = !was;
  m.likes = Math.max(0, (m.likes || 0) + (was ? -1 : 1));
  patchMsgById(m.id);
  try {
    const r = await api('POST', `/api/messages/${m.id}/like`);
    m.liked = r.liked; m.likes = r.likes;
  } catch (e) {
    m.liked = was; m.likes = (m.likes || 0) + (was ? 1 : -1);
    toast(errText(e));
  }
  patchMsgById(m.id);
}

// Send button: the paper plane flies up and away, and the label changes to "اتبعت".
function flyPlane() {
  const btn = $('#sendBtn');
  btn.classList.add('sent');
  clearTimeout(btn._t);
  btn._t = setTimeout(() => btn.classList.remove('sent'), 1400);
  if (reduceMotion()) return;
  const pl = btn.querySelector('.plane');
  pl.animate([
    { transform: 'translate(0,0) rotate(0deg)', opacity: 1 },
    { transform: 'translate(-6px,-34px) rotate(-16deg)', opacity: 1, offset: 0.45 },
    { transform: 'translate(-16px,-76px) rotate(-28deg) scale(0.6)', opacity: 0 },
  ], { duration: 720, easing: 'cubic-bezier(.2,.7,.3,1)' });
}

// Typing: send at most one "typing" signal every 2.5 seconds.
function onTyping() {
  const now = Date.now();
  if (S.chat && now - S.lastTypingSent > 2500) { S.lastTypingSent = now; wsSend({ type: 'typing', to: S.chat }); }
  $('#sendBtn').classList.toggle('ready', !!$('#msgInput').value.trim());
}

// ---------- voice notes ----------
let rec = null, recChunks = [], recStart = 0, recTick = null, recStop = null, recCancelled = false;
function pickMime() {
  const opts = ['audio/webm;codecs=opus', 'audio/webm', 'audio/mp4', 'audio/ogg;codecs=opus'];
  return opts.find(t => window.MediaRecorder && MediaRecorder.isTypeSupported && MediaRecorder.isTypeSupported(t)) || '';
}
async function startRec() {
  if (S.recording || !S.chat) return;
  if (S.contactInfo.get(S.chat) && S.contactInfo.get(S.chat).isBot) return;
  if (!(navigator.mediaDevices && navigator.mediaDevices.getUserMedia && window.MediaRecorder)) return $('#audioFile').click();
  let stream;
  try { stream = await navigator.mediaDevices.getUserMedia({ audio: true }); }
  catch (e) { return $('#audioFile').click(); }
  const mime = pickMime();
  rec = new MediaRecorder(stream, mime ? { mimeType: mime } : {});
  recChunks = [];
  recCancelled = false;
  rec.ondataavailable = e => { if (e.data && e.data.size) recChunks.push(e.data); };
  rec.onstop = () => {
    stream.getTracks().forEach(t => t.stop());
    const dur = (Date.now() - recStart) / 1000;
    const type = rec.mimeType || mime || 'audio/webm';
    rec = null;
    setRecUi(false);
    if (recCancelled || !recChunks.length) return;
    sendVoice(new Blob(recChunks, { type }), dur);
  };
  recStart = Date.now();
  rec.start();
  S.recording = true;
  setRecUi(true);
  recStop = setTimeout(stopRec, VOICE_MAX_SEC * 1000);
  recTick = setInterval(() => { $('#recTime').textContent = fmtDur((Date.now() - recStart) / 1000); }, 250);
}
function stopRec(cancel) {
  if (!rec) return;
  recCancelled = !!cancel;
  clearTimeout(recStop);
  clearInterval(recTick);
  S.recording = false;
  try { rec.stop(); } catch (e) { setRecUi(false); }
}
function setRecUi(on) {
  $('#recBar').classList.toggle('hidden', !on);
  $('#msgInput').classList.toggle('hidden', on);
  $('#sendBtn').classList.toggle('hidden', on);
  $('#micBtn').classList.toggle('rec', on);
  if (!on) { clearInterval(recTick); clearTimeout(recStop); $('#recTime').textContent = '0:00'; }
}

async function sendVoice(blob, dur) {
  if (!S.chat || !S.priv) return;
  const peer = S.chat;
  if (dur > VOICE_MAX_SEC + 0.5) return toast('أقصى مدة للرسالة الصوتية دقيقة');
  const bytes = new Uint8Array(await blob.arrayBuffer());
  if (!bytes.length) return toast(ERR.empty_file);
  if (bytes.length > VOICE_MAX_BYTES) return toast('الرسالة الصوتية كبيرة، سجّل أقصر');
  const cid = uid();
  const local = { key: 'c' + cid, cid, from: S.me, to: peer, text: '', ts: Date.now(), status: 'pending', kind: 'voice', enc: true, likes: 0, liked: false, mine: true };
  addMsg(peer, local);
  renderMessages(true);
  try {
    // Audio is encrypted with its own random AES key. That key travels inside the message, encrypted for the friend.
    const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes));
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', key));
    const up = await api('POST', '/api/voice', new Blob([concat(iv, ct)]));
    const a = { k: b64(raw), m: blob.type || 'audio/webm', d: Math.round(dur * 10) / 10 };
    local.dec = { t: '', a };
    local.text = await seal(peer, { t: '', a });
    local.voice = '/api/voice/' + up.name;
    wsSend({ type: 'message', to: peer, text: local.text, enc: 1, kind: 'voice', file: up.name, cid });
  } catch (e) {
    local.status = 'failed';
    renderMessages(false);
    toast(e.nokey ? 'الشخص ده لسه مش جاهز للشات المشفر' : errText(e));
  }
}

// Voice player: round play button, bars that fill as it plays, drag on the bars to scrub, duration shown.
function voicePlayer(m) {
  const a = m.dec.a;
  const N = 30;
  const seed = [...(m.file || m.cid || 'x')].reduce((s, c) => (s * 31 + c.charCodeAt(0)) >>> 0, 7);
  const bars = [];
  for (let i = 0; i < N; i++) {
    const h = 22 + (((seed >>> (i % 16)) + i * 37) % 70);
    bars.push(el('i', { style: `height:${h}%` }));
  }
  const barBox = el('div', { class: 'v-bars', role: 'slider', tabindex: '0', 'aria-label': 'مكان التشغيل', 'aria-valuemin': '0', 'aria-valuemax': '100', 'aria-valuenow': '0' }, bars);
  const dur = el('span', { class: 'v-dur', text: fmtDur(a.d) });
  const playBtn = el('button', { class: 'v-play', type: 'button', 'aria-label': 'تشغيل الرسالة الصوتية' }, [el('span', { class: 'tri', 'aria-hidden': 'true' })]);
  const wrap = el('div', { class: 'voice' }, [playBtn, barBox, dur]);
  let audio = null, url = null, loading = null;
  const paintBars = frac => {
    const n = Math.round(frac * N);
    bars.forEach((b, i) => b.classList.toggle('on', i < n));
    barBox.setAttribute('aria-valuenow', String(Math.round(frac * 100)));
  };
  async function load() {
    if (audio) return audio;
    if (!loading) loading = (async () => {
      const r = await WaslaBackend.blobFetch(m.voice);
      if (!r.ok) throw new Error('voice');
      const bytes = new Uint8Array(await r.arrayBuffer());
      const key = await crypto.subtle.importKey('raw', unb64(a.k), { name: 'AES-GCM' }, false, ['decrypt']);
      const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(0, 12) }, key, bytes.slice(12));
      url = URL.createObjectURL(new Blob([pt], { type: a.m }));
      audio = new Audio(url);
      audio.preload = 'auto';
      audio.addEventListener('timeupdate', () => {
        const d = isFinite(audio.duration) && audio.duration > 0 ? audio.duration : a.d;
        paintBars(d ? audio.currentTime / d : 0);
        dur.textContent = fmtDur(audio.currentTime) + ' / ' + fmtDur(d);
      });
      audio.addEventListener('ended', () => { playBtn.classList.remove('playing'); audio.currentTime = 0; paintBars(0); dur.textContent = fmtDur(a.d); });
      return audio;
    })();
    return loading;
  }
  playBtn.addEventListener('click', async () => {
    try {
      const au = await load();
      if (au.paused) { await au.play(); playBtn.classList.add('playing'); }
      else { au.pause(); playBtn.classList.remove('playing'); }
    } catch (e) { toast('الرسالة الصوتية مش بتتفتح دلوقتي'); }
  });
  // Scrub: press on the bars, drag, release. Works with a finger and with a mouse.
  const seekAt = (ev) => {
    const r = barBox.getBoundingClientRect();
    const rtl = getComputedStyle(barBox).direction === 'rtl';
    let f = (ev.clientX - r.left) / r.width;
    if (rtl) f = 1 - f;
    f = Math.min(1, Math.max(0, f));
    paintBars(f);
    if (audio && isFinite(audio.duration)) audio.currentTime = f * audio.duration;
  };
  barBox.addEventListener('pointerdown', async ev => {
    barBox.setPointerCapture(ev.pointerId);
    if (!audio) { try { await load(); } catch (e) { return; } }
    seekAt(ev);
  });
  barBox.addEventListener('pointermove', ev => { if (barBox.hasPointerCapture(ev.pointerId)) seekAt(ev); });
  barBox.addEventListener('pointerup', ev => { if (barBox.hasPointerCapture(ev.pointerId)) barBox.releasePointerCapture(ev.pointerId); });
  return wrap;
}

// ---------- feed ----------
function postSig() { return 'x'; }
function buildPost(p) {
  const card = el('article', { class: 'glass card post' });
  card._p = p;  // handlers read the current post object, so a re-render never leaves them with stale counts
  const name = p.author.name || p.author.username;
  card.append(el('header', { class: 'post-head' }, [
    avatarNode(p.author, 'sm'),
    el('div', { class: 'who' }, [
      el('button', { class: 'linkish', type: 'button', text: '@' + p.author.username, onclick: () => openProfile(p.author.username) }),
      el('small', { text: fmtDay(p.ts) + ' · ' + fmtTime(p.ts) }),
    ]),
  ]));
  if (p.body) card.append(el('p', { class: 'post-body', text: p.body }));
  if (p.photo) card.append(el('img', { class: 'post-img', src: p.photo, alt: 'صورة من ' + name, loading: 'lazy', decoding: 'async' }));
  card.append(el('div', { class: 'actions' }, [
    el('button', { class: 'act like-post', type: 'button', onclick: () => togglePostLike(card) }, [el('span', { text: '♥ ' }), el('span', { class: 'n', text: String(p.likes) })]),
    el('button', { class: 'act cmt', type: 'button', onclick: () => toggleComments(card) }, [el('span', { text: 'تعليق ' }), el('span', { class: 'n', text: String(p.comments) })]),
    ...(p.mine ? [el('button', { class: 'act del', type: 'button', text: 'امسح', onclick: () => deletePost(card) })] : []),
  ]));
  card.append(el('div', { class: 'comments hidden' }));
  return card;
}
function patchPost(card, p) {
  const lk = card.querySelector('.like-post');
  lk.classList.toggle('on', !!p.liked);
  lk.setAttribute('aria-pressed', String(!!p.liked));
  lk.querySelector('.n').textContent = String(p.likes);
  card.querySelector('.cmt .n').textContent = String(p.comments);
}
function avatarNode(author, size) {
  const cls = 'avatar ' + (size || '');
  if (author.avatar) return el('img', { class: cls, src: author.avatar, alt: '', loading: 'lazy', decoding: 'async' });
  return el('span', { class: cls, text: initial(author.username) });
}

function renderFeed() {
  const box = $('#feed');
  syncList(box, S.feed, p => 'p' + p.id, postSig, buildPost);
  for (const p of S.feed) {
    const card = box.querySelector(`[data-key="p${p.id}"]`);
    if (card) { card._p = p; patchPost(card, p); }
  }
  $('#feedMore').classList.toggle('hidden', !S.feedMore || S.feed.length === 0);
  $('#feedEmpty').classList.toggle('hidden', S.feed.length > 0);
}
async function loadFeed(first) {
  if (S.feedBusy) return;
  S.feedBusy = true;
  try {
    const before = !first && S.feed.length ? S.feed[S.feed.length - 1].id : '';
    const r = await api('GET', '/api/feed' + (before ? '?before=' + before : ''));
    if (first) S.feed = r.posts; else S.feed = S.feed.concat(r.posts);
    S.feedMore = r.posts.length === 15;
    renderFeed();
  } catch (e) { toast(errText(e)); }
  finally { S.feedBusy = false; }
}
async function togglePostLike(card) {
  const p = card._p;
  const was = !!p.liked;
  p.liked = !was; p.likes += was ? -1 : 1;
  patchPost(card, p);
  try {
    const r = await api('POST', `/api/posts/${p.id}/like`);
    p.liked = r.liked; p.likes = r.likes;
  } catch (e) { p.liked = was; p.likes += was ? 1 : -1; toast(errText(e)); }
  patchPost(card, p);
}
async function toggleComments(card) {
  const p = card._p;
  const box = card.querySelector('.comments');
  if (S.openComments.has(p.id)) { S.openComments.delete(p.id); box.classList.add('hidden'); box.replaceChildren(); return; }
  S.openComments.add(p.id);
  box.classList.remove('hidden');
  await drawComments(card);
}
async function drawComments(card) {
  const p = card._p;
  const box = card.querySelector('.comments');
  let list;
  try { list = (await api('GET', `/api/posts/${p.id}/comments`)).comments; }
  catch (e) { toast(errText(e)); return; }
  const input = el('input', { type: 'text', maxlength: '300', placeholder: 'اكتب تعليق', 'aria-label': 'تعليق' });
  const send = el('button', { class: 'mini', type: 'button', text: 'ابعت', onclick: async () => {
    const body = input.value.trim();
    if (!body) return;
    try {
      await api('POST', `/api/posts/${p.id}/comments`, { body });
      p.comments += 1;
      patchPost(card, p);
      await drawComments(card);
    } catch (e) { toast(errText(e)); }
  } });
  const delComment = c => el('button', { class: 'linkish danger', type: 'button', text: 'امسح', onclick: async () => {
    if (!confirm('تمسح التعليق ده؟')) return;
    try {
      await api('DELETE', `/api/comments/${c.id}`);
      p.comments = Math.max(0, p.comments - 1);
      patchPost(card, p);
      await drawComments(card);
    } catch (e) { toast(errText(e)); }
  } });
  const items = list.map(c => el('div', { class: 'cmt-row' }, [
    avatarNode(c.author, 'xs'),
    el('div', { class: 'cmt-body' }, [
      el('b', { text: '@' + c.author.username }),
      el('p', { text: c.body }),
      el('button', { class: 'like-c' + (c.liked ? ' on' : ''), type: 'button', 'aria-pressed': String(!!c.liked), onclick: async () => {
        try {
          const r = await api('POST', `/api/comments/${c.id}/like`);
          c.liked = r.liked; c.likes = r.likes;
          await drawComments(card);
        } catch (e) { toast(errText(e)); }
      } }, [el('span', { text: '♥ ' }), el('span', { text: String(c.likes) })]),
      ...(c.mine ? [delComment(c)] : []),
    ]),
  ]));
  box.replaceChildren(el('div', { class: 'cmt-list' }, items.length ? items : [el('p', { class: 'muted', text: 'مفيش تعليقات لسه' })]), el('div', { class: 'cmt-in' }, [input, send]));
}

// Post composer: text post, or a photo post with the text as its caption.
async function publishPost() {
  const ta = $('#postText');
  const body = ta.value.trim();
  const file = $('#postPhoto').files[0];
  if (!file && !body) return toast('اكتب حاجة الأول');
  const btn = $('#postGo');
  btn.disabled = true;
  try {
    if (file) {
      const r = await api('POST', '/api/posts/photo?caption=' + encodeURIComponent(body), file);
      S.feed.unshift(r.post);
    } else {
      const r = await api('POST', '/api/posts', { body });
      S.feed.unshift(r.post);
    }
    ta.value = '';
    $('#postPhoto').value = '';
    $('#postPhotoName').textContent = '';
    renderFeed();
    toast('اتنشر');
  } catch (e) { toast(errText(e)); }
  finally { btn.disabled = false; }
}

// ---------- stories ----------
async function loadStories() {
  try { S.storyGroups = (await api('GET', '/api/stories')).stories; renderStories(); }
  catch (e) { /* keep the bar as it was */ }
}
function renderStories() {
  const bar = $('#stories');
  const mine = S.storyGroups.find(g => g.mine);
  const others = S.storyGroups.filter(g => !g.mine);
  const addBtn = el('label', { class: 'story add', title: 'ضيف صورة لقصتك' }, [el('span', { class: 'plus', text: '+' }), el('small', { text: 'قصتي' })]);
  const input = el('input', { type: 'file', accept: 'image/*', class: 'hidden', id: 'storyFile' });
  input.addEventListener('change', () => addStory(input));
  addBtn.append(input);
  const mineBtn = mine ? el('button', { class: 'story seen', type: 'button', onclick: () => openStories(mine) }, [el('span', { class: 'ring' }, [avatarNode(mine, '')]), el('small', { text: 'قصتي' })]) : null;
  bar.replaceChildren(mineBtn ? mineBtn : addBtn, ...others.map(g => el('button', { class: 'story', type: 'button', onclick: () => openStories(g) }, [
    el('span', { class: 'ring' }, [avatarNode(g, '')]),
    el('small', { text: '@' + g.username }),
  ])));
  if (mineBtn) bar.insertBefore(addBtn, mineBtn.nextSibling);
}
async function addStory(input) {
  const file = input.files && input.files[0];
  if (!file) return;
  try {
    await api('POST', '/api/stories', file);
    toast('القصة اتنشرت، هتفضل 24 ساعة');
    loadStories();
  } catch (e) { toast(errText(e)); }
  input.value = '';
}
function openStories(group) {
  const view = $('#storyView');
  let i = 0;
  const show = () => {
    const it = group.items[i];
    $('#storyImg').src = it.url;
    const left = Math.max(0, Math.round((it.expiresAt - Date.now()) / 3600000));
    $('#storyMeta').textContent = '@' + group.username + ' · ' + fmtTime(it.ts) + ' · باقي حوالي ' + left + ' ساعة';
    clearTimeout(S.storyTimer);
    S.storyTimer = setTimeout(next, 5000);
  };
  const next = () => { i++; if (i >= group.items.length) return closeStories(); show(); };
  view.onclick = e => { if (e.target.id === 'storyClose') return closeStories(); next(); };
  view.classList.remove('hidden');
  show();
}
function closeStories() {
  clearTimeout(S.storyTimer);
  $('#storyView').classList.add('hidden');
  $('#storyImg').removeAttribute('src');
}

// ---------- profile ----------
async function openProfile(username) {
  S.profileUser = username;
  showTab('me');
  const pane = $('#paneMe');
  pane.dataset.user = username;
  try {
    const r = await api('GET', '/api/profile/' + encodeURIComponent(username));
    const p = r.profile;
    $('#profCover').style.backgroundImage = p.cover ? `url("${p.cover}")` : '';
    $('#profCover').classList.toggle('has', !!p.cover);
    $('#profAv').replaceChildren();
    $('#profAv').append(p.avatar ? el('img', { src: p.avatar, alt: '' }) : el('span', { text: initial(p.username) }));
    $('#profName').textContent = '@' + p.username;
    $('#profMeta').textContent = p.posts + ' منشور · ' + p.followers + ' متابع · بيتابع ' + p.following + ' · عضو من ' + fmtDay(p.joined);
    $('#profFollow').textContent = p.followed ? 'شيل المتابعة' : 'تابع';
    $('#profFollow').classList.toggle('on', !!p.followed);
    $('#profBlock').textContent = p.blocked ? 'فك الحظر' : 'احظره';
    $('#profMine').classList.toggle('hidden', !p.isMe);
    $('#profOther').classList.toggle('hidden', p.isMe);
    $('#profAdd').onclick = async () => { await addContact(p.username); showTab('chat'); };
    $('#profItems').replaceChildren(...(r.items.length ? r.items.map(it => {
      const c = buildPost(it);
      patchPost(c, it);
      return c;
    }) : [el('p', { class: 'muted', text: 'مفيش منشورات لسه' })]));
  } catch (e) { toast(errText(e)); }
}
async function deletePost(card) {
  const p = card._p;
  if (!confirm('تمسح البوست ده؟')) return;
  try {
    await api('DELETE', `/api/posts/${p.id}`);
    S.feed = S.feed.filter(x => x.id !== p.id);
    S.openComments.delete(p.id);
    card.remove();
    renderFeed();
    toast('البوست اتمسح');
  } catch (e) { toast(errText(e)); }
}
async function followToggle() {
  const u = S.profileUser;
  try { await api('POST', '/api/follow/' + encodeURIComponent(u)); openProfile(u); }
  catch (e) { toast(errText(e)); }
}
async function blockToggle() {
  const u = S.profileUser;
  const unblock = $('#profBlock').textContent === 'فك الحظر';
  if (!unblock && !confirm('تحظر @' + u + '؟ مش هيقدر يبعتلك رسايل ولا يشوف بروفايلك.')) return;
  try {
    const r = await api('POST', '/api/block/' + encodeURIComponent(u));
    toast(r.blocked ? 'اتحظر' : 'اتفك الحظر');
    openProfile(u);
  } catch (e) { toast(errText(e)); }
}
async function reportUser() {
  const u = S.profileUser;
  const reason = (prompt('اكتب سبب البلاغ عن @' + u) || '').trim();
  if (!reason) return;
  try { await api('POST', '/api/report/' + encodeURIComponent(u), { reason }); toast('البلاغ اتسجل'); }
  catch (e) { toast(errText(e)); }
}

// Bell: unread count from the server, refreshed on new events and every 30 seconds.
const NOTI_TEXT = { like: 'عمل لايك على بوستك', comment: 'علّق على بوستك', follow: 'بدأ يتابعك', message: 'بعتلك رسالة', follow_request: 'طلب متابعة من حساب مقفول' };
async function refreshBell() {
  try {
    const r = await api('GET', '/api/notifications');
    const dot = $('#bellDot');
    dot.textContent = r.unread > 9 ? '9+' : String(r.unread);
    dot.classList.toggle('hidden', !r.unread);
  } catch (e) { /* offline or signed out: try again later */ }
}
async function openNoti() {
  $('#notiSheet').classList.remove('hidden');
  let r;
  try { r = await api('GET', '/api/notifications'); } catch (e) { toast(errText(e)); return; }
  const rows = r.items.map(n => el('button', { class: 'noti-item' + (n.read ? '' : ' new'), type: 'button', onclick: () => {
    $('#notiSheet').classList.add('hidden');
    if (n.kind === 'message') { showTab('chat'); openChat(n.actor.username); }
    else openProfile(n.actor.username);
  } }, [avatarNode(n.actor, 'xs'), el('span', { text: '@' + n.actor.username + ' ' + (NOTI_TEXT[n.kind] || '') }), el('small', { text: fmtDay(n.ts) + ' ' + fmtTime(n.ts) })]));
  $('#notiList').replaceChildren(...(rows.length ? rows : [el('p', { class: 'muted', text: 'مفيش إشعارات لسه' })]));
  try { await api('POST', '/api/notifications/read'); } catch (e) { /* badge stays until next refresh */ }
  $('#bellDot').classList.add('hidden');
}

// Theme: dark is the default. The choice is kept on this device only.
function applyTheme(t) {
  document.documentElement.dataset.theme = t === 'light' ? 'light' : 'dark';
  $('#themeBtn').textContent = t === 'light' ? 'الوضع الداكن' : 'الوضع الفاتح';
}
function toggleTheme() {
  const t = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
  try { localStorage.setItem('wasla-theme', t); } catch (e) { /* private mode: keep it for this visit only */ }
  applyTheme(t);
}

async function uploadPhoto(kind, input) {
  const file = input.files && input.files[0];
  if (!file) return;
  try {
    await api('POST', kind === 'cover' ? '/api/me/cover' : '/api/me/avatar', file);
    toast('الصورة اتحفظت');
    openProfile(S.me);
  } catch (e) { toast(errText(e)); }
  input.value = '';
}

// ---------- chat extras: reply, edit, delete, reactions, photos, disappearing messages ----------
const REACTION_SET = ['\u{1F44D}', '❤️', '\u{1F602}', '\u{1F62E}', '\u{1F622}', '\u{1F64F}'];
const PHOTO_SAFE_BYTES = 1400 * 1024;   // the server takes up to 1536 KB, encryption adds a little
const TIMER_TEXT = { 0: 'الرسايل ما بتتمسحش', 86400: 'بعد 24 ساعة', 604800: 'بعد 7 أيام' };

function snippetOf(m) {
  if (!m) return 'رسالة';
  if (m.deleted) return 'رسالة اتمسحت';
  if (m.kind === 'photo') return 'صورة';
  if (m.kind === 'voice') return 'رسالة صوتية';
  const t = (m.dec && m.dec.t) || '';
  return t.length > 60 ? t.slice(0, 60) + '…' : t;
}
function reactionBar(m) {
  const list = (m.reactions || []).filter(r => r.count > 0);
  if (!list.length) return null;
  return el('div', { class: 'rx' }, list.map(r => el('span', { class: 'rx-chip' + (r.mine ? ' on' : ''), text: r.emoji + (r.count > 1 ? ' ' + r.count : '') })));
}
function msgActions(m, mine) {
  const kids = [el('button', { type: 'button', class: 'act', text: 'رد', onclick: () => setCtx('reply', m) })];
  if (mine && m.kind === 'text') kids.push(el('button', { type: 'button', class: 'act', text: 'تعديل', onclick: () => setCtx('edit', m) }));
  if (mine) kids.push(el('button', { type: 'button', class: 'act danger', text: 'امسح', onclick: () => deleteMessage(m) }));
  const palette = el('div', { class: 'palette' }, REACTION_SET.map(e => el('button', { type: 'button', class: 'emo', text: e, 'aria-label': 'تفاعل ' + e, onclick: () => reactTo(m, e) })));
  return el('div', { class: 'msg-acts' }, [palette, el('div', { class: 'act-row' }, kids)]);
}
function setCtx(mode, m) {
  S.ctx = { mode, m };
  $('#ctxText').textContent = mode === 'reply' ? 'رد على: ' + snippetOf(m) : 'بتعدّل الرسالة';
  $('#ctxBar').classList.remove('hidden');
  const input = $('#msgInput');
  if (mode === 'edit') input.value = (m.dec && m.dec.t) || '';
  input.focus();
}
function clearCtx() {
  const was = S.ctx;
  S.ctx = null;
  const bar = $('#ctxBar');
  if (bar) bar.classList.add('hidden');
  if (was && was.mode === 'edit') { $('#msgInput').value = ''; $('#sendBtn').classList.remove('ready'); }
}
function takeReplyId() {
  const id = S.ctx && S.ctx.mode === 'reply' && S.ctx.m.id ? S.ctx.m.id : null;
  if (S.ctx && S.ctx.mode === 'reply') clearCtx();
  return id;
}
function markDeleted(m) {
  m.deleted = true; m.text = ''; m.dec = { t: '' }; m.voice = null; m.edited = false; m.reactions = [];
}
async function editMessage(m, text) {
  if (!m.id || m.deleted || m.kind !== 'text') return;
  try {
    const wire = m.enc ? await seal(peerOf(m), { t: text }) : text;
    await api('PATCH', '/api/messages/' + m.id, { text: wire });
    m.text = wire; m.dec = { t: text }; m.edited = true; m.failed = false;
    renderMessages(false);
  } catch (e) { toast(errText(e)); }
}
async function deleteMessage(m) {
  if (!m.id || m.deleted) return;
  if (!window.confirm('تمسح الرسالة دي؟')) return;
  try {
    await api('DELETE', '/api/messages/' + m.id);
    markDeleted(m);
    renderMessages(false);
  } catch (e) { toast(errText(e)); }
}
async function reactTo(m, emoji) {
  if (!m.id || m.deleted) return;
  try {
    const r = await api('POST', '/api/messages/' + m.id + '/react', { emoji });
    m.reactions = r.reactions || [];
    renderMessages(false);
  } catch (e) { toast(errText(e)); }
}
function onEditEvent(msg) {
  const m = S.byId.get(msg.id);
  if (!m) return;
  m.text = msg.text; m.edited = true; m.dec = null;
  ensureDec(m).then(() => renderMessages(false));
}
function onDeletedEvent(msg) {
  const m = S.byId.get(msg.id);
  if (!m) return;
  markDeleted(m);
  renderMessages(false);
}
function onReactionEvent(d) {
  const m = S.byId.get(d.id);
  if (!m) return;
  m.reactions = d.reactions || [];
  renderMessages(false);
}
function onTimerEvent(d) {
  S.timers.set(d.with, d.seconds);
  if (S.chat !== d.with) return;
  setTimerUi();
  toast(d.seconds ? 'الرسايل هتتمسح ' + TIMER_TEXT[d.seconds] : 'الرسايل ما بتتمسحش تاني');
}
function onGone(d) {
  for (const id of d.ids || []) {
    const m = S.byId.get(id);
    if (!m) continue;
    const list = S.msgs.get(peerOf(m)) || [];
    const at = list.indexOf(m);
    if (at >= 0) list.splice(at, 1);
    S.byId.delete(id);
  }
  renderMessages(false);
}
function setTimerUi() {
  const sel = $('#timerSel');
  if (!sel || !S.chat) return;
  sel.value = String(S.timers.get(S.chat) || 0);
}
async function changeTimer(sel) {
  const peer = S.chat;
  if (!peer) return;
  try {
    const r = await api('PUT', '/api/chats/' + encodeURIComponent(peer) + '/timer', { seconds: Number(sel.value) });
    S.timers.set(peer, r.seconds);
    toast('اتحفظ');
  } catch (e) { toast(errText(e)); }
  setTimerUi();
}
function photoView(m) {
  const img = el('img', { class: 'photo', alt: 'صورة' });
  if (m.photoUrl) img.src = m.photoUrl; else loadPhoto(m, img);
  return img;
}
async function loadPhoto(m, img) {
  try {
    const r = await WaslaBackend.blobFetch(m.voice);
    if (!r.ok) throw new Error('http');
    const raw = new Uint8Array(await r.arrayBuffer());
    const key = await crypto.subtle.importKey('raw', unb64(m.dec.p.k), { name: 'AES-GCM' }, false, ['decrypt']);
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.slice(0, 12) }, key, raw.slice(12));
    m.photoUrl = URL.createObjectURL(new Blob([pt], { type: m.dec.p.m || 'image/jpeg' }));
    img.src = m.photoUrl;
  } catch (e) { img.alt = 'الصورة مش بتفتح'; img.classList.add('broken'); }
}
async function shrinkPhoto(file) {
  const bmp = await createImageBitmap(file);
  let max = 1600;
  for (let pass = 0; pass < 4; pass++) {
    const scale = Math.min(1, max / Math.max(bmp.width, bmp.height));
    const c = document.createElement('canvas');
    c.width = Math.max(1, Math.round(bmp.width * scale));
    c.height = Math.max(1, Math.round(bmp.height * scale));
    c.getContext('2d').drawImage(bmp, 0, 0, c.width, c.height);
    for (const q of [0.85, 0.7, 0.55]) {
      const b = await new Promise(res => c.toBlob(res, 'image/jpeg', q));
      if (b && b.size <= PHOTO_SAFE_BYTES) return b;
    }
    max = Math.round(max * 0.7);
  }
  return null;
}
async function sendPhoto(file) {
  if (!S.chat || !S.priv) return;
  const peer = S.chat;
  const info = S.contactInfo.get(peer);
  if (info && info.isBot) return toast('البوت مش بيشوف الصور');
  let blob = null;
  try { blob = await shrinkPhoto(file); } catch (e) { return toast('الصورة دي مش مقروءة، جرب صورة تانية'); }
  if (!blob) return toast('الصورة كبيرة قوي، جرب صورة أصغر');
  const bytes = new Uint8Array(await blob.arrayBuffer());
  const cid = uid();
  const replyTo = takeReplyId();
  const local = { key: 'c' + cid, cid, from: S.me, to: peer, text: '', ts: Date.now(), status: 'pending', kind: 'photo', enc: true, likes: 0, liked: false, mine: true, replyTo };
  addMsg(peer, local);
  renderMessages(true);
  try {
    // Same idea as voice: the photo gets its own random AES key, and that key travels inside the encrypted message.
    const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes));
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', key));
    const up = await api('POST', '/api/photo', new Blob([concat(iv, ct)]));
    const p = { k: b64(raw), m: 'image/jpeg' };
    local.dec = { t: '', p };
    local.text = await seal(peer, { t: '', p });
    local.voice = '/api/voice/' + up.name;
    wsSend({ type: 'message', to: peer, text: local.text, enc: 1, kind: 'photo', file: up.name, cid, replyTo });
  } catch (e) {
    local.status = 'failed';
    renderMessages(false);
    toast(e.nokey ? 'الشخص ده لسه مش جاهز للشات المشفر' : errText(e));
  }
}

// ---------- account sheet ----------
function setPrivacyUi(on) {
  const b = $('#privBtn');
  b.dataset.on = on ? '1' : '0';
  b.textContent = on ? 'الحساب مقفول، اضغط تفتحه' : 'اقفل الحساب';
  $('#privNote').textContent = on ? 'اللي مش متابعك مش هيشوف منشوراتك، والطلبات بتستنى موافقتك.' : 'أي حد يقدر يشوف منشوراتك.';
}
async function loadPrivacy() {
  if (!$('#privBtn') || !S.me) return;
  try { const r = await api('GET', '/api/profile/' + encodeURIComponent(S.me)); setPrivacyUi(!!(r.profile && r.profile.private)); }
  catch (e) { /* keep the default text */ }
}
async function togglePrivacy() {
  const next = $('#privBtn').dataset.on !== '1';
  try { const r = await api('PUT', '/api/me/privacy', { private: next }); setPrivacyUi(!!r.private); toast('اتحفظ'); loadRequests(); }
  catch (e) { toast(errText(e)); }
}
async function loadRequests() {
  const box = $('#frList');
  if (!box || !S.me) return;
  try {
    const r = await api('GET', '/api/follow-requests');
    const rows = (r.requests || []).map(q => el('div', { class: 'fr-row' }, [
      el('span', { class: 'fr-name', text: '@' + q.username }),
      el('button', { type: 'button', class: 'mini', text: 'اقبل', onclick: () => decideRequest(q.username, 'approve') }),
      el('button', { type: 'button', class: 'mini', text: 'ارفض', onclick: () => decideRequest(q.username, 'deny') }),
    ]));
    box.replaceChildren(...(rows.length ? rows : [el('p', { class: 'muted', text: 'مفيش طلبات متابعة دلوقتي', style: 'margin:0' })]));
  } catch (e) { box.replaceChildren(); }
}
async function decideRequest(username, action) {
  try { await api('POST', '/api/follow-requests/' + encodeURIComponent(username) + '/' + action); toast(action === 'approve' ? 'اتقبل الطلب' : 'اترفض الطلب'); }
  catch (e) { toast(errText(e)); }
  loadRequests();
}
async function changePassword() {
  const oldP = $('#pwOld').value;
  const newP = $('#pwNew').value;
  const note = $('#pwNote');
  note.textContent = '';
  if (!oldP) { note.textContent = 'اكتب الباسورد القديم'; return; }
  if (!checkPass(newP)) { note.textContent = 'الباسورد الجديد لازم يبقى 8 حروف على الأقل، وفيه حروف وأرقام'; return; }
  if (oldP === newP) { note.textContent = 'الباسورد الجديد لازم يكون غير القديم'; return; }
  const btn = $('#pwGo');
  btn.disabled = true;
  const body = { oldPassword: oldP, newPassword: newP };
  try {
    // The private key is re-wrapped with the new password on this device, so the same key still opens every chat.
    if (S.meKeys && S.meKeys.wrapped) {
      const cur = typeof S.meKeys.wrapped === 'string' ? JSON.parse(S.meKeys.wrapped) : S.meKeys.wrapped;
      let next = null;
      try { next = await WaslaWrap.rewrap(oldP, newP, cur); }
      catch (e) { note.textContent = 'الباسورد القديم غلط'; return; }
      body.wrappedKey = JSON.stringify(next);
    }
    await api('POST', '/api/password/change', body);
    if (body.wrappedKey) S.meKeys = { ...S.meKeys, wrapped: JSON.parse(body.wrappedKey) };
    $('#pwOld').value = '';
    $('#pwNew').value = '';
    note.textContent = 'الباسورد اتغير. الأجهزة التانية اتفصلت.';
  } catch (e) {
    note.textContent = e.data && e.data.error === 'wrong_password' ? 'الباسورد القديم غلط' : errText(e);
  } finally { btn.disabled = false; }
}

async function openSheet() {
  loadPrivacy();
  loadRequests();
  $('#sheet').classList.remove('hidden');
  $('#warn').classList.add('hidden');
  $('#acctName').textContent = '@' + S.me;
  try {
    const a = await api('GET', '/api/account');
    S.meEmail = a.emailLinked;
    $('#acctMail').textContent = a.emailLinked ? 'متربط بإيميل: ' + a.email : 'مش متربط بإيميل';
    $('#linkBox').classList.toggle('hidden', a.emailLinked);
    $('#linkNote').textContent = a.mailReady ? '' : 'مفيش إعداد إيميل على السيرفر، الكود هيظهر في اللوج عند الإدارة.';
  } catch (e) { toast(errText(e)); }
}
async function linkStart() {
  const email = $('#linkMail').value.trim();
  try {
    await api('POST', '/api/account/email/start', { email });
    $('#linkStep2').classList.remove('hidden');
    toast('الكود اتبعت على الإيميل');
  } catch (e) { toast(errText(e)); }
}
async function linkConfirm() {
  try {
    const r = await api('POST', '/api/account/email/confirm', { code: $('#linkCode').value.trim() });
    S.meEmail = true;
    toast('الإيميل اتربط. حسابك هيفضل محفوظ');
    openSheet();
    $('#linkCode').value = '';
    $('#linkStep2').classList.add('hidden');
    return r;
  } catch (e) { toast(errText(e)); }
}

// ---------- navigation ----------
function showTab(name) {
  for (const b of $$('[data-tab]')) b.classList.toggle('on', b.dataset.tab === name);
  for (const p of $$('.pane')) p.classList.toggle('on', p.id === 'pane' + name[0].toUpperCase() + name.slice(1));
  if (name === 'feed') renderFeed();
  if (name === 'me' && !S.profileUser) openProfile(S.me);
}

// ---------- wire up ----------
function wire() {
  $('#tabLogin').onclick = () => setMode('login');
  $('#tabSignup').onclick = () => setMode('signup');
  $('#authForm').addEventListener('submit', submitAuth);
  $('#forgot').onclick = () => { $('#resetBox').classList.remove('hidden'); $('#authForm').classList.add('hidden'); $('#forgot').classList.add('hidden'); $('#rUser').value = $('#aUser').value.trim(); };
  $('#rGo1').onclick = resetStart;
  $('#rGo2').onclick = resetConfirm;
  $('#rBack').onclick = () => { $('#resetBox').classList.add('hidden'); $('#authForm').classList.remove('hidden'); $('#forgot').classList.remove('hidden'); };
  $('#unlockForm').addEventListener('submit', submitUnlock);
  $('#unlockOut').onclick = async () => { await forgetKey(); S.me = null; try { await api('POST', '/api/logout'); } catch (e) { /* ignore */ } showAuth(); };

  for (const b of $$('[data-tab]')) b.addEventListener('click', () => { S.profileUser = b.dataset.tab === 'me' ? S.profileUser : null; showTab(b.dataset.tab); });
  $('#acctBtn').onclick = openSheet;
  $('#sheetClose').onclick = () => $('#sheet').classList.add('hidden');
  $('#logoutBtn').onclick = askLogout;
  $('#warnYes').onclick = confirmDelete;
  $('#warnNo').onclick = () => $('#warn').classList.add('hidden');
  $('#linkGo1').onclick = linkStart;
  $('#mailGo').onclick = mailConfirm;
  $('#mailResend').onclick = mailResend;
  $('#mailSkip').onclick = () => { $('#mailStep').classList.add('hidden'); enterApp(); };
  $('#linkGo2').onclick = linkConfirm;

  $('#findInput').addEventListener('input', onFind);
  $('#backBtn').onclick = closeChat;
  $('#msgInput').addEventListener('input', onTyping);
  $('#msgInput').addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); sendTextNow(); } });
  $('#sendBtn').addEventListener('click', () => sendTextNow());
  $('#micBtn').addEventListener('click', () => (S.recording ? stopRec(false) : startRec()));
  $('#recCancel').addEventListener('click', () => stopRec(true));
  $('#recSend').addEventListener('click', () => stopRec(false));
  $('#audioFile').addEventListener('change', async e => {
    const f = e.target.files && e.target.files[0];
    e.target.value = '';
    if (!f) return;
    const url = URL.createObjectURL(f);
    const au = new Audio(url);
    au.addEventListener('loadedmetadata', () => {
      URL.revokeObjectURL(url);
      if (au.duration > VOICE_MAX_SEC + 0.5) return toast('أقصى مدة للرسالة الصوتية دقيقة');
      sendVoice(f, isFinite(au.duration) ? au.duration : 0);
    });
    au.addEventListener('error', () => { URL.revokeObjectURL(url); toast('الملف ده مش صوت'); });
  });

  $('#postGo').onclick = publishPost;
  $('#postPhoto').addEventListener('change', () => { const f = $('#postPhoto').files[0]; $('#postPhotoName').textContent = f ? f.name : ''; });
  $('#feedMore').onclick = () => loadFeed(false);

  $('#avatarFile').addEventListener('change', e => uploadPhoto('avatar', e.target));
  $('#coverFile').addEventListener('change', e => uploadPhoto('cover', e.target));
  $('#profChat').onclick = () => showTab('chat');
  $('#profFollow').onclick = followToggle;
  $('#profBlock').onclick = blockToggle;
  $('#profReport').onclick = reportUser;
  $('#bellBtn').onclick = openNoti;
  $('#notiClose').onclick = () => $('#notiSheet').classList.add('hidden');
  $('#themeBtn').onclick = toggleTheme;
  let savedTheme = 'dark';
  try { savedTheme = localStorage.getItem('wasla-theme') || 'dark'; } catch (e) { /* keep default */ }
  applyTheme(savedTheme);
  setInterval(() => { if (S.me) refreshBell(); }, 30000);
  $('#storyClose').addEventListener('click', closeStories);
  $('#timerSel').addEventListener('change', e => changeTimer(e.target));
  $('#photoBtn').addEventListener('click', () => $('#chatPhoto').click());
  $('#chatPhoto').addEventListener('change', e => { const f = e.target.files && e.target.files[0]; e.target.value = ''; if (f) sendPhoto(f); });
  $('#ctxX').addEventListener('click', clearCtx);
  $('#privBtn').addEventListener('click', togglePrivacy);
  $('#pwGo').addEventListener('click', changePassword);

  addEventListener('resize', setVh);
  if (window.visualViewport) visualViewport.addEventListener('resize', setVh);
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState !== 'visible' || !S.me) return;
    connect();
    loadContacts();
    loadStories();
    if (S.chat) {
      wsSend({ type: 'read', with: S.chat });
      if (S.loaded.has(S.chat)) loadHistory(S.chat);
    }
    if ($('#paneFeed').classList.contains('on')) loadFeed(true);
    refreshBell();
  });
}

async function boot() {
  setVh();
  wire();
  setMode('login');
  try {
    const r = await api('GET', '/api/me');
    S.meEmail = r.user.emailLinked;
    await afterSignIn(r.user, null);
  } catch (e) {
    showAuth();
  }
}
boot();
