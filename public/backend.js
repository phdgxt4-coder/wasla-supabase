/* Wasla backend adapter.
 * Replaces the old Express API and WebSocket with Supabase (Auth, Postgres RPCs, Storage, Realtime).
 * app.js calls WaslaBackend.api(...) instead of fetch, and uses WaslaSocket instead of WebSocket.
 * The end-to-end encryption stays in app.js and keywrap.js; the server only ever sees ciphertext.
 */
(function () {
  'use strict';

  var CFG = window.WASLA_CONFIG || {};
  var FAKE = '@wasla.local';
  var configured = !!(CFG.SUPABASE_URL && CFG.SUPABASE_ANON_KEY) &&
    !/YOUR-/.test(CFG.SUPABASE_URL + CFG.SUPABASE_ANON_KEY);
  var sb = (configured && window.supabase)
    ? window.supabase.createClient(CFG.SUPABASE_URL, CFG.SUPABASE_ANON_KEY, {
        auth: { persistSession: true, autoRefreshToken: true, detectSessionInUrl: false }
      })
    : null;
  if (!sb) console.warn('Wasla: public/config.js is not filled in yet.');

  var KNOWN = ['bad_username', 'bad_password', 'username_taken', 'invalid_credentials', 'too_many',
    'not_signed_in', 'not_found', 'user_not_found', 'not_contact', 'bad_text', 'bad_voice', 'bad_keys',
    'keys_exist', 'too_large', 'empty_file', 'not_image', 'bad_email', 'email_taken', 'email_linked',
    'mail_failed', 'bad_code', 'code_expired', 'server_error', 'blocked', 'not_yours', 'bad_target',
    'no_profile', 'bad_reason', 'bad_seconds'];
  var STATUS = { not_signed_in: 401, no_profile: 401, invalid_credentials: 401, not_found: 404,
    user_not_found: 404, too_many: 429, server_error: 500, too_large: 413 };

  // Map any thrown error to one of the codes app.js knows how to show.
  function codeOf(e, ctx) {
    var m = String((e && (e.message || e.msg)) || '');
    if (KNOWN.indexOf(m) !== -1) return m;
    if (/invalid login/i.test(m)) return 'invalid_credentials';
    if (/already (been )?registered|already exists|duplicate key|unique/i.test(m)) {
      return ctx === 'email' ? 'email_taken' : 'username_taken';
    }
    if (/rate limit|too many|over_email_send_rate|over_request/i.test(m) || (e && e.status === 429)) return 'too_many';
    if (/expired/i.test(m)) return 'code_expired';
    if (/token|otp/i.test(m)) return 'bad_code';
    if (/invalid.*email|email.*invalid/i.test(m)) return 'bad_email';
    if (/JWT|session/i.test(m)) return 'not_signed_in';
    return 'server_error';
  }
  function fail(code) {
    var err = new Error('http');
    err.status = STATUS[code] || 400;
    err.data = { error: code };
    return err;
  }
  function wrap(e, ctx) {
    if (e && e.data && e.data.error) return e;
    if (e && e.network) return e;
    return fail(codeOf(e, ctx));
  }

  async function rpc(name, args) {
    if (!sb) throw fail('server_error');
    var res = await sb.rpc(name, args || {});
    if (res.error) throw wrap(res.error);
    return res.data;
  }
  async function session() {
    if (!sb) return null;
    var res = await sb.auth.getSession();
    return res.data ? res.data.session : null;
  }
  async function requireSession() {
    var s = await session();
    if (!s) throw fail('not_signed_in');
    return s;
  }

  function norm(v) { return String(v == null ? '' : v).trim().toLowerCase(); }
  function goodPass(p) { return typeof p === 'string' && p.length >= 8 && p.length <= 64 && /[A-Za-z]/.test(p) && /\d/.test(p); }
  function goodEmail(e) { return e.length <= 120 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e); }
  var CODE_RE = /^\d{6}$/;

  // ---------- signed URLs for private Storage objects ----------
  var IMG_KEYS = { photo: 1, avatar: 1, cover: 1, url: 1 };
  var signCache = new Map();
  function isName(v) { return typeof v === 'string' && v.length > 0 && !/^(https?:|data:|blob:|\/)/.test(v); }
  function collect(o, out) {
    if (Array.isArray(o)) { o.forEach(function (x) { collect(x, out); }); }
    else if (o && typeof o === 'object') {
      Object.keys(o).forEach(function (k) {
        var v = o[k];
        if (IMG_KEYS[k] && isName(v)) out.push(v); else collect(v, out);
      });
    }
    return out;
  }
  function rewrite(o) {
    if (Array.isArray(o)) { o.forEach(rewrite); }
    else if (o && typeof o === 'object') {
      Object.keys(o).forEach(function (k) {
        var v = o[k];
        if (IMG_KEYS[k] && isName(v)) o[k] = (signCache.get(v) || {}).url || null;
        else rewrite(v);
      });
    }
    return o;
  }
  async function signed(payload) {
    if (!payload || typeof payload !== 'object') return payload || {};
    var names = collect(payload, []);
    if (!names.length) return payload;
    var now = Date.now();
    var need = Array.from(new Set(names)).filter(function (n) {
      var c = signCache.get(n);
      return !(c && c.exp > now + 60000);
    });
    if (need.length) {
      var res = await sb.storage.from('media').createSignedUrls(need, 3600);
      if (!res.error && res.data) {
        res.data.forEach(function (row) {
          if (row.signedUrl) signCache.set(row.path, { url: row.signedUrl, exp: now + 3500000 });
        });
      }
    }
    return rewrite(payload);
  }

  // ---------- uploads ----------
  var EXT = { 'image/jpeg': 'jpg', 'image/png': 'png', 'image/gif': 'gif', 'image/webp': 'webp',
    'audio/webm': 'webm', 'audio/ogg': 'ogg', 'audio/mp4': 'm4a', 'audio/mpeg': 'mp3' };
  function randHex() {
    var a = new Uint8Array(12);
    crypto.getRandomValues(a);
    return Array.prototype.map.call(a, function (b) { return ('0' + b.toString(16)).slice(-2); }).join('');
  }
  async function upload(bucket, blob, isImage) {
    if (!(blob instanceof Blob) || !blob.size) throw fail('empty_file');
    if (blob.size > 5 * 1024 * 1024) throw fail('too_large');
    var base = String(blob.type || '').split(';')[0];
    var ext = EXT[base];
    if (isImage && !ext) throw fail('not_image');
    var s = await requireSession();
    var name = s.user.id + '_' + randHex() + '.' + (ext || 'bin');
    var opts = { upsert: false, contentType: (bucket === 'media') ? base : 'application/octet-stream' };
    var res = await sb.storage.from(bucket).upload(name, blob, opts);
    if (res.error) throw fail(/size|large/i.test(res.error.message || '') ? 'too_large' : 'server_error');
    return name;
  }

  // ---------- auth flows ----------
  async function signup(b) {
    var username = norm(b.username);
    if (!/^[a-z0-9_]{3,20}$/.test(username)) throw fail('bad_username');
    if (!goodPass(b.password)) throw fail('bad_password');
    var res = await sb.auth.signUp({ email: username + FAKE, password: b.password });
    if (res.error) throw wrap(res.error);
    if (!res.data.session) throw fail('server_error');
    if (res.data.user && res.data.user.identities && res.data.user.identities.length === 0) throw fail('username_taken');
    try {
      var user = await rpc('create_profile', { p_username: username, p_pub: b.publicKey, p_wrapped: b.wrappedKey });
      return { user: user };
    } catch (e) {
      await sb.auth.signOut();
      throw e;
    }
  }

  async function login(b) {
    var id = norm(b.username);
    var email = id.indexOf('@') !== -1 ? id : id + FAKE;
    var res = await sb.auth.signInWithPassword({ email: email, password: String(b.password || '') });
    if (res.error) throw wrap(res.error);
    try {
      return { user: await rpc('me_json') };
    } catch (e) {
      await sb.auth.signOut();
      throw fail('user_not_found');
    }
  }

  var pendingEmail = null;

  async function accountGet() {
    var s = await requireSession();
    var user = await rpc('me_json');
    var mail = s.user.email || '';
    return { emailLinked: !!user.emailLinked, email: (user.emailLinked && mail && mail.indexOf(FAKE) === -1) ? mail : null, mailReady: true };
  }

  async function emailStart(b) {
    await requireSession();
    var email = norm(b.email);
    if (!goodEmail(email)) throw fail('bad_email');
    var res = await sb.auth.updateUser({ email: email });
    if (res.error) throw wrap(res.error, 'email');
    pendingEmail = email;
    return { ok: true };
  }

  async function emailConfirm(b) {
    await requireSession();
    var code = String(b.code || '').trim();
    if (!CODE_RE.test(code)) throw fail('bad_code');
    if (!pendingEmail) throw fail('code_expired');
    var res = await sb.auth.verifyOtp({ email: pendingEmail, token: code, type: 'email_change' });
    if (res.error) throw wrap(res.error);
    await rpc('set_linked_email', { p_email: pendingEmail });
    pendingEmail = null;
    return { ok: true, emailLinked: true };
  }

  async function passwordChange(b) {
    var s = await requireSession();
    if (!goodPass(b.newPassword)) throw fail('bad_password');
    var check = await sb.auth.signInWithPassword({ email: s.user.email, password: String(b.oldPassword || '') });
    if (check.error) throw fail('invalid_credentials');
    var res = await sb.auth.updateUser({ password: b.newPassword });
    if (res.error) throw wrap(res.error);
    if (b.wrappedKey) await rpc('update_wrapped_key', { p_wrapped: String(b.wrappedKey) });
    return { ok: true };
  }

  // Reset works only with a real linked email (the fake username address gets no mail).
  async function resetStart(b) {
    var id = norm(b.username);
    if (id.indexOf('@') === -1) throw fail('bad_email');
    var res = await sb.auth.resetPasswordForEmail(id);
    if (res.error) throw wrap(res.error);
    return { ok: true };
  }

  async function resetConfirm(b) {
    var id = norm(b.username);
    var code = String(b.code || '').trim();
    if (id.indexOf('@') === -1) throw fail('bad_email');
    if (!CODE_RE.test(code)) throw fail('bad_code');
    if (!goodPass(b.password)) throw fail('bad_password');
    var v = await sb.auth.verifyOtp({ email: id, token: code, type: 'recovery' });
    if (v.error) throw wrap(v.error);
    var u = await sb.auth.updateUser({ password: b.password });
    if (u.error) throw wrap(u.error);
    await sb.auth.signOut();
    return { ok: true };
  }

  async function logout() {
    if (sb) await sb.auth.signOut();
    return { ok: true };
  }

  async function deleteAccount() {
    await requireSession();
    await rpc('delete_me');
    await sb.auth.signOut();
    return { ok: true };
  }

  // ---------- storage blob reads for chat voice and photos ----------
  async function blobFetch(url) {
    var m = /^\/api\/voice\/([A-Za-z0-9._-]+)$/.exec(String(url || ''));
    if (!m || !sb) return new Response(null, { status: 404 });
    await requireSession();
    var res = await sb.storage.from('voice').download(m[1]);
    if (res.error || !res.data) return new Response(null, { status: 404 });
    return new Response(res.data, { status: 200 });
  }

  // ---------- route table ----------
  var N = function (s) { return Number(s); };
  var R = [];
  function on(method, re, fn) { R.push({ m: method, re: re, fn: fn }); }

  on('GET', /^\/api\/me$/, async function () {
    await requireSession();
    return { user: await rpc('me_json') };
  });
  on('POST', /^\/api\/signup$/, function (_, b) { return signup(b); });
  on('POST', /^\/api\/login$/, function (_, b) { return login(b); });
  on('POST', /^\/api\/logout$/, function () { return logout(); });
  on('DELETE', /^\/api\/account$/, function () { return deleteAccount(); });
  on('GET', /^\/api\/account$/, function () { return accountGet(); });
  on('POST', /^\/api\/account\/email\/start$/, function (_, b) { return emailStart(b); });
  on('POST', /^\/api\/account\/email\/confirm$/, function (_, b) { return emailConfirm(b); });
  on('POST', /^\/api\/password\/change$/, function (_, b) { return passwordChange(b); });
  on('POST', /^\/api\/password\/reset\/start$/, function (_, b) { return resetStart(b); });
  on('POST', /^\/api\/password\/reset\/confirm$/, function (_, b) { return resetConfirm(b); });

  on('GET', /^\/api\/keys\/([^/]+)$/, function (m) { return rpc('get_keys', { p_username: norm(m[1]) }); });
  on('PUT', /^\/api\/keys$/, function (_, b) { return rpc('set_keys', { p_pub: b.publicKey, p_wrapped: b.wrappedKey }); });

  on('GET', /^\/api\/contacts$/, function () { return rpc('list_contacts'); });
  on('POST', /^\/api\/contacts$/, function (_, b) { return rpc('add_contact', { p_username: norm(b.username) }); });
  on('GET', /^\/api\/users$/, function (_, __, q) { return rpc('search_users', { p_q: q.get('q') || '' }); });

  on('GET', /^\/api\/messages$/, function (_, __, q) {
    var before = q.get('before');
    return rpc('chat_messages', { p_with: norm(q.get('with')), p_before: before ? N(before) : null, p_limit: N(q.get('limit') || 50) });
  });
  on('PATCH', /^\/api\/messages\/(\d+)$/, function (m, b) { return rpc('edit_message', { p_id: N(m[1]), p_text: b.text }); });
  on('DELETE', /^\/api\/messages\/(\d+)$/, function (m) { return rpc('delete_message', { p_id: N(m[1]) }); });
  on('POST', /^\/api\/messages\/(\d+)\/react$/, function (m, b) { return rpc('react_message', { p_id: N(m[1]), p_emoji: b.emoji }); });
  on('POST', /^\/api\/messages\/(\d+)\/like$/, function (m) { return rpc('like_message', { p_id: N(m[1]) }); });
  on('PUT', /^\/api\/chats\/([^/]+)\/timer$/, function (m, b) { return rpc('set_timer', { p_with: norm(m[1]), p_seconds: N(b.seconds) }); });
  on('POST', /^\/api\/voice$/, async function (_, b) { return { name: await upload('voice', b, false) }; });
  on('POST', /^\/api\/photo$/, async function (_, b) { return { name: await upload('voice', b, false) }; });

  on('GET', /^\/api\/feed$/, function (_, __, q) {
    var before = q.get('before');
    return rpc('feed', { p_before: before ? N(before) : null, p_limit: 20 });
  });
  on('POST', /^\/api\/posts$/, function (_, b) { return rpc('create_post', { p_body: b.body || '', p_kind: 'text', p_file: null }); });
  on('POST', /^\/api\/posts\/photo$/, async function (_, b, q) {
    var name = await upload('media', b, true);
    return rpc('create_post', { p_body: q.get('caption') || '', p_kind: 'photo', p_file: name });
  });
  on('DELETE', /^\/api\/posts\/(\d+)$/, function (m) { return rpc('delete_post', { p_id: N(m[1]) }); });
  on('POST', /^\/api\/posts\/(\d+)\/like$/, function (m) { return rpc('like_post', { p_id: N(m[1]) }); });
  on('GET', /^\/api\/posts\/(\d+)\/comments$/, function (m) { return rpc('post_comments', { p_id: N(m[1]) }); });
  on('POST', /^\/api\/posts\/(\d+)\/comments$/, function (m, b) { return rpc('add_comment', { p_id: N(m[1]), p_body: b.body || '' }); });
  on('DELETE', /^\/api\/comments\/(\d+)$/, function (m) { return rpc('delete_comment', { p_id: N(m[1]) }); });
  on('POST', /^\/api\/comments\/(\d+)\/like$/, function (m) { return rpc('like_comment', { p_id: N(m[1]) }); });

  on('GET', /^\/api\/stories$/, function () { return rpc('stories_list'); });
  on('POST', /^\/api\/stories$/, async function (_, b) {
    var name = await upload('media', b, true);
    return rpc('add_story', { p_file: name });
  });

  on('GET', /^\/api\/profile\/([^/]+)$/, function (m) { return rpc('profile_get', { p_username: norm(m[1]) }); });
  on('POST', /^\/api\/follow\/([^/]+)$/, function (m) { return rpc('follow_toggle', { p_username: norm(m[1]) }); });
  on('POST', /^\/api\/block\/([^/]+)$/, function (m) { return rpc('block_toggle', { p_username: norm(m[1]) }); });
  on('POST', /^\/api\/report\/([^/]+)$/, function (m, b) { return rpc('report_user', { p_username: norm(m[1]), p_reason: String(b.reason || '') }); });

  on('GET', /^\/api\/notifications$/, function () { return rpc('notifications_list'); });
  on('POST', /^\/api\/notifications\/read$/, function () { return rpc('notifications_read'); });

  on('POST', /^\/api\/me\/(avatar|cover)$/, async function (m, b) {
    var name = await upload('media', b, true);
    return rpc('set_avatar', { p_kind: m[1], p_file: name });
  });
  on('PUT', /^\/api\/me\/privacy$/, function (_, b) { return rpc('set_privacy', { p_private: !!b.private }); });
  on('GET', /^\/api\/follow-requests$/, function () { return rpc('follow_requests_list'); });
  on('POST', /^\/api\/follow-requests\/([^/]+)\/(approve|deny)$/, function (m) {
    return rpc('answer_follow_request', { p_username: norm(m[1]), p_approve: m[2] === 'approve' });
  });

  async function api(method, url, body) {
    if (!sb) throw fail('server_error');
    var u = new URL(url, location.href);
    var rule = null, m = null;
    for (var i = 0; i < R.length; i++) {
      if (R[i].m === method) { m = R[i].re.exec(u.pathname); if (m) { rule = R[i]; break; } }
    }
    if (!rule) throw fail('not_found');
    try {
      var out = await rule.fn(m, body, u.searchParams);
      return await signed(out);
    } catch (e) {
      throw wrap(e);
    }
  }

  // ---------- realtime socket (same contract as the old WebSocket) ----------
  function WaslaSocket() {
    var self = this;
    self.readyState = 0;
    self.onopen = null; self.onmessage = null; self.onclose = null; self.onerror = null;
    self.me = null; self.uid = null; self.online = [];
    self._chs = [];
    self._start();
  }
  WaslaSocket.prototype._emit = function (obj) {
    if (this.readyState !== 1 && !this._open) return;
    if (this.onmessage) this.onmessage({ data: JSON.stringify(obj) });
  };
  WaslaSocket.prototype._start = async function () {
    var self = this;
    try {
      var s = await session();
      if (!s) throw new Error('no session');
      var me = await rpc('me_json');
      self.me = me.username; self.uid = s.user.id;
      self.readyState = 1; self._open = true;
      if (self.onopen) self.onopen({});
      self._subscribe();
    } catch (e) {
      self.readyState = 3;
      if (self.onclose) self.onclose({});
    }
  };
  WaslaSocket.prototype._subscribe = function () {
    var self = this;
    var live = sb.channel('wasla-live-' + self.uid)
      .on('postgres_changes', { event: 'INSERT', schema: 'public', table: 'messages' }, function (p) { self._onInsert(p.new); })
      .on('postgres_changes', { event: 'UPDATE', schema: 'public', table: 'messages' }, function (p) { self._onUpdate(p.new); })
      .on('postgres_changes', { event: 'DELETE', schema: 'public', table: 'messages' }, function (p) { self._emit({ type: 'gone', ids: [p.old.id] }); })
      .on('postgres_changes', { event: 'INSERT', schema: 'public', table: 'notifications' }, function () { self._emit({ type: 'notification' }); })
      .subscribe();
    var typing = sb.channel('wasla-typing', { config: { broadcast: { self: false } } })
      .on('broadcast', { event: 'typing' }, function (msg) {
        var pl = msg && msg.payload;
        if (pl && pl.to === self.me) self._emit({ type: 'typing', from: pl.from });
      })
      .subscribe();
    var pres = sb.channel('wasla-presence', { config: { presence: { key: self.me } } })
      .on('presence', { event: 'sync' }, function () {
        var st = pres.presenceState();
        self.online = Object.keys(st);
        if (!self._helloed) { self._helloed = true; self._emit({ type: 'hello', me: self.me, online: self.online }); }
      })
      .on('presence', { event: 'join' }, function (p) { self._emit({ type: 'presence', user: p.key, online: true }); })
      .on('presence', { event: 'leave' }, function (p) { self._emit({ type: 'presence', user: p.key, online: false }); })
      .subscribe(function (status) { if (status === 'SUBSCRIBED') pres.track({ username: self.me }); });
    self._chs = [live, typing, pres];
  };
  WaslaSocket.prototype._onInsert = async function (row) {
    if (!row || row.to_id !== this.uid) return;
    try { this._emit({ type: 'message', msg: await rpc('msg_json', { p_id: row.id }) }); } catch (e) { /* skip */ }
  };
  WaslaSocket.prototype._onUpdate = async function (row) {
    if (!row) return;
    try {
      var view = await rpc('msg_json', { p_id: row.id });
      if (row.deleted_at) this._emit({ type: 'deleted', msg: view });
      else if (row.edited_at) this._emit({ type: 'edit', msg: view });
      else this._emit({ type: 'status', ids: [row.id], status: row.status });
    } catch (e) { /* skip */ }
  };
  WaslaSocket.prototype.send = function (str) {
    var self = this;
    if (self.readyState !== 1) return;
    var d;
    try { d = JSON.parse(str); } catch (e) { return; }
    if (d.type === 'ping') return;
    if (d.type === 'typing') {
      var t = this._chs[1];
      if (t) t.send({ type: 'broadcast', event: 'typing', payload: { from: self.me, to: norm(d.to) } });
      return;
    }
    if (d.type === 'read') {
      rpc('mark_read', { p_with: norm(d.with) }).catch(function () { /* try again on next open */ });
      return;
    }
    if (d.type === 'message') {
      rpc('send_message', {
        p_to: norm(d.to), p_cid: String(d.cid || ''), p_text: String(d.text || ''),
        p_kind: d.kind || 'text', p_file: d.file || null, p_enc: !!d.enc, p_reply_to: d.replyTo ? N(d.replyTo) : null
      }).then(function (msg) {
        self._emit({ type: 'ack', cid: d.cid, msg: msg });
      }, function (e) {
        self._emit({ type: 'error', cid: d.cid, code: (e && e.data && e.data.error) || 'server_error' });
      });
    }
  };
  WaslaSocket.prototype.close = function () {
    this.readyState = 3;
    this._open = false;
    this._chs.forEach(function (c) { try { sb.removeChannel(c); } catch (e) { /* gone */ } });
    this._chs = [];
    if (this.onclose) this.onclose({});
  };

  window.WaslaBackend = { api: api, blobFetch: blobFetch, codeOf: codeOf, route: R };
  window.WaslaSocket = WaslaSocket;
})();
