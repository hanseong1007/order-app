(function(){
  'use strict';

  /* ---------------- storage ---------------- */
  var mem = {};
  var LS = {
    get: function(k, fb){
      try{
        var v = window.localStorage.getItem(k);
        if(v === null || v === undefined) return (k in mem) ? mem[k] : fb;
        return JSON.parse(v);
      }catch(e){ return (k in mem) ? mem[k] : fb; }
    },
    set: function(k, v){
      mem[k] = v;
      try{ window.localStorage.setItem(k, JSON.stringify(v)); return true; }
      catch(e){ return false; }
    },
    getRaw: function(k, fb){
      try{ var v = window.localStorage.getItem(k); return v === null ? fb : v; }
      catch(e){ return (k in mem) ? mem[k] : fb; }
    },
    setRaw: function(k, v){
      mem[k] = v;
      try{ window.localStorage.setItem(k, v); }catch(e){}
    }
  };
  var KEY = {
    stores:'kd.stores.v1',
    items:'kd.items.v1',            // legacy flat list (read once for migration)
    itemsByStore:'kd.items.v3',     // { storeId: [items] }  (v3 = 정리된 전체 품목)
    itemsByStoreV2:'kd.items.v2',   // 예전 목록(마이그레이션용으로 한 번 읽음)
    history:'kd.history.v1',
    carts:'kd.carts.v1',            // { storeId: { itemId: {qty, unit, seq} } } — 닫았다 열어도 담은 것 유지
    settings:'kd.settings.v1',
    store:'kd.store.v1',
    date:'kd.date.v1'
  };

  /* ================= 사용자 계정 · 로그인 ================= */
  var UKEY = 'kd.users.v1';        // { v:1, users:[{id,name,role,salt,hash,createdAt,mustChange}] }
  var SKEY = 'kd.session.v1';      // 로그인 유지 (localStorage)
  var TKEY = 'kd.session.tmp.v1';  // 이번 창에서만 (sessionStorage)
  var NOSEED = 'kd.noadmin.v1';    // 이 기기에는 admin 계정을 만들지 않는다(초대받은 직원 기기)
  var CUR = null;                  // 지금 로그인한 사용자
  /* 2026-12-02: 기본 admin 계정과 그 비밀번호를 코드에 두지 않는다.
     관리자 계정은 보안 서버가 확인해 내려 주는 관리자 계정 하나뿐이고,
     옛 admin 은 서버에서 사용 중지된 계정이라 어디에서도 열리지 않아야 한다. */

  /* 순수 JS SHA-256 — file:// 에서도 crypto.subtle 없이 같은 값이 나오게 한다 */
  function sha256hex(msg){
    function rr(x, n){ return (x >>> n) | (x << (32 - n)); }
    var K = [
      0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
      0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
      0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
      0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
      0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
      0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
      0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
      0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    ];
    var H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    var bytes = [], i, c, c2, cp;
    for(i=0;i<msg.length;i++){
      c = msg.charCodeAt(i);
      if(c < 0x80){ bytes.push(c); }
      else if(c < 0x800){ bytes.push(0xc0 | (c >> 6), 0x80 | (c & 63)); }
      else if(c < 0xd800 || c >= 0xe000){ bytes.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63)); }
      else {
        c2 = msg.charCodeAt(++i);
        cp = 0x10000 + (((c & 0x3ff) << 10) | (c2 & 0x3ff));
        bytes.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 63), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
      }
    }
    var bl = bytes.length * 8, hi = Math.floor(bl / 4294967296);
    bytes.push(0x80);
    while(bytes.length % 64 !== 56) bytes.push(0);
    bytes.push((hi >>> 24) & 255, (hi >>> 16) & 255, (hi >>> 8) & 255, hi & 255);
    bytes.push((bl >>> 24) & 255, (bl >>> 16) & 255, (bl >>> 8) & 255, bl & 255);
    var w = new Array(64), t, off;
    for(off=0; off<bytes.length; off+=64){
      for(t=0;t<16;t++){
        w[t] = (bytes[off+t*4] << 24) | (bytes[off+t*4+1] << 16) | (bytes[off+t*4+2] << 8) | bytes[off+t*4+3];
      }
      for(t=16;t<64;t++){
        var s0 = rr(w[t-15],7) ^ rr(w[t-15],18) ^ (w[t-15] >>> 3);
        var s1 = rr(w[t-2],17) ^ rr(w[t-2],19) ^ (w[t-2] >>> 10);
        w[t] = (w[t-16] + s0 + w[t-7] + s1) | 0;
      }
      var a=H[0],b=H[1],c3=H[2],d=H[3],e=H[4],f=H[5],g=H[6],h=H[7];
      for(t=0;t<64;t++){
        var S1 = rr(e,6) ^ rr(e,11) ^ rr(e,25);
        var ch = (e & f) ^ ((~e) & g);
        var t1 = (h + S1 + ch + K[t] + w[t]) | 0;
        var S0 = rr(a,2) ^ rr(a,13) ^ rr(a,22);
        var mj = (a & b) ^ (a & c3) ^ (b & c3);
        var t2 = (S0 + mj) | 0;
        h=g; g=f; f=e; e=(d + t1) | 0; d=c3; c3=b; b=a; a=(t1 + t2) | 0;
      }
      H[0]=(H[0]+a)|0; H[1]=(H[1]+b)|0; H[2]=(H[2]+c3)|0; H[3]=(H[3]+d)|0;
      H[4]=(H[4]+e)|0; H[5]=(H[5]+f)|0; H[6]=(H[6]+g)|0; H[7]=(H[7]+h)|0;
    }
    return H.map(function(x){ return ('00000000' + (x >>> 0).toString(16)).slice(-8); }).join('');
  }
  function newSalt(){
    var s = '';
    while(s.length < 16){ s += Math.floor(Math.random() * 36).toString(36); }
    return s.slice(0,16) + (Date.now() % 100000).toString(36);
  }
  function hashPw(pw, salt){ return sha256hex('kd1|' + salt + '|' + String(pw)); }

  /* ================= 품목 목록 잠금 (암호화된 목록) =================
     index.html 안에는 암호문(CAT_DATA)만 둔다. 관리자 비밀번호나 초대 링크로
     열쇠(K_cat)를 풀어야만 품목 이름·바코드가 메모리에 올라온다.
     file:// 에서도 똑같이 동작하도록 crypto.subtle 없이 SHA-256 만 쓴다. */
  var CAT = { ok:false, key:'', count:CAT_COUNT };
  var KCAT_ITER = 4096;              // 비밀번호 -> 열쇠 늘리기 반복 횟수
  function utf8bin(s){ return unescape(encodeURIComponent(String(s))); }
  function binutf8(b){ return decodeURIComponent(escape(b)); }
  function ksBlock(keyHex, i){ return sha256hex(keyHex + '|' + i); }
  function xorBin(bin, keyHex){
    var out = [], blk = '', i, j, p;
    for(i=0;i<bin.length;i++){
      j = i & 31;
      if(j === 0) blk = ksBlock(keyHex, i >> 5);
      p = j * 2;
      out.push(String.fromCharCode((bin.charCodeAt(i) & 255) ^ parseInt(blk.substr(p, 2), 16)));
    }
    return out.join('');
  }
  function pwKeyHex(salt, pw){
    var h = sha256hex('kdw1|' + salt + '|' + String(pw));
    for(var i=0;i<KCAT_ITER;i++) h = sha256hex(h);
    return h;
  }
  function matKeyHex(salt, hash){ return sha256hex('kdi1|' + salt + '|' + hash); }
  function wrapCatKey(kcat, keyHex){ return btoa(xorBin(kcat, keyHex)); }
  function unwrapCatKey(ct, keyHex){
    if(!ct || !keyHex) return '';
    var s;
    try{ s = xorBin(atob(ct), keyHex); }catch(e){ return ''; }
    return /^[0-9a-f]{32}$/.test(s) ? s : '';
  }
  function catWrapKeys(uid){ var p = 'kd.u.' + (isAdminId(uid) ? 'admin' : uid) + '.'; return { mat:p + 'catwrap.v1', pw:p + 'catwrap.pw.v1' }; }
  function unlockCatalog(kcat){
    if(!kcat) return false;
    if(CAT.ok && CAT.key === kcat) return true;
    var arr;
    try{ arr = JSON.parse(binutf8(xorBin(atob(CAT_DATA), kcat))); }
    catch(e){ return false; }
    if(!Array.isArray(arr) || arr.length !== CAT_COUNT) return false;
    DEFAULT_ITEMS = arr.map(function(a){
      return { name:String(a[0] || ''), spec:String(a[1] || ''), barcode:String(a[2] || ''),
               cat:String(a[3] || '기타'), unit:String(a[4] || '봉'), promo:!!a[5] };
    });
    CAT.key = kcat; CAT.ok = true;
    return true;
  }
  function saveCatWrap(u, kcat){
    if(!u || !kcat) return;
    LS.set(catWrapKeys(u.id).mat, { v:1, salt:u.salt, ct:wrapCatKey(kcat, matKeyHex(u.salt, u.hash)) });
  }
  function savePwWrap(u, kcat, pw){
    if(!u || !kcat || !pw) return;
    var salt = newSalt();
    LS.set(catWrapKeys(u.id).pw, { v:1, salt:salt, ct:wrapCatKey(kcat, pwKeyHex(salt, pw)) });
  }
  // 그 사용자의 열쇠를 찾아 목록을 연다 (열쇠가 없으면 잠긴 채로 둔다)
  function unlockForUser(u, pw){
    if(!u) return '';
    var W, k = '';
    W = LS.get(catWrapKeys(u.id).mat, null);
    if(W && W.salt && W.ct) k = unwrapCatKey(W.ct, matKeyHex(W.salt, u.hash));
    if(!k && W && W.salt && W.ct && u.prevHash) k = unwrapCatKey(W.ct, matKeyHex(W.salt, u.prevHash));   /* 시트 계정으로 맞추기 전 비밀번호 */
    if(!k && isAdminId(u.id) && pw) k = unwrapCatKey(CAT_WRAP.ct, pwKeyHex(CAT_WRAP.salt, pw));
    if(!k && isAdminId(u.id) && pw){
      W = LS.get(catWrapKeys(u.id).pw, null);
      if(W && W.salt && W.ct) k = unwrapCatKey(W.ct, pwKeyHex(W.salt, pw));
    }
    /* 2026-12-02: 옛 기본 비밀번호로 감싼 열쇠를 여는 길을 없앴다 — 지금 비밀번호·기기 열쇠·시트 열쇠로만 연다. */
    // 관리자가 쓰는 기기(이 기기에 admin 계정과 열쇠가 있음)에서는 직원 계정도 같은 목록을 쓴다
    if(!k && !isAdminId(u.id) && !noAdminSeed()){
      var ad = findAdminUser();
      if(ad){
        W = LS.get(catWrapKeys(ad.id).mat, null);
        if(W && W.salt && W.ct) k = unwrapCatKey(W.ct, matKeyHex(W.salt, ad.hash));
      }
    }
    if(!k || !unlockCatalog(k)) return '';
    saveCatWrap(u, k);
    if(isAdminId(u.id) && pw) savePwWrap(u, k, pw);
    return k;
  }
  function normId(id){ return String(id || '').trim().toLowerCase(); }
  /* 관리자 계정 판별 (2026-12-02) — 아이디 평문 대신 SHA-256(아이디)으로 비교한다 */
  var ADMIN_ID_HASH = 'cd000254ef41d2939d6e352563a307e97988d726ba14a72ee33d39bc8a6df93b';
  function isAdminHash(id){ return sha256hex(normId(id)) === ADMIN_ID_HASH; }
  /* 관리자 계정 아이디 — 2026-11-27 관리자 계정으로 바꿨고, 옛 admin 도 같은 관리자로 본다 */
  function isAdminId(id){ var n = normId(id); return n === 'admin' || isAdminHash(n); }
  /* 지금의 관리자 계정 아이디 — 이 계정만 기기 계정 목록에서 지우지 않는다 (옛 admin 은 지울 수 있다) */
  function isRootId(id){ return isAdminHash(id); }
  /* 초대 링크로 계정을 받은 직원 기기에는 admin 계정을 만들지 않는다 */
  function noAdminSeed(){ return LS.get(NOSEED, false) === true; }

  function usersDoc(){
    var d = LS.get(UKEY, null);
    if(!d || typeof d !== 'object' || !Array.isArray(d.users)) d = { v:1, users:[] };
    var hasAdmin = false;
    d.users = d.users.filter(function(u){ return u && typeof u.id === 'string' && u.id; });
    for(var i=0;i<d.users.length;i++){
      d.users[i].id = normId(d.users[i].id);
      if(!d.users[i].name) d.users[i].name = d.users[i].id;
      if(isAdminId(d.users[i].id)){ d.users[i].role = 'admin'; hasAdmin = true; }
      else d.users[i].role = 'user';
    }
    /* 2026-12-02: 이 기기에 기본 admin 계정과 옛 기본 비밀번호를 만들지 않는다.
       옛 admin 계정이 이 기기에 남아 있으면 지운다(관리자는 서버 계정 하나뿐). */
    if(d.users.some(function(u){ return u.id === 'admin'; })){
      d.users = d.users.filter(function(u){ return u.id !== 'admin'; });
      LS.set(UKEY, d);
    }
    d.v = 1;
    return d;
  }
  function saveUsers(d){ d.v = 1; LS.set(UKEY, d); return d; }
  function findAdminUser(){
    var d = usersDoc();
    for(var i=0;i<d.users.length;i++){ if(isAdminId(d.users[i].id)) return d.users[i]; }
    return null;
  }
  function findUser(id){
    var nid = normId(id), d = usersDoc();
    for(var i=0;i<d.users.length;i++){ if(d.users[i].id === nid) return d.users[i]; }
    return null;
  }
  function isAdmin(){ return !!(CUR && CUR.role === 'admin' && isAdminId(CUR.id)); }
  function actorLabel(){ return CUR ? (CUR.name || CUR.id) + '(' + CUR.id + ')' : ''; }

  /* --- 세션 --- */
  function readSession(){
    var s = null;
    try{ s = JSON.parse(window.sessionStorage.getItem(TKEY) || 'null'); }catch(e){ s = null; }
    if(!s || !s.userId) s = LS.get(SKEY, null);
    if(!s || !s.userId) return null;
    var u = findUser(s.userId);
    return u || null;
  }
  function writeSession(u, keep){
    var s = { userId:u.id, ts:Date.now(), name:(u.name || u.id),
              role:(isAdminId(u.id) ? 'admin' : 'user'),
              apprRole:(isAdminId(u.id) ? 'all' : (u.sheetApprRole || u.apprRole || 'staff')) };
    try{ window.sessionStorage.removeItem(TKEY); }catch(e){}
    try{ window.localStorage.removeItem(SKEY); }catch(e){}
    delete mem[SKEY];
    if(keep){ LS.set(SKEY, s); }
    else { try{ window.sessionStorage.setItem(TKEY, JSON.stringify(s)); }catch(e){} }
  }
  function clearSession(){
    try{ window.sessionStorage.removeItem(TKEY); }catch(e){}
    try{ window.localStorage.removeItem(SKEY); }catch(e){}
    delete mem[SKEY];
  }

  /* --- 통합 로그인 포털(SSO) ---
     포털(같은 출처)에서 로그인했으면 다시 묻지 않고 이어서 연다.
     앱에서 로그아웃하면 포털 세션과 세 앱의 세션을 함께 정리한다. */
  var PSso = 'kd.portal.sso.v1';
  var PApps = ['kd.session.v1','kd.session.tmp.v1','kdw.session.v1','kdw.session.tmp.v1','att.session.v1','att.session.tmp.v1'];
  function portalSSO(){
    var s = null;
    try{ s = JSON.parse(window.localStorage.getItem(PSso) || 'null'); }catch(e){ s = null; }
    if(!s || !s.userId) return null;
    if(s.exp && Date.now() > s.exp){ try{ window.localStorage.removeItem(PSso); }catch(e){} return null; }
    return s;
  }
  function readPortalSSO(){
    var s = portalSSO();
    if(!s) return null;
    var u = findUser(s.userId);
    if(!u) return null;
    writeSession(u, s.keep !== false);
    return u;
  }
  function clearPortalSSO(){
    if(!portalSSO()) return;
    for(var i=0;i<PApps.length;i++){
      try{ window.localStorage.removeItem(PApps[i]); }catch(e){}
      try{ window.sessionStorage.removeItem(PApps[i]); }catch(e){}
    }
    delete mem[SKEY];
    try{ window.localStorage.removeItem(PSso); }catch(e){}
    try{ window.localStorage.removeItem('kd.portal.session.v1'); }catch(e){}
    try{ window.sessionStorage.removeItem('kd.portal.session.tmp.v1'); }catch(e){}
  }
  function portalHome(){
    var s = portalSSO();
    var base = (s && s.portal) ? s.portal : '../portal/';
    /* ?stay=1 — 메뉴가 하나뿐인 직원도 포털 화면(고른 메뉴 카드)을 볼 수 있게 */
    return base + (base.indexOf('?') >= 0 ? '&' : '?') + 'stay=1';
  }

  /* --- 사용자별 저장 공간 --- */
  function setScope(uid){
    var p = 'kd.u.' + (isAdminId(uid) ? 'admin' : uid) + '.';
    KEY.stores = p + 'stores.v1';
    KEY.items = p + 'items.v1';
    KEY.itemsByStore = p + 'items.v3';
    KEY.itemsByStoreV2 = p + 'items.v2';
    KEY.history = p + 'history.v1';
    KEY.carts = p + 'carts.v1';
    KEY.settings = p + 'settings.v1';
    KEY.store = p + 'store.v1';
    KEY.date = p + 'date.v1';
    if(isAdminId(uid)) migrateLegacy();
  }
  /* 예전(로그인 없던 때)에 이 기기에 저장된 자료는 admin 계정으로 옮긴다 */
  function migrateLegacy(){
    if(LS.get(KEY.stores, null)) return;
    if(LS.getRaw('kd.stores.v1', null) === null) return;
    var olds = [], k, suffix, raw;
    for(k in KEY){
      if(!Object.prototype.hasOwnProperty.call(KEY, k)) continue;
      if(KEY[k].indexOf('kd.u.admin.') !== 0) continue;
      suffix = KEY[k].slice('kd.u.admin.'.length);
      raw = LS.getRaw('kd.' + suffix, null);
      if(raw === null) continue;
      if(LS.setRaw(KEY[k], raw)) olds.push('kd.' + suffix);
    }
    for(var i=0;i<olds.length;i++){
      try{ window.localStorage.removeItem(olds[i]); }catch(e){}
      delete mem[olds[i]];
    }
  }

  /* --- 로그인 / 로그아웃 --- */
  function tryLogin(id, pw, keep){
    if(normId(id) === 'admin') return { ok:false, msg:'사용할 수 없는 계정입니다 · 관리자에게 문의하세요' };   /* 2026-12-02 옛 admin 계정 차단 */
    var u = findUser(id);
    if(!u) return { ok:false, msg:'아이디 또는 비밀번호가 맞지 않습니다' };
    if(u.active === false) return { ok:false, msg:'사용이 중지된 계정입니다 · 관리자에게 문의하세요' };
    // 이 기기 해시 → 시트에 실린 공용 해시(네 앱 공통) 순서로 비밀번호를 확인한다
    var v = syncCheckPassword(u, pw);
    if(!v.ok) return { ok:false, msg:'아이디 또는 비밀번호가 맞지 않습니다' };
    if(v.adopt) u = syncAdopt(u, pw, v.salt) || u;
    var k = unlockForUser(u, pw);        // 품목 목록 열쇠를 푼다 (못 풀면 목록은 잠긴 채로 남는다)
    if(!k) k = syncUnlockCatalog(u);     // 시트에 실린 열쇠(kcat)로도 한 번 열어 본다
    writeSession(u, keep);
    if(v.adopt || v.heal) syncSelfHeal(u, pw, true);
    return { ok:true, user:u, locked:!k };
  }
  function logout(){
    try{ if(window.ODSync) ODSync.stop(); }catch(e){}
    try{ if(kdsec()) kdsec().logout({ silent:true }); }catch(e){}
    clearSession();
    clearPortalSSO();
    CUR = null;
    try{ closeSheet('modal-account'); }catch(e){}
    try{ closeSheet('modal-users'); }catch(e){}
    location.reload();
  }

  /* --- 초대 링크 (#invite=...) --- */
  function b64urlEnc(str){
    var b = btoa(unescape(encodeURIComponent(str)));
    return b.replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
  }
  function b64urlDec(str){
    var s = String(str || '').replace(/-/g,'+').replace(/_/g,'/');
    while(s.length % 4) s += '=';
    return decodeURIComponent(escape(atob(s)));
  }
  function inviteUrl(ids){
    var d = usersDoc(), list = [];
    var catKey = CAT.ok ? CAT.key : '';
    d.users.forEach(function(u){
      if(isAdminId(u.id)) return;                       // 관리자 계정은 링크에 담지 않는다
      if(ids && ids.indexOf(u.id) === -1) return;
      // 품목 목록 열쇠도 그 직원의 비밀번호(salt+hash)로 감싸 함께 보낸다
      var cat = catKey ? { s:u.salt, c:wrapCatKey(catKey, matKeyHex(u.salt, u.hash)) } : null;
      list.push({ id:u.id, name:u.name, salt:u.salt, hash:u.hash, createdAt:u.createdAt || 0, cat:cat });
    });
    if(!list.length) return '';
    var payload = { v:1, app:'kd-order', at:Date.now(), from: (CUR ? CUR.id : ''), users:list };
    var base = location.href.split('#')[0];
    return base + '#invite=' + b64urlEnc(JSON.stringify(payload));
  }
  function importInvite(token){
    var data = JSON.parse(b64urlDec(token));
    if(!data || data.v !== 1 || !Array.isArray(data.users)) throw new Error('bad invite');
    var incoming = [];
    data.users.forEach(function(u){
      if(!u || typeof u.id !== 'string' || typeof u.hash !== 'string' || typeof u.salt !== 'string') return;
      var id = normId(u.id).slice(0,20);
      if(!/^[a-z0-9._-]{2,20}$/.test(id)) return;
      incoming.push({
        id:id, name:String(u.name || id).slice(0,20),
        salt:String(u.salt), hash:String(u.hash), createdAt:Number(u.createdAt) || Date.now(),
        cat:(u.cat && typeof u.cat === 'object' && typeof u.cat.s === 'string' && typeof u.cat.c === 'string')
              ? { s:String(u.cat.s).slice(0,64), c:String(u.cat.c).slice(0,1024) } : null
      });
    });
    // 계정이 하나도 없던 새 기기라면, 이 기기는 '초대받은 직원 기기'로 두고 admin 계정을 만들지 않는다
    var fresh = (LS.getRaw(UKEY, null) === null);
    if(fresh && incoming.length) LS.set(NOSEED, true);
    var d = usersDoc(), added = [], kept = [];
    incoming.forEach(function(u){
      if(isAdminId(u.id)){ kept.push('admin'); return; }       // 관리자 계정은 언제나 이 기기 것을 그대로 둔다
      if(findUser(u.id)){ kept.push(u.id); return; }           // 이미 있는 계정은 비밀번호를 덮어쓰지 않는다
      d.users.push({
        id:u.id, name:u.name, role:'user',
        salt:u.salt, hash:u.hash, createdAt:u.createdAt, mustChange:true
      });
      added.push(u.id);
    });
    saveUsers(d);
    // 초대 링크에 실린 품목 목록 열쇠를 이 기기의 그 계정 자리에 넣는다 (계정마다 따로 보관)
    incoming.forEach(function(u){
      if(!u.cat || isAdminId(u.id)) return;
      var acc = findUser(u.id);
      if(!acc || acc.salt !== u.cat.s) return;      // 이 기기 계정의 비밀번호와 짝이 맞을 때만
      LS.set(catWrapKeys(u.id).mat, { v:1, salt:u.cat.s, ct:u.cat.c });
    });
    return { added:added, kept:kept, invited:(fresh && incoming.length > 0) };
  }
  function handleInviteHash(){
    var h = location.hash || '';
    var m = h.match(/invite=([^&]+)/);
    if(!m) return null;
    var res;
    try{ res = importInvite(decodeURIComponent(m[1])); }
    catch(e){ res = { added:[], kept:[], error:true }; }
    try{ history.replaceState(null, '', location.pathname + location.search); }
    catch(e){ location.hash = ''; }
    return res;
  }

  /* --- 공용 계정 동기화 (구글 시트) --- */
/* ============================================================
   공용 계정 동기화 — 구글 시트(Apps Script `portal_users`)
   발주 앱 단독으로 접속해도 업무일지·포털·근태와 같은 아이디·비밀번호·이름·
   결재 권한·품목 목록 열쇠(kcat)를 쓴다. 시트에는 salt·해시만 올린다.
   저장 형식: { v:1, updatedAt:'yyyy-MM-dd HH:mm:ss', kcat:'…', users:[…] }
   ============================================================ */
var SYNC_URL = 'https://script.google.com/macros/s/AKfycbx8vtZ9wxfqwEUhuIC5hhV5dncN7IbVmrbjbPS93hfibfXAxMpwx-YtCGiqHeZXfEY81Q/exec';
var SYNC_APP = 'kd';
var SYNC_PFX = { kdw:'wl1|', kd:'kd1|', att:'att1|', portal:'p1|' };
var SYNC_AT_KEY = 'kd.sheet.syncat.v1';
var SYNC_KCAT_KEY = 'kd.sheet.kcat.v1';
var SYNC_DIRTY_KEY = 'kd.sheet.dirty.v1';
var SHEET_SYNC = { state:'idle', at:'', error:'', promise:null, seed:false, last:0, hasDoc:false,
                   acctAt:0, quiet:false };   /* acctAt = 로그인된 세션에서 조용히 확인한 시각(60초 스로틀) */

function syncHash(app, pw, salt){ return sha256hex(SYNC_PFX[app] + salt + '|' + String(pw)); }
function syncNote(txt){
  var el = document.getElementById('syncNote');
  if(!el) return;
  el.textContent = txt || '';
  el.hidden = !txt;
}
function syncStateNote(){
  if(SHEET_SYNC.quiet){ syncNote(''); return; }        /* 로그인된 세션의 조용한 확인 — 실패해도 무소음 */
  if(SHEET_SYNC.state === 'loading') syncNote('계정 정보 불러오는 중…');
  else if(SHEET_SYNC.state === 'error') syncNote('계정 정보를 못 불러왔어요 · 이 기기에 저장된 계정으로 로그인할 수 있습니다');
  else syncNote('');
}
function syncFetch(payload){
  var body = withSecToken(payload);
  return fetch(SYNC_URL, {
    method:'POST', cache:'no-store', redirect:'follow',
    headers:{ 'Content-Type':'text/plain;charset=utf-8' },
    body: JSON.stringify(body)
  }).then(function(r){
    if(!r.ok) throw new Error('HTTP ' + r.status);
    return r.text();
  }).then(function(t){
    var j = null;
    try{ j = JSON.parse(t); }catch(e){ throw new Error('시트 응답을 읽지 못했습니다'); }
    if(j && j.needLogin) throw new Error('로그인이 필요합니다');
    if(!j || j.ok !== true) throw new Error((j && (j.error || j.message)) || '시트가 요청을 처리하지 못했습니다');
    return j;
  });
}
/* 서버 세션 토큰을 요청에 붙인다 (2026-11-27 보안 강화) */
function withSecToken(payload){
  var out = {}, k;
  for(k in payload){ out[k] = payload[k]; }
  try{
    if(window.KDWSEC){
      var t = KDWSEC.token();
      if(t) out.token = t;
      out.ua = (navigator.userAgent || '').slice(0, 90);
    }
  }catch(e){}
  return out;
}
function kdsec(){ return window.KDWSEC || null; }

/* 포털에서 정한 메뉴(발주 order · 업무일지 worklog · 근태 attendance) — 이 앱은 값을 그대로 보존만 한다 */
var SYNC_MENU_KEYS = ['order', 'worklog', 'attendance', 'parcel', 'coupang', 'price', 'shop', 'raw', 'prod'];
function syncNormMenus(list){
  if(!Array.isArray(list)) return null;
  var pick = [], i, k;
  for(i = 0; i < list.length; i++){
    k = String(list[i] == null ? '' : list[i]).trim().toLowerCase();
    if(SYNC_MENU_KEYS.indexOf(k) >= 0 && pick.indexOf(k) < 0) pick.push(k);
  }
  return SYNC_MENU_KEYS.filter(function(x){ return pick.indexOf(x) >= 0; });
}
/* 전체 올리기(full)에서도 포털이 정한 메뉴(menus)는 시트 값 그대로 둔다 */
function syncKeepSheetMenus(doc){
  return syncFetch({ action:'users_get' }).then(function(j){
    var raw = String(j.usersJson || '').trim(), old = null;
    if(raw){ try{ old = JSON.parse(raw); }catch(e){ old = null; } }
    if(!old || !Array.isArray(old.users)) return doc;
    var keep = {};
    old.users.forEach(function(r){ var m = r && syncNormMenus(r.menus); if(r && r.id && m) keep[normId(r.id)] = m; });
    doc.users.forEach(function(r){ if(r && r.id && !syncNormMenus(r.menus) && keep[normId(r.id)]) r.menus = keep[normId(r.id)]; });
    return doc;
  }).catch(function(){ return doc; });
}

function syncRecordOf(u){
  var salt = u.sheetSalt || u.salt || '';
  var hs = {}, any = false, k;
  if(u.sheetHashes && typeof u.sheetHashes === 'object'){
    for(k in u.sheetHashes){ if(SYNC_PFX[k] && u.sheetHashes[k]){ hs[k] = String(u.sheetHashes[k]); any = true; } }
  }
  if(!hs[SYNC_APP] && salt && u.hash && (!u.sheetSalt || u.sheetSalt === u.salt)){ hs[SYNC_APP] = u.hash; any = true; }
  var ar = (isAdminId(u.id)) ? 'all' : (u.sheetApprRole || u.apprRole || 'staff');
  if(ar !== 'chief' && ar !== 'ceo') ar = (isAdminId(u.id) ? 'all' : 'staff');
  var rec = { id:u.id, name:u.name || u.id, role:(isAdminId(u.id) ? 'admin' : 'user'),
              apprRole: ar, salt:salt, hash:(hs[SYNC_APP] || ''),
              active:(u.active !== false), mustChange:(u.mustChange === true),
              createdAt:(u.createdAt || 0), hashApp:SYNC_APP };
  if(any) rec.hashes = hs;
  var mm = syncNormMenus(u.menus);          /* 포털이 정한 메뉴는 그대로 보존한다 */
  if(mm) rec.menus = mm;
  return rec;
}
function syncLocalDoc(){
  var d = usersDoc(), users = [];
  /* 지운 계정(옛 admin 등)은 시트로 다시 올리지 않는다 */
  var gone = {};
  deletedIdsOf(d).forEach(function(x){ var n = normId(x); if(n) gone[n] = 1; });
  d.users.forEach(function(u){ if(u && u.id && !gone[u.id]) users.push(syncRecordOf(u)); });
  var kcat = (CAT.ok && CAT.key) ? CAT.key : (LS.get(SYNC_KCAT_KEY, '') || '');
  return { v:1, updatedAt:'', kcat:kcat, users:users, deletedIds:deletedIdsOf(d) };
}
/* admin 이 실제로 지운 계정 목록 — 시트에 함께 올려 다른 기기도 그 계정만 지우게 한다 */
function deletedIdsOf(d){ return (d && Array.isArray(d.deletedIds)) ? d.deletedIds : []; }
function syncSaveCreds(u, pw){
  if(!u || !pw) return u;
  var salt = u.salt || newSalt(), hs = {}, k;
  for(k in SYNC_PFX) hs[k] = syncHash(k, pw, salt);
  u.salt = salt; u.hash = hs[SYNC_APP]; u.sheetSalt = salt; u.sheetHashes = hs;
  return u;
}
function syncSetCredsById(id, pw){
  if(!id || !pw) return null;
  var d = usersDoc(), hit = null, k, hs, salt;
  d.users.forEach(function(u){ if(u.id === id) hit = u; });
  if(!hit) return null;
  salt = hit.salt || newSalt();
  hs = {};
  for(k in SYNC_PFX) hs[k] = syncHash(k, pw, salt);
  hit.salt = salt; hit.hash = hs[SYNC_APP]; hit.sheetSalt = salt; hit.sheetHashes = hs;
  saveUsers(d);
  return hit;
}
function syncMergeRec(sheet, loc){
  var out = {}, k;
  for(k in sheet) out[k] = sheet[k];
  for(k in loc){ if(loc[k] !== undefined && loc[k] !== '') out[k] = loc[k]; }
  /* 이름·권한은 시트가 기준 — 이 기기의 옛 이름('관리자')이 시트의 최신 이름('박한성')을 덮지 않는다 */
  if(sheet.name) out.name = sheet.name;
  if(sheet.role) out.role = sheet.role;
  if(sheet.apprRole) out.apprRole = sheet.apprRole;
  if(Array.isArray(sheet.menus)) out.menus = sheet.menus;   /* 메뉴는 포털(관리자)이 정한다 — 이 기기 값으로 덮지 않는다 */
  if(sheet.salt && out.salt === sheet.salt && sheet.hashes){
    var hs = {}, a;
    for(a in sheet.hashes) hs[a] = sheet.hashes[a];
    if(loc.hashes) for(a in loc.hashes) if(loc.hashes[a]) hs[a] = loc.hashes[a];
    out.hashes = hs;
  }else if(sheet.hashes && !out.hashes){ out.hashes = sheet.hashes; }
  return out;
}
function syncMergeDoc(local){
  return syncFetch({ action:'users_get' }).then(function(j){
    var raw = String(j.usersJson || '').trim(), doc = null;
    if(raw){ try{ doc = JSON.parse(raw); }catch(e){ doc = null; } }
    if(!doc || !Array.isArray(doc.users)) return local;
    var mine = {}, out = [], k;
    local.users.forEach(function(r){ if(r && r.id) mine[r.id] = r; });
    doc.users.forEach(function(r){
      if(!r || !r.id) return;
      if(mine[r.id]){ out.push(syncMergeRec(r, mine[r.id])); delete mine[r.id]; }
      else out.push(r);
    });
    for(k in mine) out.push(mine[k]);
    doc.users = out;
    doc.v = 1;
    if(local.kcat) doc.kcat = local.kcat;
    /* 지운 계정 목록은 시트 것과 이 기기 것을 합쳐 둔다 */
    var del = {};
    (Array.isArray(doc.deletedIds) ? doc.deletedIds : []).forEach(function(x){ var id = normId(x); if(id) del[id] = 1; });
    (Array.isArray(local.deletedIds) ? local.deletedIds : []).forEach(function(x){ var id = normId(x); if(id) del[id] = 1; });
    doc.deletedIds = Object.keys(del);
    return doc;
  }).catch(function(){ return local; });
}
function pushUsersToSheet(opts){
  opts = opts || {};
  var built = syncLocalDoc();
  var chain = opts.id ? syncMergeDoc(built) : syncKeepSheetMenus(built);
  return chain.then(function(doc){
    return syncFetch({ action:'users_save', usersJson: JSON.stringify(doc) });
  }).then(function(j){
    SHEET_SYNC.state = 'done'; SHEET_SYNC.error = '';
    SHEET_SYNC.at = String(j.updatedAt || '');
    if(SHEET_SYNC.at) LS.set(SYNC_AT_KEY, SHEET_SYNC.at);
    LS.set(SYNC_DIRTY_KEY, false);
    syncStateNote();
    return { ok:true, at:SHEET_SYNC.at, length:j.length };
  }).catch(function(e){
    SHEET_SYNC.state = 'error';
    SHEET_SYNC.error = (e && e.message) || '시트에 올리지 못했습니다';
    LS.set(SYNC_DIRTY_KEY, true);
    syncStateNote();
    return { ok:false, error:SHEET_SYNC.error };
  });
}
/* 시트에서 받은 품목 목록 열쇠로 목록을 연다 */
function syncUnlockCatalog(u){
  var kcat = LS.get(SYNC_KCAT_KEY, '') || '';
  if(!kcat || !/^[0-9a-f]{32}$/.test(kcat)) return '';
  if(!CAT.ok && !unlockCatalog(kcat)) return '';
  if(u && CAT.ok) saveCatWrap(u, kcat);
  return CAT.ok ? kcat : '';
}
function syncApplyRec(rec, id){
  var d = usersDoc(), u = null, i, changed = false, k;
  for(i=0;i<d.users.length;i++){ if(d.users[i].id === id){ u = d.users[i]; break; } }
  if(!u){
    u = { id:id, name:id, role:'user', salt:'', hash:'',
          createdAt:Number(rec.createdAt) || Date.now(), mustChange:false };
    d.users.push(u); changed = true;
  }
  var name = String(rec.name || id).slice(0, 20);
  /* '관리자' 는 앱이 쓰는 기본 자리표시 이름 — 시트가 그 이름으로 덮여 있어도 실제 이름을 지우지 않는다 */
  if(isAdminId(id) && name === '관리자' && u.name && u.name !== '관리자') name = u.name;
  if(u.name !== name){ u.name = name; changed = true; }
  var ar = (isAdminId(id)) ? 'all' : (rec.apprRole === 'chief' || rec.apprRole === 'ceo' || rec.apprRole === 'all') ? rec.apprRole : 'staff';
  if(u.sheetApprRole !== ar){ u.sheetApprRole = ar; changed = true; }
  if(rec.active === false){ u.active = false; } else if('active' in u){ delete u.active; }
  if(rec.mustChange !== undefined && (!!u.mustChange) !== (!!rec.mustChange)){ u.mustChange = !!rec.mustChange; changed = true; }
  if(rec.salt) u.sheetSalt = String(rec.salt);
  var mmenus = syncNormMenus(rec.menus);
  if(mmenus && JSON.stringify(syncNormMenus(u.menus)) !== JSON.stringify(mmenus)){ u.menus = mmenus; changed = true; }
  var hs = {}, any = false;
  if(rec.hashes && typeof rec.hashes === 'object'){
    for(k in rec.hashes){ if(SYNC_PFX[k] && rec.hashes[k]){ hs[k] = String(rec.hashes[k]); any = true; } }
  }
  if(rec.hash && SYNC_PFX[rec.hashApp] && !hs[rec.hashApp]){ hs[rec.hashApp] = String(rec.hash); any = true; }
  if(any) u.sheetHashes = hs;
  var mine = hs[SYNC_APP];
  if(mine && rec.salt && (u.salt !== String(rec.salt) || u.hash !== mine)){
    if(u.salt && u.hash){ u.prevSalt = u.salt; u.prevHash = u.hash; }   /* 이 기기 열쇠를 풀 수 있게 예전 것을 남긴다 */
    u.salt = String(rec.salt); u.hash = mine; changed = true;
  }
  if(changed) saveUsers(d);
  return changed;
}
function syncApplyDoc(doc){
  if(!doc || !Array.isArray(doc.users)) return 0;
  var at = String(doc.updatedAt || '');
  var last = String(LS.get(SYNC_AT_KEY, '') || '');
  if(last && at && at < last) return 0;
  var fresh = !last, applied = 0, known = {};
  doc.users.forEach(function(rec){
    var id = normId(rec && rec.id);
    if(!id) return;
    known[id] = 1;
    if(syncApplyRec(rec, id)) applied++;
  });
  if(!fresh){
    /* admin 이 deletedIds 에 넣어 실제로 지운 계정만 지운다 (시트에 없다는 이유로 로컬 계정을 지우지 않는다) */
    var delIds = {};
    (Array.isArray(doc.deletedIds) ? doc.deletedIds : []).forEach(function(x){ var n = normId(x); if(n && !isRootId(n)) delIds[n] = 1; });
    var d = usersDoc(), out = [], gone = 0;
    d.users.forEach(function(u){
      if(isRootId(u.id)){ out.push(u); return; }
      if(delIds[u.id]){ gone++; return; }
      out.push(u);
    });
    if(gone){ d.users = out; saveUsers(d); applied++; }
    if(Array.isArray(doc.deletedIds) && doc.deletedIds.length){
      var d2 = usersDoc(), del = {};
      deletedIdsOf(d2).forEach(function(x){ var n = normId(x); if(n) del[n] = 1; });
      doc.deletedIds.forEach(function(x){ var n = normId(x); if(n) del[n] = 1; });
      var ids = Object.keys(del);
      if(ids.length !== deletedIdsOf(d2).length){ d2.deletedIds = ids; saveUsers(d2); }
    }
  }
  var kcat = String(doc.kcat || '');
  if(kcat && /^[0-9a-f]{32}$/.test(kcat)){
    LS.set(SYNC_KCAT_KEY, kcat);
    if(!CAT.ok) syncUnlockCatalog(CUR);
  }
  if(at) LS.set(SYNC_AT_KEY, at);
  return applied;
}
function syncCanSeed(){
  var d = usersDoc();
  if(d.users.length >= 2) return true;
  /* 서버 관리자 계정이 이 기기에 있으면 시트 씨앗을 만들 수 있다 (옛 admin 기준은 없앴다) */
  return d.users.some(function(u){ return isAdminHash(u.id); });
}
function syncNeededBeforeLogin(){
  if(SHEET_SYNC.promise) return true;
  if(SHEET_SYNC.state === 'done') return false;
  if(SHEET_SYNC.last && Date.now() - SHEET_SYNC.last < 60000) return false;
  return true;
}
function syncAfterApply(res){
  if(!res || !res.ok) return;
  if(!CUR){
    var s = portalSSO();
    if(s && findUser(s.userId)){
      var u2 = readPortalSSO();
      if(u2){ var m = $('#login-msg'); if(m){ m.className = 'authmsg ok'; m.textContent = ''; } startApp(u2); }
    }
    return;
  }
  /* 시트 이름·결재 권한이 이 기기 세션과 다르면 — 로그아웃 없이 바로 맞춘다 */
  syncRefreshIdentity();
}
/* 세션 기록(session · kd.portal.sso.v1)에 남은 이름·권한을 시트 값으로 맞춘다 */
function syncSessionLabels(u){
  if(!u) return;
  var nm = u.name || u.id, ro = (isAdminId(u.id) ? 'admin' : 'user'),
      ar = (isAdminId(u.id) ? 'all' : (u.sheetApprRole || u.apprRole || 'staff')), s, k, ss;
  try{ s = JSON.parse(window.sessionStorage.getItem(TKEY) || 'null'); }catch(e){ s = null; }
  if(s && s.userId === u.id && (s.name !== nm || s.role !== ro || s.apprRole !== ar)){
    s.name = nm; s.role = ro; s.apprRole = ar;
    try{ window.sessionStorage.setItem(TKEY, JSON.stringify(s)); }catch(e){}
  }
  k = LS.get(SKEY, null);
  if(k && k.userId === u.id && (k.name !== nm || k.role !== ro || k.apprRole !== ar)){
    k.name = nm; k.role = ro; k.apprRole = ar; LS.set(SKEY, k);
  }
  ss = portalSSO();
  if(ss && ss.userId === u.id && (ss.name !== nm || ss.role !== ro || ss.apprRole !== ar)){
    ss.name = nm; ss.role = ro; ss.apprRole = ar; LS.set(PSso, ss);
  }
}
/* 시트에서 받은 계정이 지금 세션과 다르면 — 로그아웃 없이 이름·권한을 바꾸고 화면을 다시 그린다 */
function syncRefreshIdentity(){
  if(!CUR) return false;
  var u = findUser(CUR.id);
  if(!u) return false;
  var arFormer = isAdminId(CUR.id) ? 'all' : (CUR.sheetApprRole || CUR.apprRole || 'staff');
  var arNow = isAdminId(u.id) ? 'all' : (u.sheetApprRole || u.apprRole || 'staff');
  var changed = ((CUR.name || CUR.id) !== (u.name || u.id)) ||
                (arFormer !== arNow) ||
                (CUR.role !== u.role) ||
                ((CUR.active !== false) !== (u.active !== false));
  CUR = u;
  syncSessionLabels(u);
  if(!changed) return false;
  try{ renderAccount(); }catch(e){}
  var ul = document.getElementById('users-list');
  if(ul) renderUsers();
  try{ renderBar(); }catch(e){}
  try{ renderSummary(); }catch(e){}
  try{ renderLastRow(); }catch(e){}
  return true;
}
/* 이미 로그인된 세션에서도 시트 계정을 조용히 한 번 확인한다 (60초 스로틀 · 실패 무소음) */
function syncSessionAccount(){
  if(!CUR) return Promise.resolve({ ok:false, skipped:true });
  var now = Date.now();
  if(SHEET_SYNC.acctAt && now - SHEET_SYNC.acctAt < 60000) return Promise.resolve({ ok:false, skipped:true });
  SHEET_SYNC.acctAt = now;
  return syncUsersFromSheet({ seed:(isAdminId(CUR.id)), quiet:true }).then(function(r){
    syncAfterApply(r);
    return r;
  });
}
function syncUsersFromSheet(opts){
  opts = opts || {};
  if(opts.seed) SHEET_SYNC.seed = true;
  if(opts.quiet) SHEET_SYNC.quiet = true;
  if(SHEET_SYNC.promise) return SHEET_SYNC.promise;
  SHEET_SYNC.state = 'loading';
  SHEET_SYNC.last = Date.now();
  syncStateNote();
  var wantSeed = SHEET_SYNC.seed;
  var first = (LS.get(SYNC_DIRTY_KEY, false) === true)
    ? pushUsersToSheet({ full:true }).then(function(){ return syncFetch({ action:'users_get' }); })
    : syncFetch({ action:'users_get' });
  var p = first.then(function(j){
    var raw = String(j.usersJson || '').trim(), at = String(j.updatedAt || '');
    SHEET_SYNC.state = 'done'; SHEET_SYNC.error = '';
    if(!raw){
      SHEET_SYNC.at = '';
      if(wantSeed && syncCanSeed()){
        SHEET_SYNC.seed = false;
        return pushUsersToSheet({ full:true }).then(function(r){
          return { ok:!!r.ok, seeded:!!r.ok, applied:0 };
        });
      }
      return { ok:true, empty:true, applied:0 };
    }
    var doc = null;
    try{ doc = JSON.parse(raw); }catch(e){ throw new Error('계정 목록 형식이 올바르지 않습니다'); }
    SHEET_SYNC.hasDoc = true;
    var applied = syncApplyDoc(doc);
    SHEET_SYNC.at = String(doc.updatedAt || at || '');
    return { ok:true, applied:applied, at:SHEET_SYNC.at };
  }).catch(function(e){
    SHEET_SYNC.state = 'error';
    SHEET_SYNC.error = (e && e.message) || '시트에 연결하지 못했습니다';
    return { ok:false, error:SHEET_SYNC.error };
  }).then(function(r){
    SHEET_SYNC.promise = null; SHEET_SYNC.seed = false;
    syncStateNote();
    SHEET_SYNC.quiet = false;
    return r;
  });
  SHEET_SYNC.promise = p;
  return p;
}
function syncCheckPassword(u, pw){
  if(!u || !pw) return { ok:false };
  if(u.salt && u.hash && syncHash(SYNC_APP, pw, u.salt) === u.hash) return { ok:true, salt:u.salt };
  var hs = u.sheetHashes || {}, salt = u.sheetSalt || '', app;
  if(salt){
    for(app in SYNC_PFX){
      if(hs[app] && syncHash(app, pw, salt) === hs[app]) return { ok:true, salt:salt, adopt:true };
    }
  }
  return { ok:false };
}
function syncAdopt(u, pw, salt){
  if(!u || !pw || !salt) return u;
  var d = usersDoc(), i, k;
  for(i=0;i<d.users.length;i++){
    if(d.users[i].id !== u.id) continue;
    var x = d.users[i], hs = {};
    for(k in SYNC_PFX) hs[k] = syncHash(k, pw, salt);
    if(x.salt && x.hash && x.salt !== salt){ x.prevSalt = x.salt; x.prevHash = x.hash; }
    x.salt = salt; x.hash = hs[SYNC_APP]; x.sheetSalt = salt; x.sheetHashes = hs;
  }
  saveUsers(d);
  return findUser(u.id);
}
function syncSelfHeal(u, pw, force){
  if(!u || !pw) return Promise.resolve({ ok:false });
  var salt = u.salt || newSalt(), hs = u.sheetHashes || {}, k, same = (u.sheetSalt === salt) && !force;
  if(same){ for(k in SYNC_PFX){ if(hs[k] !== syncHash(k, pw, salt)){ same = false; break; } } }
  if(same) return Promise.resolve({ ok:true, skipped:true });
  syncAdopt(u, pw, salt);
  if(!SHEET_SYNC.hasDoc && !syncCanSeed()) return Promise.resolve({ ok:false, skipped:true });
  return pushUsersToSheet({ id:u.id });
}

  /* --- 사용자 관리 (관리자 전용) --- */
  function addUser(id, name, pw){
    if(!isAdmin()) return { ok:false, msg:'관리자만 사용자를 추가할 수 있습니다' };
    var nid = normId(id);
    if(!/^[a-z0-9._-]{2,20}$/.test(nid)) return { ok:false, msg:'아이디는 영문 소문자·숫자 2~20자로 넣어 주세요' };
    if(findUser(nid)) return { ok:false, msg:'이미 있는 아이디입니다' };
    if(String(pw || '').length < 4) return { ok:false, msg:'비밀번호는 4자 이상으로 넣어 주세요' };
    var d = usersDoc(), salt = newSalt();
    d.deletedIds = deletedIdsOf(d).filter(function(x){ return normId(x) !== nid; });
    d.users.push({
      id:nid, name:String(name || '').trim().slice(0,20) || nid, role:'user',
      salt:salt, hash:hashPw(pw, salt), createdAt:Date.now(), mustChange:true
    });
    saveUsers(d);
    syncSetCredsById(nid, pw);
    pushUsersToSheet({ full:true });
    return { ok:true, user:findUser(nid) };
  }
  function resetPassword(id, pw){
    if(!isAdmin()) return { ok:false, msg:'관리자만 비밀번호를 재설정할 수 있습니다' };
    var nid = normId(id);
    if(isAdminId(nid)) return { ok:false, msg:'관리자 비밀번호는 내 계정에서 바꿔 주세요' };
    if(String(pw || '').length < 4) return { ok:false, msg:'새 비밀번호는 4자 이상으로 넣어 주세요' };
    var d = usersDoc(), hit = null;
    for(var i=0;i<d.users.length;i++){ if(d.users[i].id === nid){ hit = d.users[i]; break; } }
    if(!hit) return { ok:false, msg:'없는 사용자입니다' };
    hit.salt = newSalt(); hit.hash = hashPw(pw, hit.salt); hit.mustChange = true;
    syncSaveCreds(hit, pw);
    saveUsers(d);
    pushUsersToSheet({ full:true });
    return { ok:true, msg:(hit.name || nid) + ' 비밀번호를 바꿨습니다' };
  }
  function deleteUser(id){
    if(!isAdmin()) return { ok:false, msg:'관리자만 사용자를 삭제할 수 있습니다' };
    var nid = normId(id);
    if(isAdminId(nid)) return { ok:false, msg:'관리자는 삭제할 수 없습니다' };
    var d = usersDoc(), hit = null, rest = [];
    d.users.forEach(function(u){ if(u.id === nid) hit = u; else rest.push(u); });
    if(!hit) return { ok:false, msg:'없는 사용자입니다' };
    d.users = rest; saveUsers(d);
    /* admin 이 실제로 지운 계정은 deletedIds 에 남겨 다른 기기에서도 그 계정만 지우게 한다 */
    var del = {};
    deletedIdsOf(d).forEach(function(x){ var n2 = normId(x); if(n2) del[n2] = 1; });
    del[nid] = 1;
    d.deletedIds = Object.keys(del).filter(function(x){ return x && !isAdminId(x); });
    saveUsers(d);
    pushUsersToSheet({ full:true });
    // 그 사용자의 발주 자료도 이 기기에서 지운다
    try{
      var kill = [], p = 'kd.u.' + nid + '.';
      for(var i=0;i<window.localStorage.length;i++){
        var k = window.localStorage.key(i);
        if(k && k.indexOf(p) === 0) kill.push(k);
      }
      kill.forEach(function(k){ try{ window.localStorage.removeItem(k); delete mem[k]; }catch(e){} });
      /* 동기화 열쇠·감싸개도 함께 지운다 */
      ['kd.odsync.key.' + nid, 'kd.odsync.wrap.' + nid].forEach(function(k){
        try{ window.localStorage.removeItem(k); delete mem[k]; }catch(e){}
      });
    }catch(e){}
    return { ok:true, msg:(hit.name || nid) + ' 계정을 삭제했습니다' };
  }
  function changeOwnPassword(curPw, newPw){
    if(!CUR) return { ok:false, msg:'로그인 정보가 없습니다' };
    var u = findUser(CUR.id);
    if(!u) return { ok:false, msg:'계정을 찾지 못했습니다' };
    if(hashPw(curPw, u.salt) !== u.hash) return { ok:false, msg:'지금 비밀번호가 맞지 않습니다' };
    if(String(newPw || '').length < 4) return { ok:false, msg:'새 비밀번호는 4자 이상으로 넣어 주세요' };
    if(!CAT.ok) unlockForUser(u, curPw);       // salt/hash 가 바뀌기 전에 품목 열쇠를 확보한다
    var d = usersDoc();
    d.users.forEach(function(x){
      if(x.id === CUR.id){ x.salt = newSalt(); x.hash = hashPw(newPw, x.salt); x.mustChange = false; }
    });
    saveUsers(d);
    CUR = findUser(CUR.id);
    if(CAT.ok && CAT.key){
      saveCatWrap(CUR, CAT.key);                     // 새 비밀번호(hash)에 맞춰 다시 감싼다
      if(isAdminId(CUR.id)) savePwWrap(CUR, CAT.key, newPw);
    }
    syncSetCredsById(CUR.id, newPw);
    CUR = findUser(CUR.id);
    pushUsersToSheet({ id:CUR.id });                 // 내 비밀번호는 시트에도 바로 반영한다
    try{ if(window.ODSync) ODSync.rewrap(curPw, newPw); }catch(e){}   // 동기화 열쇠 감싸개도 새 비밀번호로
    return { ok:true, msg:'비밀번호를 바꿨습니다' };
  }


  /* ---------------- seed data ---------------- */
  var DEFAULT_STORES = [
    { id:'st1', name:'순천 ○○마트', memo:'' },
    { id:'st2', name:'조례 △△식자재', memo:'' },
    { id:'st3', name:'해룡 ☆☆반찬', memo:'' }
  ];
  // 엑셀(바코드_정리본)에서 만든 기본 품목 목록 — scripts/바코드_정리.py 로 생성
  // 품목 목록은 암호화해 둔다 — 로그인(관리자·초대받은 직원) 뒤에만 열린다. scripts/catalog_crypto.py 로 생성
  var CAT_COUNT = 828;
  var CAT_DATA = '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';
  var CAT_WRAP = { v:1, salt:'ff0ddffe45b35d13', ct:'SzKwe8VAL4VTcFhKMHl3RxfnXOArkZLlYYJFAr6J6eU=' };
  var DEFAULT_ITEMS = [];          // 로그인해 잠금을 풀면 채워진다
  var CATS = ['전체','건어물','견과류','해조류','과자·간식','기타','행사상품'];
  var ITEM_CATS = ['건어물','견과류','해조류','과자·간식','기타'];
  var PAGE = 60;                 // 한 번에 그리는 품목 수(휴대폰 성능 보호)
  var UNITS = ['봉','박스','개'];
  var DOW = ['일','월','화','수','목','금','토'];

  /* ---------------- state ---------------- */
  var G = {
    stores: [],
    itemsMap: {},       // storeId -> [items]  (거래처별 품목)
    items: [],          // alias of itemsMap[storeId] (현재 거래처)
    history: [],
    settings: { geminiKey:'' },
    cart: {},           // 현재 거래처 장바구니: itemId -> {qty, unit} · 반품은 'r:'+itemId -> {qty, unit, ret:1}
    carts: {},          // storeId -> cart (거래처 바꿔도 담은 것 유지)
    rmode: false,       // 담기 구분: false=발주, true=반품 (앱을 새로 열면 발주부터)
    photos: [],         // {id, dataUrl, name, spec, qty, unit}
    storeId: null,
    date: '',
    tab: 'catalog',
    search: '',
    itemSearch: '',     // 품목 관리 창 검색어
    cat: '전체',
    onlyOrdered: false,   // '담긴 품목만' 보기
    limit: 60,
    editingItemId: null,
    editingStoreId: null
  };

  /* ---------------- helpers ---------------- */
  function $(s, r){ return (r||document).querySelector(s); }
  function $$(s, r){ return Array.prototype.slice.call((r||document).querySelectorAll(s)); }
  function uid(p){ return (p||'id') + '_' + Date.now().toString(36) + Math.random().toString(36).slice(2,7); }
  function esc(s){
    return String(s == null ? '' : s).replace(/[&<>"']/g, function(c){
      return ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[c];
    });
  }
  function todayISO(){
    var d = new Date();
    var m = String(d.getMonth()+1).padStart(2,'0');
    var day = String(d.getDate()).padStart(2,'0');
    return d.getFullYear() + '-' + m + '-' + day;
  }
  function fmtDate(iso){
    if(!iso) return '';
    var p = String(iso).split('-');
    if(p.length !== 3) return iso;
    var y = +p[0], m = +p[1], d = +p[2];
    var dt = new Date(y, m-1, d);
    return y + '.' + String(m).padStart(2,'0') + '.' + String(d).padStart(2,'0') + '(' + DOW[dt.getDay()] + ')';
  }
  function fmtDateShort(iso){
    if(!iso) return '';
    var p = String(iso).split('-');
    if(p.length !== 3) return iso;
    return (+p[0]) + '.' + p[1] + '.' + p[2];
  }
  var toastTimer = null;
  function toast(msg, isErr){
    var t = $('#toast');
    t.textContent = msg;
    t.className = 'toast on' + (isErr ? ' err' : '');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function(){ t.className = 'toast' + (isErr ? ' err' : ''); }, 2200);
  }
  function storeName(){
    for(var i=0;i<G.stores.length;i++){ if(G.stores[i].id === G.storeId) return G.stores[i].name; }
    return '';
  }
  function itemById(id){
    for(var i=0;i<G.items.length;i++){ if(G.items[i].id === id) return G.items[i]; }
    return null;
  }
  function findByNameSpec(name, spec){
    name = String(name || '').trim(); spec = String(spec || '').trim();
    for(var i=0;i<G.items.length;i++){
      if(G.items[i].name === name && String(G.items[i].spec || '') === spec) return G.items[i];
    }
    return null;
  }

  /* ---------------- per-store items ---------------- */
  function cloneItems(list){
    return (list || []).map(function(it){
      return {
        id: uid('it'),
        name: it.name || '', spec: it.spec || '', barcode: it.barcode || '',
        cat: it.cat || '기타', unit: it.unit || '봉', sample: !!it.sample, promo: !!it.promo,
        origin: it.origin || '', expiry: it.expiry || ''
      };
    });
  }
  // 기본 목록 중 없는 품목만 더한다 (품명+규격+바코드 단위 — 같은 바코드를 여럿이 써도 각각 들어간다)
  function mergeDefaultInto(list){
    var out = (list || []).slice();
    var seen = {};
    function keyOf(it){
      // 행사 표시는 기기마다 다를 수 있으니 넣지 않는다 (같은 품목을 두 번 넣지 않는 게 목적)
      return [it.name || '', it.spec || '', it.barcode || ''].join('|');
    }
    out.forEach(function(it){ seen[keyOf(it)] = 1; });
    var added = 0;
    DEFAULT_ITEMS.forEach(function(d){
      var k = keyOf(d);
      if(seen[k]) return;
      out.push({
        /* 기기마다 같은 품목이 되도록 id 를 품명·규격·바코드로 정한다 (기기 간 장바구니가 서로 이어지게) */
        id: 'd' + sha256hex('kditem|' + k).slice(0, 16),
        name: d.name, spec: d.spec || '', barcode: d.barcode || '',
        cat: d.cat || '기타', unit: d.unit || '봉', sample: false, promo: !!d.promo,
        origin: '', expiry: ''
      });
      seen[k] = 1;
      added++;
    });
    return { list: out, added: added };
  }
  function applyDefaultsToStore(silent){
    if(!CAT.ok){ toast('품목 목록이 잠겨 있습니다 · 관리자에게 새 초대 링크를 받아 주세요', true); return 0; }
    if(!G.storeId){ toast('거래처를 먼저 선택해 주세요', true); return 0; }
    var r = mergeDefaultInto(G.items);
    G.itemsMap[G.storeId] = r.list;
    G.items = r.list;
    saveItems(); renderItemRows(); renderCatalog(); renderBar();
    if(!silent) toast(r.added ? ('기본 품목 ' + r.added + '개를 넣었습니다') : '이미 기본 품목이 모두 들어 있습니다', !r.added);
    return r.added;
  }
  function syncItems(){
    if(G.storeId && !Array.isArray(G.itemsMap[G.storeId])) G.itemsMap[G.storeId] = [];
    G.items = G.storeId ? G.itemsMap[G.storeId] : [];
  }
  function resetCart(c){
    G.cart = c || {};
    if(G.storeId) G.carts[G.storeId] = G.cart;
  }

  /* ---------------- 발주 / 반품 ---------------- */
  /* 반품 품목은 같은 품목이라도 발주와 따로 담기도록 장바구니 열쇠 앞에 'r:' 을 붙인다.
     열쇠만 보면 발주인지 반품인지 알 수 있어서 저장·공유·시트 동기화 구조를 그대로 쓴다. */
  var RET_PFX = 'r:';
  function retKey(id){ return RET_PFX + String(id || ''); }
  function isRetKey(k){ return typeof k === 'string' && k.slice(0, 2) === RET_PFX; }
  function keyItemId(k){ return isRetKey(k) ? String(k).slice(2) : String(k || ''); }
  function cartLine(key){ return G.cart[key] || null; }
  function putLine(key, qty, unit){
    var id = keyItemId(key), it = itemById(id);
    qty = Math.max(0, Math.min(9999, Math.floor(qty || 0)));
    if(!it || qty <= 0){ delete G.cart[key]; return 0; }
    var prev = G.cart[key];
    var line = { qty: qty, unit: (prev && prev.unit) || it.unit || '봉', seq: (prev && prev.seq > 0) ? prev.seq : nextSeq() };
    if(isRetKey(key)) line.ret = 1;
    G.cart[key] = line;
    return qty;
  }
  function retCount(){
    var n = 0, q = 0;
    for(var k in G.cart){
      if(!Object.prototype.hasOwnProperty.call(G.cart, k) || !isRetKey(k)) continue;
      var c = G.cart[k];
      if(c && c.qty > 0){ n++; q += c.qty; }
    }
    return { types: n, qty: q };
  }
  function itemsOf(sid){ return Array.isArray(G.itemsMap[sid]) ? G.itemsMap[sid] : []; }
  function storeNameById(sid){
    for(var i=0;i<G.stores.length;i++){ if(G.stores[i].id === sid) return G.stores[i].name; }
    return '';
  }

  /* ---------------- 지난 발주 (거래처별) ---------------- */
  function normUnit(u, fallback){
    return UNITS.indexOf(u) !== -1 ? u : (UNITS.indexOf(fallback) !== -1 ? fallback : '봉');
  }
  // 그 거래처의 '가장 최근에 저장한 발주' 하나만 찾는다 (다른 거래처·다른 사용자 내역과 섞이지 않는다)
  function lastOrderFor(sid){
    if(!sid) return null;
    var nm = storeNameById(sid);
    var nameDup = false;
    for(var d=0; d<G.stores.length; d++){
      if(G.stores[d].id !== sid && G.stores[d].name === nm) nameDup = true;
    }
    for(var i=0;i<G.history.length;i++){
      var h = G.history[i];
      if(!h) continue;
      if(h.storeId){ if(h.storeId === sid) return h; }
      // storeId가 없는 예전 기록은 같은 이름의 거래처가 하나뿐일 때만 쓴다
      else if(!nameDup && nm && h.store === nm) return h;
    }
    return null;
  }
  // 발주 내역의 한 줄을 지금 이 거래처 품목에서 찾는다 (품목 id → 바코드 → 품명+규격)
  function matchLineToItem(list, l){
    var i;
    if(l.itemId){ for(i=0;i<list.length;i++){ if(list[i].id === l.itemId) return list[i]; } }
    if(l.barcode){ for(i=0;i<list.length;i++){ if(String(list[i].barcode || '') === String(l.barcode)) return list[i]; } }
    var nm = String(l.name || '').trim(), sp = String(l.spec || '').trim();
    if(nm){ for(i=0;i<list.length;i++){ if(list[i].name === nm && String(list[i].spec || '') === sp) return list[i]; } }
    return null;
  }
  // 지난 발주 → 지금 품목에 맞춘 수량표 { 장바구니열쇠: {qty, unit, ret} }
  function lastView(){
    var sid = G.storeId;
    var view = { sid: sid, order: null, map: {}, list: [], matched: 0, skipped: 0, totalQty: 0, retTypes: 0 };
    var h = lastOrderFor(sid);
    if(!h) return view;
    view.order = h;
    var list = itemsOf(sid), seen = {};
    (h.lines || []).forEach(function(l){
      if(!l || !(l.qty > 0)) return;
      var it = matchLineToItem(list, l);
      if(!it) { view.skipped++; return; }
      var key = l.ret ? retKey(it.id) : it.id;
      if(seen[key]){ view.skipped++; return; }
      seen[key] = 1;
      view.map[key] = { qty: l.qty, unit: normUnit(l.unit, it.unit), ret: !!l.ret };
      view.list.push({ key: key, id: it.id, qty: l.qty, unit: normUnit(l.unit, it.unit), ret: !!l.ret });   // 발주서에 적혔던 차례
      view.matched++;
      if(l.ret) view.retTypes++;
      view.totalQty += l.qty;
    });
    return view;
  }
  function renderLastRow(){
    var btn = $('#btn-load-last'), sub = $('#last-sub'), title = $('#last-title');
    if(!btn || !sub || !title) return;
    var nm = storeName();
    if(!G.storeId){
      title.textContent = '지난 발주';
      sub.textContent = '거래처를 먼저 선택해 주세요';
      btn.disabled = true;
      return;
    }
    btn.disabled = false;
    var v = lastView();
    title.textContent = nm + ' 지난 발주';
    if(!v.order){
      sub.textContent = '지난 발주 내역이 아직 없어요';
      return;
    }
    sub.textContent = fmtDateShort(v.order.date) + ' · ' + v.matched + '개 품목 · 수량 ' + v.totalQty +
      (v.retTypes ? ' · 반품 ' + v.retTypes + '종 포함' : '') +
      (v.skipped ? ' · 목록에 없는 ' + v.skipped + '개 제외' : '');
  }
  function onLoadLast(){
    if(!G.storeId){ toast('거래처를 먼저 선택해 주세요', true); return; }
    var v = lastView();
    if(!v.order){ toast('이 거래처의 지난 발주 내역이 아직 없어요', true); return; }
    if(!v.matched){ toast('지난 발주 품목이 지금 품목 목록에 없습니다 · 품목 관리에서 먼저 확인해 주세요', true); return; }
    if(cartCount() > 0){
      $('#lastc-sub').textContent = storeName() + ' · ' + fmtDate(v.order.date);
      $('#lastc-body').innerHTML = '지금 담아 둔 품목이 <b>' + cartCount() + '종</b> 있습니다.<br>' +
        '지난 발주는 <b>' + v.matched + '개 품목 · 수량 ' + v.totalQty + '</b>입니다.<br>' +
        '어떻게 담을까요?';
      openSheet('modal-last');
      return;
    }
    applyLastOrder('replace');
  }
  function applyLastOrder(mode){
    var v = lastView();
    if(!v.order || !G.storeId) return;
    if(mode === 'replace') G.cart = {};
    var n = 0, total = 0;
    /* 지난 발주서에 적혔던 차례대로 담는다. '합치기'면 이미 담긴 품목은 그자리를 지키고 새 품목만 뒤에 붙는다. */
    v.list.forEach(function(row){
      var prev = G.cart[row.key];
      G.cart[row.key] = { qty: row.qty, unit: row.unit, seq: (prev && prev.seq > 0) ? prev.seq : nextSeq() };
      if(row.ret) G.cart[row.key].ret = 1;
      n++; total += row.qty;
    });
    resetCart(G.cart);
    G.onlyOrdered = false;
    G.limit = Math.max(PAGE, cartCount());
    renderPills(); renderCatalog(); renderBar();
    closeSheet('modal-last');
    var msg = storeName() + ' 마지막 발주(' + fmtDateShort(v.order.date) + ') ' + n + '개 품목 · 총 ' + total + '개 불러왔어요';
    if(v.retTypes) msg += ' · 반품 ' + v.retTypes + '종 포함';
    if(v.skipped) msg += ' · 목록에 없는 ' + v.skipped + '개는 건너뛰었어요';
    toast(msg);
  }

  /* ---------------- persistence ---------------- */
  function load(){
    G.stores = LS.get(KEY.stores, null);
    if(!Array.isArray(G.stores) || !G.stores.length) G.stores = DEFAULT_STORES.slice();

    var map = LS.get(KEY.itemsByStore, null);
    if(!map || typeof map !== 'object' || Array.isArray(map)){
      // 예전 목록(v2/v1)이 있으면 '사용자가 넣은 품목'만 남기고 전체 목록으로 바꾼다.
      var prev = LS.get(KEY.itemsByStoreV2, null);
      var legacy = LS.get(KEY.items, null);
      if(!prev || typeof prev !== 'object' || Array.isArray(prev)){
        prev = (Array.isArray(legacy) && legacy.length) ? { '*': legacy } : null;
      }
      map = {};
      if(CAT.ok){
      for(var m=0;m<G.stores.length;m++){
        var sid0 = G.stores[m].id;
        var old = prev ? (prev[sid0] || prev['*'] || []) : [];
        var keep = [];
        old.forEach(function(it){
          if(!it || !it.name) return;
          if(it.sample && !it.barcode) return;      // 예시 품목은 새 전체 목록으로 교체
          keep.push({
            id: uid('it'), name: it.name, spec: it.spec || '', barcode: it.barcode || '',
            cat: it.cat === '행사상품' ? '기타' : (it.cat || '기타'),
            unit: it.unit || '봉', sample: false, promo: !!it.promo || it.cat === '행사상품',
            origin: it.origin || '', expiry: it.expiry || ''
          });
        });
        map[sid0] = mergeDefaultInto(keep).list;
      }
      LS.set(KEY.itemsByStore, map);
      }
    }
    G.itemsMap = map;
    for(var i=0;i<G.stores.length;i++){
      var sid = G.stores[i].id;
      var arr = G.itemsMap[sid];
      if(!Array.isArray(arr)){ G.itemsMap[sid] = []; continue; }
      G.itemsMap[sid] = arr.filter(function(it){ return it && it.name; }).map(function(it){
        return {
          id: it.id || uid('it'),
          name: it.name || '', spec: it.spec || '', barcode: it.barcode || '',
          cat: it.cat === '행사상품' ? '기타' : (it.cat || '기타'),
          unit: it.unit || '봉', sample: !!it.sample,
          promo: !!it.promo || it.cat === '행사상품',
          origin: it.origin || '', expiry: it.expiry || ''
        };
      });
    }

    G.history = LS.get(KEY.history, []);
    if(!Array.isArray(G.history)) G.history = [];
    // 예전 기록(storeId 없이 이름만 있는 것)을 거래처 id에 묶어 둔다 — 같은 이름 거래처가 여럿이면 건너뛴다
    var hFix = false;
    for(var hh=0; hh<G.history.length; hh++){
      var he = G.history[hh];
      if(!he || he.storeId || !he.store) continue;
      var hitSid = '', dupSid = 0;
      for(var hs=0; hs<G.stores.length; hs++){
        if(G.stores[hs].name === he.store){ hitSid = G.stores[hs].id; dupSid++; }
      }
      if(hitSid && dupSid === 1){ he.storeId = hitSid; hFix = true; }
    }
    if(hFix) saveHistory();
    G.carts = LS.get(KEY.carts, {});
    if(!G.carts || typeof G.carts !== 'object' || Object.prototype.toString.call(G.carts) === '[object Array]') G.carts = {};

    var s = LS.get(KEY.settings, {});
    G.settings = {
      geminiKey: (s && s.geminiKey) ? String(s.geminiKey) : '',
      autoRead: !(s && s.autoRead === false),
      nh: (s && s.nh && typeof s.nh === 'object' && !Array.isArray(s.nh)) ? s.nh : {}
    };

    var sid2 = LS.getRaw(KEY.store, '');
    G.storeId = null;
    for(var j=0;j<G.stores.length;j++){ if('id:' + G.stores[j].id === 'id:' + String(sid2)){ G.storeId = G.stores[j].id; break; } }
    if(!G.storeId && G.stores.length) G.storeId = G.stores[0].id;
    syncItems();
    G.cart = (G.storeId && G.carts[G.storeId]) ? G.carts[G.storeId] : {};

    var d = LS.getRaw(KEY.date, '');
    G.date = /^\d{4}-\d{2}-\d{2}$/.test(d) ? d : todayISO();
  }
  function saveStores(){ LS.set(KEY.stores, G.stores); }
  function saveItems(){ LS.set(KEY.itemsByStore, G.itemsMap); }
  function saveHistory(){ LS.set(KEY.history, G.history); }
  function saveCarts(){ LS.set(KEY.carts, G.carts); }
  function saveSettings(){ LS.set(KEY.settings, G.settings); }

  /* ---------------- 담은 순서(스캔 순서) ---------------- */
  /* 장바구니 한 줄(cart[itemId])과 사진 품목에 seq 를 붙여, 담은(찍은) 차례대로 보여 주고 보낸다.
     같은 품목을 다시 찍으면 처음 찍은 자리를 그대로 지킨다. */
  var SEQ = { n: 0 };      // 이번 실행에서 마지막으로 쓴 순번
  function seqMaxInUse(){
    var m = SEQ.n;
    for(var id in G.cart){
      if(!Object.prototype.hasOwnProperty.call(G.cart, id)) continue;
      var c = G.cart[id];
      if(c && c.seq > m) m = c.seq;
    }
    for(var i=0;i<G.photos.length;i++){
      if(G.photos[i] && G.photos[i].seq > m) m = G.photos[i].seq;
    }
    return m;
  }
  function nextSeq(){
    SEQ.n = seqMaxInUse() + 1;
    return SEQ.n;
  }
  function seqOf(entry){ return (entry && entry.seq > 0) ? entry.seq : 0; }
  /* 순번이 없는 항목(이 판 이전에 담긴 것·옛 저장본)은 담길 때 순번을 붙여 준다 */
  function ensureSeq(entry){
    if(!entry) return 0;
    if(!(entry.seq > 0)) entry.seq = nextSeq();
    return entry.seq;
  }
  /* 목록 순서대로 1..n 으로 다시 매긴다 (저장한 발주서를 다시 담을 때) */
  function byScanOrder(a, b){
    var sa = seqOf(a), sb = seqOf(b);
    if(sa !== sb) return sa - sb;
    return (a.ord || 0) - (b.ord || 0);
  }

  /* ---------------- cart maths ---------------- */
  /* 장바구니 한 줄 = 품목 한 줄. 반품은 'r:' 열쇠의 별도 줄로, 발주와 같은 품목이어도 따로 나간다. */
  function catalogLines(){
    var out = [], k, c, it, ret, ord = 0;
    for(var i=0;i<G.items.length;i++){
      it = G.items[i]; ord = i;
      for(var j=0;j<2;j++){
        ret = (j === 1);
        k = ret ? retKey(it.id) : it.id;
        c = G.cart[k];
        if(c && c.qty > 0){
          out.push({
            key: k, itemId: it.id, photo:false, ret: ret,
            name: it.name, spec: it.spec || '', barcode: it.barcode || '',
            qty: c.qty, unit: c.unit || it.unit,
            seq: ensureSeq(c), ord: ord
          });
        }
      }
    }
    out.sort(byScanOrder);
    return out;
  }
  function photoLines(){
    var out = [];
    for(var i=0;i<G.photos.length;i++){
      var p = G.photos[i];
      if(p.qty > 0){
        out.push({
          key: p.id, photoId: p.id, photo:true, ret: !!p.ret,
          name: (p.name || '').trim() || '사진 품목', spec: p.spec || '', barcode: p.barcode || '',
          qty: p.qty, unit: p.unit || '봉', dataUrl: p.dataUrl || '',
          seq: ensureSeq(p), ord: i
        });
      }
    }
    return out;
  }
  function allLines(){
    var lines = catalogLines().concat(photoLines());
    lines.sort(byScanOrder);
    return lines;
  }
  function totals(){
    var lines = allLines(), q = 0, rq = 0, rt = 0, nt = 0, nq = 0;
    for(var i=0;i<lines.length;i++){
      q += lines[i].qty;
      if(lines[i].ret){ rt++; rq += lines[i].qty; }
      else { nt++; nq += lines[i].qty; }
    }
    var pc = 0;
    for(var j=0;j<lines.length;j++){ if(lines[j].photo) pc++; }
    return { types: lines.length, qty: q, photos: pc, attached: G.photos.length, lines: lines,
             nTypes:nt, nQty:nq, rTypes:rt, rQty:rq };
  }

  /* ---------------- render: stores ---------------- */
  function renderStoreSelect(){
    var sel = $('#store-select');
    var html = '';
    if(!G.stores.length){
      html += '<option value="">거래처를 추가하세요</option>';
    } else {
      html += '<option value="">거래처 선택</option>';
      for(var i=0;i<G.stores.length;i++){
        html += '<option value="' + esc(G.stores[i].id) + '"' + (G.stores[i].id === G.storeId ? ' selected' : '') + '>' + esc(G.stores[i].name) + '</option>';
      }
    }
    sel.innerHTML = html;
    var memo = $('#store-memo');
    memo.textContent = G.stores.length ? (G.stores.length + '곳 등록') : '';
    renderNh();
  }

  function renderStoreRows(){
    var box = $('#store-rows');
    if(!G.stores.length){
      box.innerHTML = '<p class="note" style="margin:0 0 4px">등록된 거래처가 없습니다. 아래에서 추가하세요.</p>';
    } else {
      box.innerHTML = G.stores.map(function(s){
        return '<div class="mrow">' +
          '<div class="grow"><input class="minp" type="text" value="' + esc(s.name) + '" data-sid="' + esc(s.id) + '" aria-label="거래처 이름"></div>' +
          '<button class="mini dgr" type="button" data-sdel="' + esc(s.id) + '" aria-label="' + esc(s.name) + ' 삭제"><svg class="ic"><use href="#i-trash"/></svg></button>' +
          '<button class="mini" type="button" data-ssave="' + esc(s.id) + '" aria-label="저장"><svg class="ic"><use href="#i-check"/></svg></button>' +
        '</div>';
      }).join('');
    }
  }

  /* ---------------- render: catalog ---------------- */
  function renderPills(){
    var n = cartCount();
    $('#pills').innerHTML =
      '<button class="pill onlypill' + (G.onlyOrdered ? ' on' : '') + '" id="pill-only" type="button" data-only="1" aria-pressed="' + (G.onlyOrdered ? 'true' : 'false') + '">' +
        '담긴 품목만 (' + n + ')</button>' +
      CATS.map(function(c){
        return '<button class="pill' + (!G.onlyOrdered && c === G.cat ? ' on' : '') + '" type="button" data-cat="' + esc(c) + '">' + esc(c) + '</button>';
      }).join('');
  }
  function cartCount(){ return Object.keys(G.cart).length; }
  function updateOnlyUI(){
    var n = cartCount();
    var pill = $('#pill-only');
    if(pill){
      pill.classList.toggle('on', !!G.onlyOrdered);
      pill.setAttribute('aria-pressed', G.onlyOrdered ? 'true' : 'false');
      pill.textContent = '담긴 품목만 (' + n + ')';
    }
    var bar = $('#only-bar');
    if(bar) bar.hidden = !G.onlyOrdered;
  }
  function orderedItems(){
    var picked = [], seen = {};
    for(var id in G.cart){
      if(!Object.prototype.hasOwnProperty.call(G.cart, id)) continue;
      var c = G.cart[id];
      if(!c || !(c.qty > 0)) continue;
      var iid = keyItemId(id);
      if(seen[iid]) continue;          /* 발주·반품에 같은 품목이 담겨도 품목 줄은 하나 */
      var it = itemById(iid);
      if(!it) continue;
      seen[iid] = 1;
      picked.push({ it: it, seq: ensureSeq(c), ord: picked.length });
    }
    picked.sort(byScanOrder);
    return picked.map(function(p){ return p.it; });
  }
  function filteredItems(){
    var q = G.search.trim().toLowerCase();
    if(G.onlyOrdered){
      return orderedItems().filter(function(it){
        if(!q) return true;
        var hay = (it.name + ' ' + (it.spec||'') + ' ' + (it.barcode||'') + ' ' + (it.cat||'')).toLowerCase();
        return hay.indexOf(q) !== -1;
      });
    }
    return G.items.filter(function(it){
      if(G.cat === '행사상품'){ if(!it.promo) return false; }
      else if(G.cat !== '전체' && it.cat !== G.cat) return false;
      if(!q) return true;
      var hay = (it.name + ' ' + (it.spec||'') + ' ' + (it.barcode||'') + ' ' + (it.cat||'')).toLowerCase();
      return hay.indexOf(q) !== -1;
    });
  }
  function renderCatalog(){
    var box = $('#catalog-list');
    if(!CAT.ok && !G.items.length){
      $('#list-count').textContent = '품목 잠김';
      box.innerHTML = '<div class="empty">품목 목록이 잠겨 있습니다.<br>관리자에게 새 초대 링크를 받아 이 화면을 다시 열어 주세요.</div>';
      renderLastRow();
      return;
    }
    var list = filteredItems();
    var lv = lastView();
    renderLastRow();
    if(!G.limit || G.limit < PAGE) G.limit = PAGE;
    var shown = list.slice(0, G.limit);
    $('#list-count').textContent = (G.onlyOrdered ? '담긴 품목 ' + list.length + '종' : '품목 ' + list.length + '개') +
      (list.length > shown.length ? ' · ' + shown.length + '개 표시' : '');
    if(!list.length){
      if(G.onlyOrdered){
        box.innerHTML = '<div class="empty">아직 담은 품목이 없습니다.<br>바코드를 찍거나 ‘전체 품목 다시 보기’에서 품목을 담아 주세요.</div>';
      } else if(!G.items.length){
        box.innerHTML = '<div class="empty">' + esc(storeName() || '이 거래처') + '에는 아직 품목이 없습니다.<br>‘+ 품목 추가·관리’에서 기본 목록을 불러오세요.</div>';
      } else {
        box.innerHTML = '<div class="empty">‘' + esc(G.search || G.cat) + '’에 맞는 품목이 없습니다.<br>‘+ 품목 추가·관리’에서 새로 넣을 수 있어요.</div>';
      }
      return;
    }
    box.innerHTML = shown.map(function(it){
      var nk = it.id, rk = retKey(it.id);
      var norm = G.cart[nk], ret = G.cart[rk];
      var key = G.rmode ? rk : nk;
      var c = G.rmode ? ret : norm;
      var qty = (c && c.qty) > 0 ? c.qty : 0;
      var unit = (c && c.unit) || it.unit;
      var other = G.rmode ? norm : ret;                  /* 반대쪽에 담긴 수량 */
      var unitOpts = UNITS.map(function(u){ return '<option' + (u === unit ? ' selected' : '') + '>' + u + '</option>'; }).join('');
      var tag = it.promo ? '<span class="tag">행사</span>'
              : (it.sample ? '<span class="tag g">예시</span>' : '');
      var retTag = (G.rmode && ret && ret.qty > 0) ? '<span class="retb">반품</span>' : '';
      var otherChip = (other && other.qty > 0)
        ? '<span class="oq ' + (G.rmode ? 'n' : 'r') + '">' + (G.rmode ? '발주' : '반품') + ' ' + other.qty + esc(other.unit || unit) + '</span>'
        : '';
      var lp = lv.map[key];
      var lastTag = lp ? '<span class="lastb' + (lp.ret ? ' retlast' : '') + '" title="지난 발주 때 담은 수량">지난번 ' + (lp.ret ? '반품 ' : '') + lp.qty + esc(lp.unit) + '</span>' : '';
      return '<article class="item' + ((qty > 0 || otherChip) ? ' on' : '') + (G.rmode ? ' ret' : '') + '" data-id="' + esc(it.id) + '">' +
        '<div class="item-top">' +
          '<div class="item-name">' + esc(it.name) + '</div>' + tag + retTag + otherChip + lastTag +
        '</div>' +
        '<div class="item-bot">' +
          '<div class="meta">' +
            (it.spec ? '<span>' + esc(it.spec) + (it.cat && it.cat !== '행사상품' ? ' · ' + esc(it.cat) : '') + '</span>' : '<span>' + esc(it.cat||'') + '</span>') +
            (it.barcode ? '<span class="bc">' + esc(it.barcode) + '</span>' : '') +
          '</div>' +
          '<span class="sp"></span>' +
          '<select class="unit" data-unit="' + esc(key) + '" aria-label="' + esc(it.name) + ' 단위">' + unitOpts + '</select>' +
          '<div class="stepper">' +
            '<button class="stepb" type="button" data-dec="' + esc(key) + '" aria-label="' + esc(it.name) + ' 수량 줄이기"><svg class="ic"><use href="#i-minus"/></svg></button>' +
            '<input class="qty" type="number" inputmode="numeric" min="0" max="9999" step="1" value="' + qty + '" data-qty="' + esc(key) + '" aria-label="' + esc(it.name) + ' 수량">' +
            '<button class="stepb" type="button" data-inc="' + esc(key) + '" aria-label="' + esc(it.name) + ' 수량 늘리기"><svg class="ic"><use href="#i-plus"/></svg></button>' +
          '</div>' +
        '</div>' +
      '</article>';
    }).join('') + (list.length > shown.length
      ? '<button class="btn ghost2" type="button" data-more="1" style="width:100%;margin:2px 0 8px">더 보기 (' + (list.length - shown.length) + '개 남음)</button>'
      : '');
  }
  /* key = 장바구니 열쇠(itemId 또는 'r:'+itemId) */
  function setQty(key, qty, keepInput){
    qty = Math.max(0, Math.min(9999, Math.floor(qty || 0)));
    var id = keyItemId(key);
    var it = itemById(id);
    if(!it) return;
    if(qty === 0){ delete G.cart[key]; }
    else {
      var prevE = G.cart[key];
      var line = {
        qty: qty,
        unit: (prevE && prevE.unit) || it.unit,
        seq: (prevE && prevE.seq > 0) ? prevE.seq : nextSeq()   // 담은 자리 그대로
      };
      if(isRetKey(key)) line.ret = 1;
      G.cart[key] = line;
    }
    var card = $('.item[data-id="' + id + '"]');
    if(card){
      var otherKey = isRetKey(key) ? id : retKey(id);
      var other = G.cart[otherKey], mine = G.cart[key];
      card.classList.toggle('on', !!(mine && mine.qty > 0) || !!(other && other.qty > 0));
      var inp = $('[data-qty="' + key + '"]', card);
      if(inp && !(keepInput && document.activeElement === inp) && String(inp.value) !== String(qty)) inp.value = qty;
    }
    renderBar();
    if(G.onlyOrdered && qty === 0 && !keepInput) renderCatalog();
  }
  /* 담기 구분 바꾸기 — 목록(발주/반품)과 스캔 창이 같은 값을 본다 */
  function setRetMode(v, quiet){
    G.rmode = !!v;
    SCAN.ret = G.rmode;
    renderCatalog();
    renderBar();
    if(!quiet) toast(G.rmode ? '반품 모드 · 담는 품목이 [반품]으로 들어갑니다' : '발주 모드 · 담는 품목이 발주서에 들어갑니다');
  }
  /* 스캔 창 안에서 바꾸면 목록 쪽 담기 구분도 같이 바뀐다 */
  function setScanRet(v){
    G.rmode = !!v;
    SCAN.ret = G.rmode;
    renderModeBar();
    bcRenderAdded();
    var sub = bcEl('bc-sub');
    if(sub && SCAN.mode !== 'item'){
      sub.textContent = SCAN.ret
        ? '반품으로 담습니다 · 바코드를 비추면 하나씩 [반품]으로 담깁니다.'
        : '바코드를 계속 비추면 하나씩 담깁니다 · 다 찍고 ‘스캔 완료’를 누르세요.';
    }
    bcPill(SCAN.ret ? '이제 반품으로 담습니다' : '이제 발주로 담습니다', SCAN.ret ? 'ret' : '');
  }

  /* 담기 구분(발주/반품) 줄을 현재 상태에 맞춘다 */
  function renderModeBar(){
    var ret = !!G.rmode;
    var bo = $('#msb-order'), br = $('#msb-ret');
    if(bo && br){
      bo.classList.toggle('on', !ret);
      br.classList.toggle('on', ret);
      bo.setAttribute('aria-pressed', ret ? 'false' : 'true');
      br.setAttribute('aria-pressed', ret ? 'true' : 'false');
    }
    var hint = $('#mode-hint');
    if(hint){
      hint.classList.toggle('ret', ret);
      hint.textContent = ret ? '반품 모드 · 수량을 담으면 [반품]으로 들어갑니다' : '담는 품목이 발주서에 들어갑니다';
    }
    var rc = retCount();
    var cnt = $('#mode-cnt');
    if(cnt){
      cnt.hidden = !(rc.types > 0);
      cnt.textContent = rc.types ? ('반품 ' + rc.types + '종 · ' + rc.qty) : '';
    }
    var row = $('#bmode-order'), rb = $('#bmode-ret');
    if(row && rb){
      row.classList.toggle('on', !SCAN.ret);
      rb.classList.toggle('on', !!SCAN.ret);
      row.setAttribute('aria-pressed', SCAN.ret ? 'false' : 'true');
      rb.setAttribute('aria-pressed', SCAN.ret ? 'true' : 'false');
    }
  }
  function renderBar(){
    var t = totals();
    $('#bar-main').innerHTML = (t.rTypes
      ? ('발주 ' + t.nTypes + '종 · 반품 ' + t.rTypes + '종 · <span class="q">수량 ' + t.qty + '</span>')
      : (t.types + '종 · <span class="q">수량 ' + t.qty + '</span>'));
    var sub;
    if(t.types === 0){ sub = '품목을 담아 주세요'; }
    else {
      var nm = storeName();
      if(t.rTypes){
        sub = (nm ? nm + ' · ' : '') + '발주 수량 ' + t.nQty + ' / 반품 수량 ' + t.rQty + (t.photos ? ' · 사진 ' + t.photos + '장' : '');
      } else {
        sub = (nm ? nm + ' · ' : '') + '사진 ' + t.photos + '장 담김';
        if(t.photos === 0){
          var first = t.lines[0];
          sub = (nm ? nm + ' · ' : '') + first.name + (t.types > 1 ? ' 외 ' + (t.types - 1) + '종' : '');
        }
      }
    }
    $('#bar-sub').textContent = sub;
    $('#photo-count-tab').textContent = G.photos.length;
    $('#photo-count-tab').classList.toggle('off', G.photos.length === 0);
    $('#photo-count').textContent = '사진 ' + G.photos.length + '장';
    $('#btn-clear-photos').style.display = G.photos.length ? 'inline-block' : 'none';
    var hasCart = Object.keys(G.cart).length > 0;
    $('#btn-clear-cart').style.display = hasCart ? 'inline-block' : 'none';
    $('#btn-summary').disabled = (t.types === 0);
    $('#hist-dot').classList.toggle('on', G.history.length > 0);
    updateOnlyUI();
    renderModeBar();
    odKick();                       // 담은 것·수량 변화를 이 기기에 저장하고 동기화에 알린다
  }

  /* ---------------- render: photos ---------------- */
  function renderPhotos(){
    var box = $('#photo-list');
    if(!G.photos.length){
      box.innerHTML = '<div class="empty">아직 담은 사진이 없습니다.<br>매장에서 필요한 품목을 찍어 보세요.</div>';
      renderBar();
      return;
    }
    box.innerHTML = G.photos.map(function(p){
      var unitOpts = UNITS.map(function(u){ return '<option' + (u === p.unit ? ' selected' : '') + '>' + u + '</option>'; }).join('');
      var mItem = p.matchId ? itemById(p.matchId) : null;
      var mCart = p.matchId ? G.cart[p.ret ? retKey(p.matchId) : p.matchId] : null;
      var merged = !!(mItem && mCart && mCart.qty > 0);
      var thumb = p.dataUrl
        ? '<img class="thumb" src="' + p.dataUrl + '" alt="">'
        : '<div class="thumb ph"><svg class="ic"><use href="#i-image"/></svg></div>';
      return '<article class="photocard' + (p.ret ? ' ret' : '') + '" data-pid="' + esc(p.id) + '">' +
        thumb +
        '<div class="pc-body">' +
          '<div class="pc-top">' +
            '<input class="pc-input" type="text" value="' + esc(p.name) + '" placeholder="품명 메모 (예: 진미채)" data-pname="' + esc(p.id) + '" aria-label="사진 품명 메모">' +
            '<button class="pc-del" type="button" data-pdel="' + esc(p.id) + '" aria-label="사진 빼기"><svg class="ic"><use href="#i-x"/></svg></button>' +
          '</div>' +
          '<div class="pc-mid">' +
            '<button class="ai" type="button" data-ai="' + esc(p.id) + '"' + (p.busy ? ' disabled' : '') + '><svg class="ic"><use href="#i-spark"/></svg>' + (p.busy ? '읽는 중' : 'AI 글자 읽기') + '</button>' +
            '<button class="rtog' + (p.ret ? ' on' : '') + '" type="button" data-pret="' + esc(p.id) + '" aria-pressed="' + (p.ret ? 'true' : 'false') + '">반품</button>' +
            (p.spec ? '<span class="specchip">' + esc(p.spec) + '</span>' : '') +
            (p.price ? '<span class="pricechip">' + Number(p.price).toLocaleString('ko-KR') + '원</span>' : '') +
            '<span class="sp"></span>' +
          '</div>' +
          ((p.barcode || (p.matchId && !merged)) ?
            '<div class="pc-tags">' +
              (p.barcode ? '<span class="pc-barcode">' + esc(fmtBarcode(p.barcode)) + '</span>' : '') +
              ((p.matchId && !merged) ? '<span class="matchchip">✓ ' + esc((itemById(p.matchId) || {}).name || '품목') + ' 품목</span>' : '') +
            '</div>' : '') +
          '<div class="pc-bot">' +
            (merged
              ? '<span class="matchchip">✓ ' + esc(mItem.name) + (mItem.spec ? ' ' + esc(mItem.spec) : '') + ' · ' + (p.ret ? '반품에' : '발주에') + ' 담김 ' + mCart.qty + esc(mCart.unit || mItem.unit || '봉') + '</span><span class="sp"></span>' +
                '<button class="linkbtn muted" type="button" data-punmerge="' + esc(p.id) + '">사진 줄로</button>'
              : '<select class="unit" data-punit="' + esc(p.id) + '" aria-label="단위">' + unitOpts + '</select>' +
                '<span class="sp"></span>' +
                '<div class="stepper">' +
                  '<button class="stepb" type="button" data-pdec="' + esc(p.id) + '" aria-label="수량 줄이기"><svg class="ic"><use href="#i-minus"/></svg></button>' +
                  '<input class="qty" type="number" inputmode="numeric" min="0" max="9999" step="1" value="' + (p.qty||0) + '" data-pqty="' + esc(p.id) + '" aria-label="수량">' +
                  '<button class="stepb" type="button" data-pinc="' + esc(p.id) + '" aria-label="수량 늘리기"><svg class="ic"><use href="#i-plus"/></svg></button>' +
                '</div>') +
          '</div>' +
        '</div>' +
      '</article>';
    }).join('');
    renderBar();
  }

  /* ---------------- summary ---------------- */
  /* 바코드는 보기 쉽게 7자리 · 2자리 · 4자리로 끊는다 (예: 8809522 52 0100).
     13자리가 아닌 바코드는 적힌 그대로 둔다. */
  function fmtBarcode(bc){
    var raw = String(bc == null ? '' : bc).trim();
    if(!raw) return '';
    var d = raw.replace(/\s+/g, '');
    if(/^\d{13}$/.test(d)) return d.slice(0,7) + ' ' + d.slice(7,9) + ' ' + d.slice(9,13);
    return raw;
  }
  /* 품목 (용량)_7자리 2자리 4자리 — 이름에 이미 규격이 들어 있으면 괄호를 겹치지 않는다
     plain=true 면 [반품] 꼬리표를 붙이지 않는다(발주서 안에서 반품 칸이 이미 구분해 줄 때) */
  function lineLabel(l, plain){
    var nm = String(l.name || '').trim();
    var sp = String(l.spec || '').trim();
    if(sp && nm.indexOf(sp) === -1) nm += ' (' + sp + ')';
    var bc = fmtBarcode(l.barcode);
    return ((l.ret && !plain) ? '[반품] ' : '') + nm + (bc ? '_' + bc : '') + (l.photo ? ' [사진]' : '');
  }
  /* 반품이 없으면 예전 그대로, 반품이 있으면 [발주] · [반품] 칸을 나눠 보낸다 */
  function buildOrderText(){
    var t = totals();
    var name = storeName() || '(거래처 미선택)';
    var out = [];
    out.push('[경덕농수산 발주서]');
    out.push('· 거래처: ' + name);
    out.push('· 납품일: ' + fmtDate(G.date));
    if(CUR) out.push('· 담당자: ' + (CUR.name || CUR.id) + '(' + CUR.id + ')');
    out.push('');
    var norm = t.lines.filter(function(l){ return !l.ret; });
    var rets = t.lines.filter(function(l){ return !!l.ret; });
    if(!rets.length){
      t.lines.forEach(function(l, i){
        out.push((i+1) + '. ' + lineLabel(l) + ' — ' + l.qty + l.unit);
      });
      out.push('');
      out.push('합계 ' + t.types + '종 · 수량 ' + t.qty);
      return out.join('\n');
    }
    if(norm.length){
      out.push('[발주]');
      norm.forEach(function(l, i){ out.push((i+1) + '. ' + lineLabel(l, true) + ' — ' + l.qty + l.unit); });
      out.push('발주 합계 ' + t.nTypes + '종 · 수량 ' + t.nQty);
      out.push('');
    }
    out.push('[반품]');
    rets.forEach(function(l, i){ out.push((i+1) + '. ' + lineLabel(l, true) + ' — ' + l.qty + l.unit); });
    out.push('반품 합계 ' + t.rTypes + '종 · 수량 ' + t.rQty);
    out.push('');
    out.push('전체 ' + t.types + '종 · 수량 ' + t.qty);
    return out.join('\n');
  }
  function renderSummary(){
    var t = totals();
    var name = storeName() || '(거래처 미선택)';
    $('#sum-sub').textContent = name + ' · ' + fmtDate(G.date) + (CUR ? ' · 담당 ' + (CUR.name || CUR.id) : '');

    function rowHtml(l){
      var sub = [];
      if(l.spec) sub.push(l.spec);
      if(l.barcode) sub.push(fmtBarcode(l.barcode));
      if(l.photo) sub.push('사진');
      var td;
      if(l.itemId){
        td = '<td class="num"><div class="qwrap"><div class="stepper sm">' +
          '<button class="stepb" type="button" data-sdec="' + esc(l.key) + '" aria-label="' + esc(l.name) + ' 수량 줄이기"><svg class="ic"><use href="#i-minus"/></svg></button>' +
          '<input class="qty" type="number" inputmode="numeric" min="0" max="9999" step="1" value="' + l.qty + '" data-sqty="' + esc(l.key) + '" aria-label="' + esc(l.name) + ' 수량">' +
          '<button class="stepb" type="button" data-sinc="' + esc(l.key) + '" aria-label="' + esc(l.name) + ' 수량 늘리기"><svg class="ic"><use href="#i-plus"/></svg></button>' +
        '</div><span class="un">' + esc(l.unit) + '</span></div></td>';
      } else {
        td = '<td class="num"><span class="qa">' + l.qty + '</span>' + esc(l.unit) + '</td>';
      }
      return '<tr data-row="' + esc(l.key) + '">' +
        '<td><div class="nm">' + (l.ret ? '<span class="retb" style="margin-right:5px">반품</span>' : '') + esc(l.name) + '</div>' + (sub.length ? '<div class="sub">' + esc(sub.join(' · ')) + '</div>' : '') + '</td>' +
        td +
      '</tr>';
    }
    var norm = t.lines.filter(function(l){ return !l.ret; });
    var rets = t.lines.filter(function(l){ return !!l.ret; });
    var rows = '';
    if(rets.length){
      if(norm.length){
        rows += '<tr class="sechead"><td colspan="2">[발주] ' + t.nTypes + '종 · 수량 ' + t.nQty + '</td></tr>';
        rows += norm.map(rowHtml).join('');
      }
      rows += '<tr class="sechead ret"><td colspan="2">[반품] ' + t.rTypes + '종 · 수량 ' + t.rQty + '</td></tr>';
      rows += rets.map(rowHtml).join('');
    } else {
      rows = norm.map(rowHtml).join('');
    }

    var pics = G.photos.filter(function(p){ return p.dataUrl; });
    var picHtml = pics.length
      ? '<div class="sec-title">첨부 사진 ' + pics.length + '장</div><div class="sumpics">' +
        pics.map(function(p){ return '<img src="' + p.dataUrl + '" alt="">'; }).join('') + '</div>'
      : '';

    $('#sum-body').innerHTML =
      '<table class="stable"><thead><tr><th>품명 / 규격</th><th class="num">수량</th></tr></thead><tbody>' +
      (rows || '<tr><td colspan="2" style="color:var(--muted);text-align:center;padding:18px 0">담은 품목이 없습니다</td></tr>') +
      '</tbody></table>' +
      picHtml +
      '<div class="sumtotal" id="sum-total">' + totalHtml(t) + '</div>' +
      '<div class="sec-title">카톡·문자로 보낼 내용</div>' +
      '<div class="copybox" id="copy-preview">' + esc(buildOrderText()) + '</div>';
    refreshSummaryTotals();
  }
  function totalHtml(t){
    if(!t.rTypes) return '<span>총 ' + t.types + '종</span><b>수량 ' + t.qty + '</b>';
    return '<span>발주 ' + t.nTypes + '종 · 반품 ' + t.rTypes + '종</span><b>수량 ' + t.qty + '</b>';
  }
  /* 요약 화면에서 수량을 고칠 때 표 전체를 다시 그리지 않고 숫자만 갱신 */
  function refreshSummaryTotals(){
    var t = totals();
    var st = $('#sum-total');
    if(st) st.innerHTML = totalHtml(t);
    var cp = $('#copy-preview');
    if(cp) cp.textContent = buildOrderText();
  }

  /* ---------------- CSV ---------------- */
  function csvCell(v){
    var s = String(v == null ? '' : v);
    if(/[",\n\r]/.test(s)) s = '"' + s.replace(/"/g,'""') + '"';
    return s;
  }
  function buildCSV(){
    var t = totals();
    var name = storeName() || '거래처미선택';
    var head = ['거래처','납품일','담당자','품명','규격','바코드','수량','단위','구분','비고'];
    var rows = [head.map(csvCell).join(',')];
    t.lines.forEach(function(l){
      rows.push([
        csvCell(name), csvCell(G.date), csvCell(CUR ? (CUR.name || CUR.id) + '(' + CUR.id + ')' : ''),
        csvCell(l.name), csvCell(l.spec), csvCell(l.barcode),
        csvCell(l.qty), csvCell(l.unit), csvCell(l.ret ? '반품' : '발주'), csvCell(l.photo ? '사진 발주' : '')
      ].join(','));
    });
    return rows.join('\r\n') + '\r\n';
  }
  function safeName(s){
    return String(s || '').replace(/[\\\/:*?"<>|\r\n\t]/g, '').replace(/\s+/g,'').slice(0,40) || '거래처';
  }
  function downloadCSV(){
    var t = totals();
    if(!t.types){ toast('담은 품목이 없습니다', true); return; }
    var nm = '발주서_' + safeName(storeName() || '거래처') + '_' + (G.date || todayISO()) + '.csv';
    var csv = '\uFEFF' + buildCSV();
    try{
      var blob = new Blob([csv], {type:'text/csv;charset=utf-8'});
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = url; a.download = nm; a.style.display = 'none';
      document.body.appendChild(a); a.click();
      setTimeout(function(){ URL.revokeObjectURL(url); if(a.parentNode) a.parentNode.removeChild(a); }, 1500);
      toast('엑셀 파일로 저장했습니다');
    }catch(e){ toast('저장에 실패했습니다', true); }
  }

  /* ---------------- clipboard / share ---------------- */
  function copyText(text){
    return new Promise(function(resolve, reject){
      function fallback(){
        try{
          var ta = document.createElement('textarea');
          ta.value = text;
          ta.setAttribute('readonly','');
          ta.style.position = 'fixed'; ta.style.top = '-1000px'; ta.style.opacity = '0';
          document.body.appendChild(ta);
          ta.select(); ta.setSelectionRange(0, text.length);
          var ok = document.execCommand('copy');
          document.body.removeChild(ta);
          ok ? resolve(true) : reject(new Error('copy failed'));
        }catch(e){ reject(e); }
      }
      if(navigator.clipboard && navigator.clipboard.writeText){
        navigator.clipboard.writeText(text).then(function(){ resolve(true); }, fallback);
      } else { fallback(); }
    });
  }
  function doCopy(){
    var t = totals();
    if(!t.types){ toast('담은 품목이 없습니다', true); return; }
    copyText(buildOrderText()).then(function(){
      toast('발주 내용을 복사했습니다 · 카톡에 붙여넣기');
    }, function(){
      try{
        var ta = document.createElement('textarea');
        ta.value = buildOrderText(); document.body.appendChild(ta); ta.select();
        document.execCommand('copy'); document.body.removeChild(ta);
        toast('발주 내용을 복사했습니다');
      }catch(e){ toast('복사가 안 되면 미리보기를 길게 눌러 복사하세요', true); }
    });
  }
  function doShare(){
    var t = totals();
    if(!t.types){ toast('담은 품목이 없습니다', true); return; }
    var text = buildOrderText();
    if(navigator.share){
      navigator.share({ title:'경덕농수산 발주서', text: text }).catch(function(){ /* user cancelled */ });
    } else {
      copyText(text).then(function(){ toast('공유가 없어 복사했습니다 · 카톡에 붙여넣기'); },
                          function(){ toast('공유를 지원하지 않는 브라우저입니다', true); });
    }
  }

  /* ---------------- save order ---------------- */
  function saveOrder(){
    var t = totals();
    if(!t.types){ toast('담은 품목이 없습니다', true); return; }
    if(!storeName()){ toast('거래처를 먼저 선택해 주세요', true); return; }

    var entry = {
      id: uid('ord'),
      storeId: G.storeId || '',
      store: storeName(),
      date: G.date || todayISO(),
      createdAt: Date.now(),
      by: CUR ? CUR.id : '',
      byName: CUR ? (CUR.name || CUR.id) : '',
      types: t.types,
      totalQty: t.qty,
      retTypes: t.rTypes,
      retQty: t.rQty,
      photoCount: t.photos,
      lines: t.lines.map(function(l){
        return { itemId:l.itemId || '', name:l.name, spec:l.spec || '', barcode:l.barcode || '', qty:l.qty, unit:l.unit, photo: !!l.photo, ret: !!l.ret };
      })
    };
    G.history.unshift(entry);
    if(G.history.length > 60) G.history = G.history.slice(0, 60);
    saveHistory();

    resetCart({});
    G.photos = [];
    G.onlyOrdered = false;
    G.rmode = false;
    renderPills();
    renderCatalog();
    renderPhotos();
    renderBar();
    closeSheet('sheet-summary');
    renderHistory();
    renderLastRow();
    toast('발주를 저장했습니다 · ' + entry.store + (entry.retTypes ? ' (반품 ' + entry.retTypes + '종 포함)' : ''));
  }

  /* ---------------- history ---------------- */
  function renderHistory(){
    var box = $('#hist-list');
    $('#hist-sub').textContent = G.history.length
      ? '총 ' + G.history.length + '건 · 다시 발주를 누르면 품목이 그대로 담깁니다.'
      : '저장한 발주서가 아직 없습니다.';
    if(!G.history.length){
      box.innerHTML = '<div class="empty">아직 저장한 발주서가 없습니다.<br>발주서 보기 → 발주 저장을 누르면 여기에 쌓입니다.</div>';
      return;
    }
    box.innerHTML = G.history.map(function(h){
      var names = h.lines.slice(0, 3).map(function(l){ return (l.ret ? '[반품] ' : '') + l.name + ' ' + l.qty + l.unit; }).join(', ');
      if(h.lines.length > 3) names += ' 외 ' + (h.lines.length - 3) + '종';
      var rt = h.retTypes || 0;
      return '<div class="hcard" data-hid="' + esc(h.id) + '">' +
        '<div class="t"><b>' + esc(h.store) + '</b><span>' + esc(fmtDate(h.date)) + '</span></div>' +
        '<div class="ln">' + esc(names) + '</div>' +
        '<div class="sum">' + (h.byName ? esc(h.byName) + ' · ' : '') + h.types + '종 · 수량 ' + h.totalQty +
          (rt ? ' · <span class="retb">반품 ' + rt + '종</span>' : '') + (h.photoCount ? ' · 사진 ' + h.photoCount + '장' : '') + '</div>' +
        '<div class="acts">' +
          '<button class="btn soft" type="button" data-hload="' + esc(h.id) + '">다시 발주</button>' +
          '<button class="btn danger" type="button" data-hdel="' + esc(h.id) + '">삭제</button>' +
        '</div>' +
      '</div>';
    }).join('');
  }
  function loadOrder(hid){
    var h = null;
    for(var i=0;i<G.history.length;i++){ if(G.history[i].id === hid){ h = G.history[i]; break; } }
    if(!h) return;
    // store: match by id first, then by name, else add it
    var target = null;
    if(h.storeId){ for(var j0=0;j0<G.stores.length;j0++){ if(G.stores[j0].id === h.storeId){ target = G.stores[j0]; break; } } }
    for(var j=0; !target && j<G.stores.length;j++){ if(G.stores[j].name === h.store){ target = G.stores[j]; break; } }
    if(!target){
      target = { id: uid('st'), name: h.store, memo: '' };
      G.stores.push(target);
      G.itemsMap[target.id] = [];
      saveItems(); saveStores(); renderStoreSelect();
    }
    if(G.storeId !== target.id){
      if(G.storeId) G.carts[G.storeId] = G.cart;
      G.storeId = target.id;
      LS.setRaw(KEY.store, G.storeId);
    }
    syncItems();
    resetCart({});
    renderStoreSelect();
    G.photos = [];
    var seqN = 0;      // 저장한 발주서에 있던 차례를 그대로 다시 매긴다
    h.lines.forEach(function(l){
      var hit = (l.itemId && itemById(l.itemId)) || null;
      if(!hit && l.barcode) hit = findByBarcode(l.barcode);
      if(!hit && l.name) hit = findByNameSpec(l.name, l.spec);
      seqN++;
      if(hit){
        var hk = l.ret ? retKey(hit.id) : hit.id;
        G.cart[hk] = { qty: l.qty, unit: l.unit, seq: seqN };
        if(l.ret) G.cart[hk].ret = 1;
      } else {
        G.photos.push({ id: uid('ph'), dataUrl:'', name: l.name, spec: l.spec || '', qty: l.qty, unit: l.unit, seq: seqN, ret: !!l.ret });
      }
    });
    if(seqN > SEQ.n) SEQ.n = seqN;
    resetCart(G.cart);
    G.date = todayISO();
    $('#date-input').value = G.date;
    renderCatalog(); renderPhotos(); renderBar(); renderLastRow();
    closeSheet('modal-history');
    toast(h.store + ' 발주를 불러왔습니다');
  }
  function deleteHistory(hid){
    G.history = G.history.filter(function(h){ return h.id !== hid; });
    saveHistory(); renderHistory(); renderBar(); renderCatalog(); renderLastRow();
    toast('내역에서 지웠습니다');
  }

  /* ---------------- items management ---------------- */
  /* 초성 검색 — 품목 관리 창에서 품명·규격·바코드·원산지·카테고리까지 찾는다 */
  var ITEM_CHO = ['ㄱ','ㄲ','ㄴ','ㄷ','ㄸ','ㄹ','ㅁ','ㅂ','ㅃ','ㅅ','ㅆ','ㅇ','ㅈ','ㅉ','ㅊ','ㅋ','ㅌ','ㅍ','ㅎ'];
  function itemNormSearch(s){ return String(s == null ? '' : s).replace(/\s+/g, '').toLowerCase(); }
  function itemChosung(str){
    var out = '';
    for(var i = 0; i < str.length; i++){
      var c = str.charCodeAt(i);
      if(c >= 0xAC00 && c <= 0xD7A3) out += ITEM_CHO[Math.floor((c - 0xAC00) / 588)];
      else out += str.charAt(i);
    }
    return out;
  }
  function itemMatchQuery(it, q){
    var n = itemNormSearch(q);
    if(!n) return true;
    var vals = [it.name, it.spec, it.barcode, it.origin, it.cat, it.expiry];
    for(var i = 0; i < vals.length; i++){
      var v = String(vals[i] == null ? '' : vals[i]);
      if(!v) continue;
      if(itemNormSearch(v).indexOf(n) >= 0) return true;
      if(itemNormSearch(itemChosung(v)).indexOf(n) >= 0) return true;
    }
    return false;
  }
  function resetItemSearch(){
    G.itemSearch = '';
    var inp = $('#item-search'); if(inp) inp.value = '';
    var clr = $('#item-search-clear'); if(clr) clr.classList.remove('on');
  }
  function renderItemRows(){
    var box = $('#item-rows');
    var cnt = $('#item-search-count');
    var nm = storeName();
    var total = G.items.length;
    var q = String(G.itemSearch || '').trim();
    var list = q ? G.items.filter(function(it){ return itemMatchQuery(it, q); }) : G.items;
    if(cnt) cnt.textContent = q ? ('검색 결과 ' + list.length + '개 / 전체 ' + total + '개') : ('전체 ' + total + '개');
    if(!nm){
      box.innerHTML = '<p class="note" style="margin:0">거래처를 먼저 선택해 주세요.</p>';
      return;
    }
    if(!total){
      box.innerHTML = '<div class="empty">' + esc(nm) + '에는 아직 품목이 없습니다.<br>아래에서 새 품목을 넣거나, 다른 거래처 품목을 복사해 오세요.</div>';
      return;
    }
    if(!list.length){
      box.innerHTML = '<div class="empty">‘' + esc(q) + '’에 맞는 품목이 없습니다.<br>다른 검색어로 찾거나 아래에서 새 품목을 추가하세요.</div>';
      return;
    }
    box.innerHTML = list.map(function(it){
      var bits = [];
      if(it.spec) bits.push(esc(it.spec));
      if(it.cat) bits.push(esc(it.cat));
      if(it.origin) bits.push(esc(it.origin));
      if(it.expiry) bits.push('~' + esc(it.expiry));
      if(it.promo) bits.push('행사');
      bits.push(esc(it.unit));
      if(it.barcode) bits.push('<span style="font-variant-numeric:tabular-nums">' + esc(it.barcode) + '</span>');
      return '<div class="itemrow">' +
        '<div class="r1">' +
          '<div class="nm">' + esc(it.name) + '</div>' +
          (it.promo ? '<span class="tag" style="margin:0">행사</span>' : '') +
          (it.sample ? '<span class="tag g" style="margin:0">예시</span>' : '') +
          '<div class="acts" style="margin-left:auto">' +
            '<button class="mini" type="button" data-iedit="' + esc(it.id) + '" aria-label="' + esc(it.name) + ' 수정"><svg class="ic"><use href="#i-edit"/></svg></button>' +
            '<button class="mini dgr" type="button" data-idel="' + esc(it.id) + '" aria-label="' + esc(it.name) + ' 삭제"><svg class="ic"><use href="#i-trash"/></svg></button>' +
          '</div>' +
        '</div>' +
        '<div class="mt">' + bits.join('<span>·</span>') + '</div>' +
      '</div>';
    }).join('');
  }
  function resetItemForm(){
    G.editingItemId = null;
    $('#fi-name').value = ''; $('#fi-spec').value = ''; $('#fi-barcode').value = '';
    $('#fi-cat').value = '기타'; $('#fi-unit').value = '봉';
    if($('#fi-origin')) $('#fi-origin').value = '';
    if($('#fi-expiry')) $('#fi-expiry').value = '';
    $('#item-form-title').textContent = '새 품목 추가';
    $('#item-save-label').textContent = '품목 추가';
    $('#btn-item-cancel').style.display = 'none';
  }
  function editItem(id){
    var it = itemById(id);
    if(!it) return;
    G.editingItemId = id;
    $('#fi-name').value = it.name || '';
    $('#fi-spec').value = it.spec || '';
    $('#fi-barcode').value = it.barcode || '';
    $('#fi-cat').value = it.cat || '기타';
    $('#fi-unit').value = it.unit || '봉';
    if($('#fi-origin')) $('#fi-origin').value = it.origin || '';
    if($('#fi-expiry')) $('#fi-expiry').value = it.expiry || '';
    $('#item-form-title').textContent = '품목 수정';
    $('#item-save-label').textContent = '수정 저장';
    $('#btn-item-cancel').style.display = 'inline-block';
    var raw = $('#fi-name');
    if(raw && raw.scrollIntoView) raw.scrollIntoView({ block:'center', behavior:'smooth' });
  }
  function saveItemForm(nextScan){
    if(!G.storeId){ toast('거래처를 먼저 선택해 주세요', true); return; }
    var name = $('#fi-name').value.trim();
    if(!name){ toast('품명을 입력해 주세요', true); $('#fi-name').focus(); return; }
    var data = {
      name: name,
      spec: $('#fi-spec').value.trim(),
      barcode: $('#fi-barcode').value.trim(),
      cat: $('#fi-cat').value,
      unit: $('#fi-unit').value,
      origin: $('#fi-origin') ? $('#fi-origin').value.trim() : '',
      expiry: $('#fi-expiry') ? ($('#fi-expiry').value || '') : ''
    };
    // 같은 바코드를 여러 품목이 함께 써도 된다 — 가격이 내장된 2… 바코드는 여러 상품이 같은 번호를 쓴다.
    // 저장을 막지 않고, 몇 개가 같이 쓰는지만 알려 준다(스캔할 때 후보에서 1탭으로 고름).
    var dupBc = 0;
    if(data.barcode){
      for(var d=0;d<G.items.length;d++){
        var ex = G.items[d];
        if(ex.id !== G.editingItemId && String(ex.barcode || '') === data.barcode) dupBc++;
      }
    }
    if(G.editingItemId){
      var it = itemById(G.editingItemId);
      if(it){
        it.name = data.name; it.spec = data.spec; it.barcode = data.barcode;
        it.cat = data.cat; it.unit = data.unit;
        it.origin = data.origin; it.expiry = data.expiry;
        if(G.cart[it.id]) G.cart[it.id].unit = G.cart[it.id].unit || data.unit;
        if(G.cart[retKey(it.id)]) G.cart[retKey(it.id)].unit = G.cart[retKey(it.id)].unit || data.unit;
      }
      toast('품목을 고쳤습니다' + (dupBc ? ' · 같은 바코드 품목 ' + dupBc + '개(스캔할 때 후보에서 고름)' : ''));
    } else {
      data.id = uid('it'); data.sample = false;
      G.items.push(data);
      toast('품목을 추가했습니다' + (dupBc ? ' · 같은 바코드 품목 ' + dupBc + '개와 함께 후보에서 고름' : '') +
            (nextScan ? ' · 다음 바코드를 스캔하세요' : ''));
    }
    saveItems(); resetItemForm(); renderItemRows(); renderCatalog(); renderBar();
    if(nextScan){
      if(G.tab !== 'catalog'){ /* 목록은 뒤에서 그대로 */ }
      setTimeout(function(){ if(!bcEl('modal-barcode').classList.contains('open')) bcOpen('item'); }, 150);
    }
  }
  function deleteItem(id){
    for(var i=G.items.length-1;i>=0;i--){ if(G.items[i].id === id) G.items.splice(i,1); }
    delete G.cart[id];
    delete G.cart[retKey(id)];
    saveItems(); renderItemRows(); renderCatalog(); renderBar();
    toast('품목을 지웠습니다');
  }

  /* ---------------- per-store: switch / copy ---------------- */
  function applyStore(id){
    id = id || null;
    if(G.storeId !== id){
      if(G.storeId) G.carts[G.storeId] = G.cart;
      G.storeId = id;
      LS.setRaw(KEY.store, id || '');
      G.cart = (id && G.carts[id]) ? G.carts[id] : {};
    }
    syncItems();
    G.onlyOrdered = false;   // 거래처를 바꾸면 전체 품목부터 보여 준다
    resetItemSearch();       // 거래처가 바뀌면 품목 관리 검색어도 비운다
    if(G.rmode) setRetMode(false, true);   // 다른 거래처에 반품이 섞이지 않게 발주 모드로
    renderStoreSelect();
    renderPills();
    renderCatalog();
    renderLastRow();
    renderItemRows();
    renderItemsHeader();
    renderCopySelect();
    renderBar();
  }
  function renderItemsHeader(){
    var t = $('#items-title'), line = $('#items-store-line');
    var nm = storeName();
    if(t) t.textContent = nm ? (nm + ' 품목 관리') : '품목 관리';
    if(line) line.textContent = nm
      ? nm + '에서 쓰는 품목만 보입니다. 품명·규격·바코드를 고치거나 새로 넣으세요.'
      : '거래처를 먼저 선택해 주세요.';
  }
  function renderCopySelect(){
    var sel = $('#copy-store'), btn = $('#btn-copy-items');
    if(!sel) return;
    var others = G.stores.filter(function(s){ return s.id !== G.storeId; });
    sel.innerHTML = others.length
      ? others.map(function(s){ return '<option value="' + esc(s.id) + '">' + esc(s.name) + '</option>'; }).join('')
      : '<option value="">복사할 거래처 없음</option>';
    var off = !others.length || !G.storeId;
    sel.disabled = off;
    if(btn) btn.disabled = off;
  }
  function copyFromStore(srcId){
    if(!G.storeId){ toast('거래처를 먼저 선택해 주세요', true); return; }
    if(!srcId){ toast('복사할 거래처를 고르세요', true); return; }
    var src = itemsOf(srcId), dst = G.items;
    if(!src.length){ toast(storeNameById(srcId) + '에는 품목이 없습니다', true); return; }
    var added = 0, skipped = 0;
    src.forEach(function(it){
      var dup = false;
      for(var i=0;i<dst.length;i++){
        var d = dst[i];
        // 바코드가 같아도 다른 품목일 수 있으므로(가격 내장 2… 바코드) 품명·규격으로만 견준다
        if(d.name === it.name && (d.spec || '') === (it.spec || '')){ dup = true; break; }
      }
      if(dup){ skipped++; return; }
      dst.push({
        id: uid('it'), name: it.name, spec: it.spec || '', barcode: it.barcode || '',
        cat: it.cat || '기타', unit: it.unit || '봉', sample: !!it.sample,
        origin: it.origin || '', expiry: it.expiry || ''
      });
      added++;
    });
    saveItems(); renderItemRows(); renderCatalog(); renderBar();
    toast(storeNameById(srcId) + ' 품목 ' + added + '개 복사' + (skipped ? ' · 중복 ' + skipped + '개 건너뜀' : ''));
  }

  /* ---------------- bulk upload (CSV / Excel paste) ---------------- */
  var BULK_HEAD = ['품명','규격','바코드','카테고리','기본단위'];
  var BULK_CATS = ['건어물','견과류','해조류','과자·간식','기타'];
  function csvLine(line){
    var out = [], cur = '', q = false;
    for(var i=0;i<line.length;i++){
      var ch = line.charAt(i);
      if(q){
        if(ch === '"'){
          if(line.charAt(i+1) === '"'){ cur += '"'; i++; }
          else q = false;
        } else cur += ch;
      } else if(ch === '"'){ q = true; }
      else if(ch === ','){ out.push(cur); cur = ''; }
      else cur += ch;
    }
    out.push(cur);
    return out;
  }
  function bulkRows(text){
    var lines = String(text || '').replace(/\r\n?/g, '\n').replace(/^\uFEFF/, '').split('\n');
    var rows = [];
    for(var i=0;i<lines.length;i++){
      var ln = lines[i];
      if(!ln || !ln.trim()) continue;
      var cells = ln.indexOf('\t') !== -1 ? ln.split('\t') : csvLine(ln);
      cells = cells.map(function(c){ return String(c == null ? '' : c).trim(); });
      if(cells.join('') === '') continue;
      rows.push(cells);
    }
    if(rows.length){
      var f = rows[0].map(function(c){ return c.replace(/\s+/g, ''); });
      var head = (f[0] === '품명' || f[0] === '품목명' || f[0] === '상품명' || /^name$/i.test(f[0])) &&
        (f.indexOf('바코드') !== -1 || f.indexOf('규격') !== -1 || f.indexOf('기본단위') !== -1 || f.indexOf('단위') !== -1);
      if(head) rows.shift();
    }
    return rows;
  }
  function bulkApply(text){
    if(!G.storeId){ toast('거래처를 먼저 선택해 주세요', true); return 0; }
    var rows = bulkRows(text);
    if(!rows.length){ toast('넣을 품목이 없습니다 · 붙여넣은 내용을 확인하세요', true); return 0; }
    var added = 0, updated = 0, skipped = 0;
    /* 같은 바코드를 여러 줄이 함께 쓰는지(2… 가격 내장 바코드) 세어 안내에 넣는다 */
    var bcRows = {}, shared = 0;
    rows.forEach(function(c){
      var bc = (c[2] || '').replace(/\s+/g, '');
      if(bc) bcRows[bc] = (bcRows[bc] || 0) + 1;
    });
    for(var bk in bcRows){ if(bcRows[bk] > 1) shared++; }
    rows.forEach(function(c){
      var name = (c[0] || '').trim();
      if(!name){ skipped++; return; }
      var spec = (c[1] || '').trim();
      var barcode = (c[2] || '').replace(/\s+/g, '');
      var cat = (c[3] || '').trim();
      var unit = (c[4] || '').trim();
      if(BULK_CATS.indexOf(cat) === -1) cat = '기타';
      if(UNITS.indexOf(unit) === -1) unit = '봉';
      // 같은 바코드는 여러 품목이 함께 쓸 수 있다(2… 가격 내장 바코드).
      // 그래서 품명까지 같은 줄만 '수정'으로 보고, 바코드만 같고 품명이 다르면 새 품목으로 넣는다.
      var target = null;
      if(barcode){
        for(var i=0;i<G.items.length;i++){
          var ex = G.items[i];
          if(String(ex.barcode || '') === barcode && String(ex.name || '') === name){ target = ex; break; }
        }
      }
      if(target){
        target.name = name; target.spec = spec; target.barcode = barcode; target.cat = cat; target.unit = unit;
        updated++;
      } else {
        G.items.push({ id: uid('it'), name: name, spec: spec, barcode: barcode, cat: cat, unit: unit, sample: false, origin: '', expiry: '' });
        added++;
      }
    });
    saveItems(); renderItemRows(); renderCatalog(); renderBar();
    var msg = (added + updated)
      ? ('품목 ' + added + '개 추가' + (updated ? ' · ' + updated + '개 수정' : '') +
         (shared ? ' · 같은 바코드 ' + shared + '종 허용' : '') + (skipped ? ' · ' + skipped + '행 건너뜀' : ''))
      : '추가한 품목이 없습니다';
    toast(msg, !(added + updated));
    return added + updated;
  }
  function bulkFile(file){
    if(!file) return;
    var r = new FileReader();
    r.onerror = function(){ toast('파일을 읽지 못했습니다', true); };
    r.onload = function(){
      var txt = '';
      try{
        var buf = r.result;
        try{ txt = new TextDecoder('utf-8', { fatal:true }).decode(buf); }
        catch(e1){ txt = new TextDecoder('euc-kr').decode(buf); }
      }catch(e2){
        try{ txt = String(r.result || ''); }catch(e3){ txt = ''; }
      }
      var n = bulkApply(txt);
      if(n){ $('#bulk-text').value = ''; toast('CSV에서 품목 ' + n + '개를 넣었습니다'); }
    };
    r.readAsArrayBuffer(file);
  }
  function downloadText(name, text, mime){
    try{
      var blob = new Blob([text], { type: mime || 'text/plain;charset=utf-8' });
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = url; a.download = name; a.style.display = 'none';
      document.body.appendChild(a); a.click();
      setTimeout(function(){ URL.revokeObjectURL(url); if(a.parentNode) a.parentNode.removeChild(a); }, 1500);
      return true;
    }catch(e){ return false; }
  }
  function downloadBulkTemplate(){
    var rows = [
      BULK_HEAD.join(','),
      '예시품목A,100g,1234567890123,건어물,봉',
      '예시품목B,400g,1234567890124,견과류,봉',
      '예시품목C,500g,,건어물,봉'
    ];
    var ok = downloadText('품목양식_샘플.csv', '\uFEFF' + rows.join('\r\n') + '\r\n', 'text/csv;charset=utf-8');
    toast(ok ? '품목양식_샘플.csv 를 내려받았습니다' : '양식을 만들지 못했습니다', !ok);
  }

  /* ---------------- photo handling ---------------- */
  function compress(file, maxSide){
    return new Promise(function(resolve, reject){
      var reader = new FileReader();
      reader.onerror = function(){ reject(new Error('read failed')); };
      reader.onload = function(){
        var img = new Image();
        img.onerror = function(){ reject(new Error('image failed')); };
        img.onload = function(){
          try{
            var w = img.width, h = img.height;
            var scale = Math.min(1, maxSide / Math.max(w, h));
            var cw = Math.max(1, Math.round(w * scale)), ch = Math.max(1, Math.round(h * scale));
            var cv = document.createElement('canvas');
            cv.width = cw; cv.height = ch;
            var ctx = cv.getContext('2d');
            ctx.fillStyle = '#fff'; ctx.fillRect(0,0,cw,ch);
            ctx.drawImage(img, 0, 0, cw, ch);
            resolve(cv.toDataURL('image/jpeg', 0.72));
          }catch(e){ reject(e); }
        };
        img.src = reader.result;
      };
      reader.readAsDataURL(file);
    });
  }
  function addFiles(files, opts){
    opts = opts || {};
    var arr = Array.prototype.slice.call(files || []).filter(function(f){
      return f && /^image\//.test(f.type || '');
    });
    if(!arr.length){ toast('사진 파일이 아닙니다', true); return Promise.resolve([]); }
    /* 찍은(고른) 순서대로 자리를 먼저 잡아 두고 사진만 채운다 — 여러 장을 한 번에 담아도 순서가 엉키지 않는다 */
    var slots = arr.map(function(){
      var p = { id: uid('ph'), dataUrl: '', name: '', spec: '', barcode: '', price: 0, qty: 1, unit: '봉', seq: nextSeq(), ret: !!G.rmode };
      G.photos.push(p);
      return p;
    });
    var done = 0, okSlots = [];
    var jobs = arr.map(function(f, idx){
      var slot = slots[idx];
      return compress(f, 1200).then(function(dataUrl){
        slot.dataUrl = dataUrl;
      }, function(){
        toast('사진을 읽지 못했습니다: ' + (f.name || ''), true);
        var at = G.photos.indexOf(slot);
        if(at >= 0) G.photos.splice(at, 1);
      }).then(function(){
        done++;
        if(slot.dataUrl) okSlots.push(slot);
        if(done === arr.length){
          renderPhotos();
          if(!opts.quiet) toast(arr.length + '장을 담았습니다');
        }
      });
    });
    return Promise.all(jobs).then(function(){
      /* 카메라로 찍은 사진은 AI가 바로 읽는다(설정에서 끌 수 있다) */
      if(opts.fromCamera && okSlots.length) autoReadQueue(okSlots);
      return okSlots;
    });
  }

  /* Gemini 키 — AQ.…(새 형식) 과 AIza…(예전 형식) 둘 다 받는다.
     붙여넣을 때 딸려 오는 따옴표·공백·Bearer·key= 는 걷어낸다. */
  function normGemKey(v){
    var s = String(v == null ? '' : v).trim();
    s = s.replace(/^["'`]+|["'`]+$/g, '');
    s = s.replace(/^(bearer|key\s*=)\s*/i, '');
    s = s.replace(/^["'`]+|["'`]+$/g, '');
    s = s.replace(/[\s\u200b-\u200d\ufeff]/g, '');
    return s;
  }
  function looksLikeGemKey(k){ return /^[A-Za-z0-9_.\-]{20,300}$/.test(normGemKey(k)); }
  function maskGemKey(k){
    k = normGemKey(k);
    if(!k) return '';
    var head = /^AQ\./i.test(k) ? 7 : 6;
    if(k.length <= head + 4) return k.slice(0, 2) + '…';
    return k.slice(0, head) + '…' + k.slice(-4);
  }
  /* 화면에 보여 줄 키 — 이 기기에 저장된 값이 먼저(로그인 전 화면에서도 저장 상태가 보이게) */
  function storedGemKey(){
    var k = G.settings.geminiKey || '';
    try{ var s = LS.get(KEY.settings, null); if(s && s.geminiKey) k = s.geminiKey; }catch(e){}
    return normGemKey(k);
  }
  function renderKeyState(){
    var el = $('#set-key-state'); if(!el) return;
    var k = storedGemKey();
    el.textContent = k ? ('저장됨: ' + maskGemKey(k) + ' · 이 브라우저에만 저장됩니다')
      : '저장된 키 없음 — 없이도 사진 발주·수동 입력은 그대로 됩니다';
  }

  /* ============================================================
     사진 → AI 읽기 (Gemini) — 찍은 라벨·가격표에서 품명·규격·바코드·가격
     ============================================================ */
  var GEM_MODELS = ['gemini-2.5-flash', 'gemini-2.0-flash', 'gemini-1.5-flash'];

  function gemPrompt(){
    return '이 사진은 건어물·견과류 도매상품의 포장 라벨이거나 매대 가격표다. 사진에서 상품 정보를 읽어 JSON만 출력해라. ' +
      '형식: {"name":"품명","spec":"규격(예: 400g, 1kg)","barcode":"숫자만","price":"가격 숫자만"}. ' +
      '바코드는 8자리 이상 이어진 숫자다(2로 시작하는 긴 숫자도 바코드다). ' +
      '읽을 수 없는 값은 빈 문자열로 두고, 설명이나 다른 말은 쓰지 마라.';
  }
  function parseGemJson(txt){
    var t = String(txt == null ? '' : txt).trim();
    t = t.replace(/^```[a-zA-Z]*\s*/, '').replace(/```\s*$/, '').trim();
    try{ return JSON.parse(t); }catch(e){}
    var m = t.match(/\{[\s\S]*\}/);
    if(m){ try{ return JSON.parse(m[0]); }catch(e2){} }
    return null;
  }
  function gemErrorText(err){
    var m = (err && err.message) ? String(err.message) : '오류';
    if(/API key|API_KEY|401|403|ACCESS_TOKEN|UNAUTHENTICATED|PERMISSION_DENIED/i.test(m)) return '키가 올바르지 않습니다(AQ.… · AIza… 모두 됩니다)';
    if(/quota|rate|429|RESOURCE_EXHAUSTED/i.test(m)) return '무료 사용량 한도 초과 · 잠시 뒤 다시';
    if(/Failed to fetch|NetworkError|Load failed/i.test(m)) return '네트워크 차단(Chrome 앱으로 열어 주세요)';
    if(/응답 없음|해석 실패/.test(m)) return '사진에서 글자를 찾지 못했습니다';
    return m.slice(0, 60);
  }
  /* 라벨 사진 한 장 → {name, spec, barcode, price}. 키는 x-goog-api-key 머리글로 보낸다
     (AQ.… 새 키의 공식 방식이고 AIza… 키도 그대로 된다). 머리글이 브라우저·웹뷰에서
     막히면(CORS) ?key= 주소 방식으로 한 번 더 시도한다. */
  function gemReadPhoto(dataUrl){
    var key = normGemKey(G.settings.geminiKey || '');
    if(!key) return Promise.reject(new Error('API key 없음'));
    var base = String(dataUrl || '').split(',')[1] || '';
    if(!base) return Promise.reject(new Error('사진 없음'));
    var mime = (String(dataUrl).match(/^data:([^;]+);/) || [,'image/jpeg'])[1];
    var body = {
      contents: [{ parts: [ { text: gemPrompt() }, { inlineData: { mimeType: mime, data: base } } ] }],
      generationConfig: { temperature: 0.1, responseMimeType: 'application/json' }
    };
    function send(model, viaHeader){
      var u = 'https://generativelanguage.googleapis.com/v1beta/models/' + model + ':generateContent';
      var opt = { method:'POST', headers:{ 'Content-Type':'application/json' }, body: JSON.stringify(body) };
      if(viaHeader) opt.headers['x-goog-api-key'] = key;
      else u += '?key=' + encodeURIComponent(key);
      return fetch(u, opt);
    }
    function tryModel(idx, lastErr){
      if(idx >= GEM_MODELS.length) return Promise.reject(lastErr || new Error('호출 실패'));
      return send(GEM_MODELS[idx], true).catch(function(){ return send(GEM_MODELS[idx], false); })
        .then(function(res){
          return res.json().catch(function(){ return {}; }).then(function(j){
            if(!res.ok){
              var msg = (j && j.error && j.error.message) ? j.error.message : ('HTTP ' + res.status);
              var err = new Error(msg);
              if(res.status === 404 || res.status === 400 || res.status === 429) return tryModel(idx + 1, err);
              throw err;
            }
            return j;
          });
        }, function(netErr){
          return tryModel(idx + 1, netErr);
        });
    }
    return tryModel(0, null).then(function(j){
      var txt = '';
      try{ txt = j.candidates[0].content.parts[0].text || ''; }
      catch(e){ throw new Error('응답 없음'); }
      var obj = parseGemJson(txt);
      if(!obj) throw new Error('해석 실패');
      return obj;
    });
  }

  /* 읽은 값을 사진 카드에 채운다 — 품명·규격·바코드·가격 */
  function applyLabel(p, obj){
    if(!p || !obj) return false;
    var got = false;
    if(obj.name){ p.name = String(obj.name).trim().slice(0, 80); got = true; }
    if(obj.spec){ p.spec = String(obj.spec).trim().slice(0, 40); got = true; }
    var bc = bcDigits(obj.barcode || '');
    if(bc.length >= 8){ p.barcode = bc; got = true; }
    var pr = bcDigits(obj.price || '');
    if(pr) p.price = parseInt(pr, 10) || 0;
    p.aiAt = Date.now();
    return got;
  }
  function labelLine(p){
    var out = [];
    if(p.name) out.push(p.name);
    if(p.spec) out.push(p.spec);
    if(p.price) out.push(Number(p.price).toLocaleString('ko-KR') + '원');
    if(p.barcode) out.push(p.barcode);
    return out.join(' · ');
  }
  /* 사진에서 읽은 바코드가 이 거래처 품목과 같으면, 같은 품목이 두 줄로 나가지 않게
     그 품목의 발주 수량으로 옮겨 담는다. (사진은 첨부 사진으로는 그대로 남는다) */
  function photoMergeItem(p, it){
    if(!p || !it) return 0;
    var key = p.ret ? retKey(it.id) : it.id;
    var prev = G.cart[key];
    /* 이미 이 품목으로 옮겨 담은 사진을 다시 읽은 경우에는 수량을 또 늘리지 않는다 */
    if(!(p.qty > 0) && p.matchId === it.id && prev && prev.qty > 0) return prev.qty;
    var add = Math.max(1, parseInt(p.qty, 10) || 1);
    var qty = ((prev && prev.qty) ? prev.qty : 0) + add;
    G.cart[key] = { qty: qty, unit: (prev && prev.unit) || it.unit || '봉', seq: (prev && prev.seq > 0) ? prev.seq : nextSeq() };
    if(p.ret) G.cart[key].ret = 1;
    p.qty = 0;
    p.matchId = it.id;
    saveCarts();
    return qty;
  }
  /* 이 거래처 품목 중 바코드가 맞는 것 (정확히 하나일 때만) */
  function photoMatchItem(p){
    var bc = bcDigits((p && p.barcode) || '');
    if(!bc) return null;
    var cand = bcCandidates(bc);
    if(cand.exact.length === 1) return cand.exact[0];
    if(!cand.exact.length && cand.group.length === 1) return cand.group[0];
    return null;
  }
  function autoReadOn(){ return G.settings.autoRead !== false; }

  function readLabel(pid){
    var p = photoById(pid);
    if(!p) return;
    var key = normGemKey(G.settings.geminiKey || '');
    if(!key){
      toast('설정 ⚙︎에서 Gemini API 키를 넣으면 사진 글자를 읽습니다');
      openSheet('modal-settings');
      return;
    }
    if(!p.dataUrl){ toast('사진이 없어 읽을 수 없습니다', true); return; }
    if(p.busy) return;
    p.busy = true; renderPhotos();
    gemReadPhoto(p.dataUrl).then(function(obj){
      p.busy = false;
      var got = applyLabel(p, obj);
      var m = got ? photoMatchItem(p) : null;
      var bq = m ? photoMergeItem(p, m) : 0;
      if(!m) p.matchId = '';
      renderPhotos(); renderBar();
      if(!got){ toast('사진에서 품명을 찾지 못했습니다 · 품명 칸에 직접 적어 주세요', true); return; }
      toast('읽었습니다: ' + labelLine(p) + (m ? ' · ' + m.name + ' 품목에 ' + bq + ((G.cart[p.ret ? retKey(m.id) : m.id] || {}).unit || '봉') + ' 담았습니다' : ''));
    }).catch(function(err){
      p.busy = false; renderPhotos();
      toast('AI 읽기 실패 (' + gemErrorText(err) + ') · 직접 적어 주세요', true);
    });
  }
  /* 사진을 찍으면 저절로 읽기 — 키가 있고 설정이 켜져 있을 때만 */
  function autoReadPhoto(p, quiet){
    if(!p || !p.dataUrl || !autoReadOn()) return Promise.resolve(false);
    if(!normGemKey(G.settings.geminiKey || '')) return Promise.resolve(false);
    if(p.busy) return Promise.resolve(false);
    p.busy = true; renderPhotos();
    return gemReadPhoto(p.dataUrl).then(function(obj){
      p.busy = false;
      var got = applyLabel(p, obj);
      var m = got ? photoMatchItem(p) : null;
      var bq = m ? photoMergeItem(p, m) : 0;
      if(!m) p.matchId = '';
      renderPhotos(); renderBar();
      if(!got){
        if(!quiet) toast('사진에서 품명을 못 읽었습니다 · 품명 칸에 직접 적어 주세요', true);
        return false;
      }
      toast(m ? ('읽었습니다: ' + labelLine(p) + ' · ' + m.name + ' 품목에 ' + bq + ((G.cart[p.ret ? retKey(m.id) : m.id] || {}).unit || '봉') + ' 담았습니다')
              : ('읽었습니다: ' + labelLine(p) + ' · 발주에 담았습니다'));
      return true;
    }, function(err){
      p.busy = false; renderPhotos();
      if(!quiet) toast('AI 읽기 실패 (' + gemErrorText(err) + ') · 품명 칸에 직접 적어 주세요', true);
      return false;
    });
  }
  /* 여러 장을 찍었으면 한 장씩 차례로 읽는다(무료 한도 보호) */
  function autoReadQueue(list){
    var arr = (list || []).filter(function(p){ return p && p.dataUrl; });
    var i = 0;
    function step(){
      if(i >= arr.length) return Promise.resolve();
      var p = arr[i++];
      return autoReadPhoto(p).then(step, step);
    }
    return step();
  }

  /* ============================================================
     농협 발주 — 거래처 이름에 ‘농협·하나로’가 있으면 저절로 켜지고,
     2… 바코드를 농협 발주 바코드로 받아 바로 담는다.
     ============================================================ */
  function nhAutoName(nm){ return /(농협|하나로|nh|nonghyup)/i.test(String(nm || '')); }
  function nhIsOn(){
    if(!G.storeId) return false;
    var m = (G.settings && G.settings.nh && typeof G.settings.nh === 'object') ? G.settings.nh : {};
    if(Object.prototype.hasOwnProperty.call(m, G.storeId)) return !!m[G.storeId];
    return nhAutoName(storeNameById(G.storeId));
  }
  function nhIsManual(){ return !!(G.storeId && G.settings && G.settings.nh && Object.prototype.hasOwnProperty.call(G.settings.nh, G.storeId)); }
  function nhSet(v, silent){
    if(!G.storeId){ toast('거래처를 먼저 선택해 주세요', true); return; }
    if(!G.settings) G.settings = {};
    if(!G.settings.nh || typeof G.settings.nh !== 'object') G.settings.nh = {};
    G.settings.nh[G.storeId] = !!v;
    saveSettings();
    renderNh();
    if(!silent) toast(v ? '농협 발주 켬 · 2… 바코드를 바로 담습니다' : '농협 발주를 껐습니다');
  }
  function renderNh(){
    var on = nhIsOn();
    ['nh-order', 'nh-order-bc'].forEach(function(id){
      var c = document.getElementById(id);
      if(c){ c.checked = on; c.disabled = !G.storeId; }
      var w = document.getElementById(id === 'nh-order' ? 'nh-wrap' : 'nh-wrap-bc');
      if(w) w.classList.toggle('on', on);
    });
    var note = document.getElementById('nh-note');
    if(!note) return;
    var txt = '';
    if(!G.storeId) txt = '거래처를 고르면 농협 발주 여부를 정할 수 있습니다';
    else if(on) txt = (nhAutoName(storeNameById(G.storeId)) && !nhIsManual())
      ? '거래처 이름에 ‘농협’이 있어 자동으로 켰습니다 · 2… 바코드를 바로 담습니다'
      : '2… 바코드를 농협 발주 바코드로 인식합니다';
    note.textContent = txt;
    note.hidden = !txt;
  }

  /* ============================================================
     인앱 카메라 — ‘사진 찍기’에서 갤러리가 아니라 카메라를 바로 연다
     ============================================================ */
  var SHOT = { open:false, stream:null, purpose:'photo', code:'', busy:false };
  function shotEl(id){ return document.getElementById(id); }
  function shotMsg(txt){ var m = shotEl('shot-msg'); if(m) m.textContent = txt || ''; }
  function shotFallback(txt){
    var st = shotEl('shot-stage'); if(st) st.classList.add('off');
    var f = shotEl('shot-fb-txt');
    if(f) f.textContent = txt || '카메라를 쓸 수 없습니다. 아래 ‘앱 카메라로 찍기’를 눌러 주세요.';
    var b = shotEl('btn-shot-take'); if(b){ b.hidden = true; b.style.display = 'none'; }
    var l = shotEl('lbl-shot-file'); if(l){ l.hidden = false; l.style.display = ''; }
    shotMsg('');
  }
  function shotStop(){
    if(SHOT.stream){
      try{ SHOT.stream.getTracks().forEach(function(t){ t.stop(); }); }catch(e){}
    }
    SHOT.stream = null;
    var v = shotEl('shot-video');
    if(v){ try{ v.pause(); }catch(e){} v.srcObject = null; }
  }
  function shotOpen(opts){
    opts = opts || {};
    SHOT.purpose = (opts.purpose === 'nh') ? 'nh' : 'photo';
    SHOT.code = String(opts.code || '').replace(/\s+/g, '');
    SHOT.busy = false;
    var t = shotEl('shot-title'), s = shotEl('shot-sub');
    if(t) t.textContent = SHOT.purpose === 'nh' ? '라벨 찍어 바로 담기' : '사진 찍기';
    if(s) s.textContent = SHOT.purpose === 'nh'
      ? ('바코드 ' + SHOT.code + ' · 상품 라벨이 네모 안에 오게 찍으세요.')
      : '제품 라벨이 네모 안에 오게 맞춰 주세요.';
    var st = shotEl('shot-stage'); if(st) st.classList.remove('off');
    var b = shotEl('btn-shot-take'); if(b){ b.hidden = false; b.style.display = ''; b.disabled = false; }
    var l = shotEl('lbl-shot-file'); if(l){ l.hidden = true; l.style.display = 'none'; }
    shotMsg('카메라를 켜는 중…');
    openSheet('modal-shot');
    SHOT.open = true;
    shotStart();
  }
  function shotStart(){
    shotStop();
    var v = shotEl('shot-video');
    if(!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia){
      shotFallback('이 브라우저는 앱 카메라를 지원하지 않습니다. 아래 ‘앱 카메라로 찍기’를 눌러 주세요.');
      return;
    }
    var req;
    try{
      req = navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: 'environment' }, width: { ideal: 1920 }, height: { ideal: 1080 } },
        audio: false
      });
    }catch(e){ shotFallback(); return; }
    req.then(function(stream){
      SHOT.stream = stream;
      if(v){ v.srcObject = stream; var pr = v.play(); if(pr && pr.catch) pr.catch(function(){}); }
      shotMsg('라벨이 네모 안에 오게 맞추고 ‘촬영’을 누르세요');
    }, function(err){
      var n = (err && err.name) || '';
      var msg = '카메라를 열지 못했습니다. 아래 ‘앱 카메라로 찍기’를 눌러 주세요.';
      if(n === 'NotAllowedError' || n === 'SecurityError') msg = '카메라 권한이 꺼져 있습니다. 주소창의 자물쇠 → 카메라를 허용으로 바꾸거나, 아래 ‘앱 카메라로 찍기’를 눌러 주세요.';
      else if(n === 'NotFoundError' || n === 'OverconstrainedError') msg = '이 기기에서 카메라를 찾지 못했습니다. 아래 ‘앱 카메라로 찍기’를 눌러 주세요.';
      else if(n === 'NotReadableError') msg = '다른 앱이 카메라를 쓰고 있습니다. 그 앱을 닫고 다시 열거나, 아래 ‘앱 카메라로 찍기’를 눌러 주세요.';
      shotFallback(msg);
    });
  }
  function shotTake(){
    if(SHOT.busy) return;
    var v = shotEl('shot-video'), cv = shotEl('shot-canvas');
    if(!SHOT.stream || !v || !cv || !v.videoWidth){
      shotFallback('카메라 화면을 아직 받지 못했습니다. 아래 ‘앱 카메라로 찍기’를 눌러 주세요.');
      return;
    }
    var w = v.videoWidth, h = v.videoHeight;
    var sc = Math.min(1, 1400 / Math.max(w, h));
    cv.width = Math.max(1, Math.round(w * sc));
    cv.height = Math.max(1, Math.round(h * sc));
    var ctx = cv.getContext('2d');
    ctx.drawImage(v, 0, 0, cv.width, cv.height);
    SHOT.busy = true;
    var btn = shotEl('btn-shot-take'); if(btn){ btn.disabled = true; }
    shotMsg('사진을 저장하는 중…');
    cv.toBlob(function(blob){
      if(!blob){
        SHOT.busy = false; if(btn){ btn.disabled = false; }
        shotMsg('사진을 만들지 못했습니다 · 다시 찍어 주세요');
        return;
      }
      var file = new File([blob], 'camera-' + Date.now() + '.jpg', { type:'image/jpeg' });
      shotUse(file);
    }, 'image/jpeg', 0.92);
  }
  function shotUse(file){
    var purpose = SHOT.purpose, code = SHOT.code;
    shotStop();
    closeSheet('modal-shot');
    SHOT.open = false;
    if(purpose === 'nh'){
      compress(file, 1200).then(function(dataUrl){
        shotNhApply(dataUrl, code);
      }, function(){
        toast('사진을 읽지 못했습니다 · 다시 찍어 주세요', true);
        setTimeout(function(){ bcOpen('catalog'); }, 260);
      });
      return;
    }
    addFiles([file], { fromCamera:true, quiet:true }).then(function(slots){
      if(!slots || !slots.length) return;
      setTab('photo');
    });
  }
  /* 농협 2… 바코드 + 라벨 사진 → 품목을 만들어 바로 담는다 */
  function nhAddItem(name, spec, barcode, price){
    var bc = bcDigits(barcode || '');
    var it = null;
    for(var i=0;i<G.items.length;i++){
      if(bc && bcMatchBarcode(bc, G.items[i].barcode)){ it = G.items[i]; break; }
    }
    if(it){
      if(!it.spec && spec) it.spec = spec;
    } else {
      it = { id: uid('it'), name: name, spec: spec, barcode: bc, cat:'기타', unit:'봉', sample:false, origin:'', expiry:'' };
      var pr = parseInt(String(price || '').replace(/\D/g, ''), 10);
      if(pr > 0) it.price = pr;
      G.items.push(it);
    }
    saveItems();
    var key = bcCartKey(it);
    var prev = G.cart[key];
    var qty = ((prev && prev.qty) ? prev.qty : 0) + 1;
    var line = { qty: qty, unit: (prev && prev.unit) || it.unit || '봉', seq: (prev && prev.seq > 0) ? prev.seq : nextSeq() };
    if(SCAN.ret) line.ret = 1;
    G.cart[key] = line;
    renderCatalog(); renderItemRows(); renderBar();
    return { item: it, qty: qty, unit: G.cart[key].unit };
  }
  function shotNhApply(dataUrl, code){
    var key = normGemKey(G.settings.geminiKey || '');
    if(!G.storeId){ toast('거래처를 먼저 선택해 주세요', true); return; }
    if(!key){
      toast('설정 ⚙︎에서 Gemini 키를 넣으면 라벨을 읽어 이름까지 채웁니다', true);
      setTimeout(function(){ bcOpen('catalog'); bcNewItem(code); }, 300);
      return;
    }
    toast('라벨을 읽는 중…');
    gemReadPhoto(dataUrl).then(function(obj){
      var nm = (obj && obj.name) ? String(obj.name).trim() : '';
      var sp = (obj && obj.spec) ? String(obj.spec).trim() : '';
      var bc = (nhScanCode(code) || bcDigits((obj && obj.barcode) || ''));
      var price = bcDigits((obj && obj.price) || '');
      if(!nm){
        toast('라벨에서 품명을 못 읽었습니다 · 품명만 직접 넣어 주세요', true);
        setTimeout(function(){ bcOpen('catalog'); bcNewItem(code); }, 300);
        return;
      }
      var r = nhAddItem(nm, sp, bc, price);
      toast((SCAN.ret ? '[반품] ' : '') + '농협 품목 담김: ' + nm + (sp ? ' ' + sp : '') + ' · 현재 ' + r.qty + r.unit);
    }).catch(function(err){
      toast('AI 읽기 실패 (' + gemErrorText(err) + ') · 품명만 직접 넣어 주세요', true);
      setTimeout(function(){ bcOpen('catalog'); bcNewItem(code); }, 300);
    });
  }
  /* 스캔한 2… 바코드를 먼저 살리고, 없으면 라벨에서 읽은 바코드를 쓴다 */
  function nhScanCode(code){ var c = bcDigits(code); return c.charAt(0) === '2' ? c : ''; }

  /* ---------------- barcode scanner ---------------- */
  var BC_FORMATS = ['ean_13','ean_8','upc_a','upc_e','code_128','code_39','qr_code'];
  var BC_COOL = 1800;      // 같은 바코드를 계속 비출 때 품목 재인식 간격(ms)
  var BC_UK_COOL = 2600;   // 같은 미등록 바코드 다시 알림 간격(ms)
  var SCAN = {
    open: false,
    mode: 'catalog',     // 'catalog' | 'item'
    ret: false,          // 이번 스캔을 반품으로 담을까
    stream: null,
    detector: null,
    raf: null,
    busy: false,
    paused: false,
    lastTry: 0,
    holdUntil: 0,
    lastCode: '',
    lastAt: 0,
    cool: {},            // 바코드 -> 마지막으로 센 시각
    added: [],           // 이번 스캔에서 담은 품목 id (찍은 순서)
    lastHit: '',
    pillT: null,
    other: null,
    pickHold: null,      // 후보에서 담은 직후 같은 바코드를 잠깐 무시 ({code, until})
    audio: null,
    multiBusy: false,
    engine: 'none',      // 'native' | 'zx' | 'none'
    formats: null,       // BarcodeDetector 가 실제로 지원하는 형식
    fails: 0,            // 기본 인식기가 연속으로 못 읽은 횟수
    triedZx: false,      // 이번 스캔에서 내장 인식기로 바꿨는지
    preferZX: false,     // 이 기기에서는 내장 인식기가 나은 것으로 판명
    zxLoading: null, zxReader: null, zxHints: null, zxCanvas: null,
    track: null, torch: false
  };
  function bcNow(){
    return (window.performance && window.performance.now) ? window.performance.now() : Date.now();
  }
  function bcEl(id){ return document.getElementById(id); }
  function bcSetMsg(txt){
    var m = bcEl('bc-msg');
    if(m) m.textContent = txt || '';
  }
  /* 카메라 화면 위에 잲깐 뜨는 상태 알약 (조작을 막지 않음) */
  function bcPill(txt, kind){
    var p = bcEl('bc-pill');
    if(!p) return;
    p.textContent = txt || '';
    p.className = 'scanpill on' + (kind === 'warn' ? ' warn' : kind === 'ret' ? ' ret' : '');
    if(SCAN.pillT){ clearTimeout(SCAN.pillT); SCAN.pillT = null; }
    SCAN.pillT = setTimeout(function(){ if(p) p.classList.remove('on'); }, 2700);
  }
  function bcMarkAdded(key){
    var i = SCAN.added.indexOf(key);
    if(i >= 0) SCAN.added.splice(i, 1);
    SCAN.added.push(key);
    SCAN.lastHit = key;
  }
  function bcAddedSum(){
    var n = 0, total = 0;
    SCAN.added.forEach(function(k){
      if(G.cart[k] && G.cart[k].qty > 0){ n++; total += G.cart[k].qty; }
    });
    return { n: n, total: total };
  }
  function bcRenderAdded(){
    var wrap = bcEl('bc-added');
    if(!wrap) return;
    if(SCAN.mode === 'item'){ wrap.style.display = 'none'; return; }
    wrap.style.display = '';
    var ids = SCAN.added.filter(function(k){ return G.cart[k] && G.cart[k].qty > 0 && itemById(keyItemId(k)); });
    SCAN.added = ids;
    var sum = bcAddedSum();
    var head = bcEl('bc-added-head');
    if(head) head.textContent = '방금 담은 품목 (' + sum.n + '종)';
    var n = bcEl('bc-added-qty');
    if(n) n.textContent = sum.n ? '수량 ' + sum.total : '';
    var box = bcEl('bc-added-list');
    if(!box) return;
    if(!ids.length){
      box.innerHTML = '<div class="bcadd-empty">아직 담은 품목이 없습니다.<br>바코드를 비추면 여기에 쌓입니다.</div>';
      return;
    }
    box.innerHTML = ids.slice().reverse().map(function(k){
      var it = itemById(keyItemId(k)), c = G.cart[k], u = c.unit || it.unit;
      var ret = isRetKey(k);
      return '<div class="bcrow' + (k === SCAN.lastHit ? ' on' : '') + (ret ? ' ret' : '') + '">' +
        '<div class="nm">' + (ret ? '<span class="retb" style="margin-right:4px">반품</span>' : '') + esc(it.name) +
          '<small>' + esc([it.spec, c.qty + u].filter(Boolean).join(' · ')) + '</small></div>' +
        '<div class="stepper sm">' +
          '<button class="stepb" type="button" data-bdec="' + esc(k) + '" aria-label="' + esc(it.name) + ' 수량 줄이기"><svg class="ic"><use href="#i-minus"/></svg></button>' +
          '<input class="qty" type="number" inputmode="numeric" min="0" max="9999" step="1" value="' + c.qty + '" data-bqty="' + esc(k) + '" aria-label="' + esc(it.name) + ' 수량">' +
          '<button class="stepb" type="button" data-binc="' + esc(k) + '" aria-label="' + esc(it.name) + ' 수량 늘리기"><svg class="ic"><use href="#i-plus"/></svg></button>' +
        '</div>' +
      '</div>';
    }).join('');
  }

  /* soft beep + short vibration; never let either break the scan */
  function bcBeep(freq){
    try{
      var AC = window.AudioContext || window.webkitAudioContext;
      if(!AC) return;
      if(!SCAN.audio) SCAN.audio = new AC();
      var ac = SCAN.audio;
      if(ac.state === 'suspended' && ac.resume) ac.resume();
      var t0 = ac.currentTime;
      var o = ac.createOscillator(), g = ac.createGain();
      o.type = 'sine';
      o.frequency.value = freq || 1046;
      g.gain.setValueAtTime(0.0001, t0);
      g.gain.exponentialRampToValueAtTime(0.09, t0 + 0.012);
      g.gain.exponentialRampToValueAtTime(0.0001, t0 + 0.14);
      o.connect(g); g.connect(ac.destination);
      o.start(t0); o.stop(t0 + 0.16);
    }catch(e){}
  }
  function bcBuzz(){
    try{ if(navigator.vibrate) navigator.vibrate(80); }catch(e){}
  }

  /* ---------- 인식 엔진: BarcodeDetector 먼저, 안 되면 ZXing(내장 라이브러리) ---------- */
  function bcMakeDetector(){
    if(!('BarcodeDetector' in window)) return null;
    var fmts = SCAN.formats && SCAN.formats.length ? SCAN.formats : BC_FORMATS;
    try{ return new window.BarcodeDetector({ formats: fmts }); }
    catch(e){
      try{ return new window.BarcodeDetector(); }
      catch(e2){ return null; }
    }
  }
  function bcZXReady(){ return !!(window.ZXing && window.ZXing.MultiFormatReader); }
  /* ZXing 파일 주소 — /order-app 처럼 끝 슬래시 없이 열어도 같은 폴더 안의 파일을 찾는다 */
  function bcZXSrcs(){
    var srcs = [];
    try{
      var p = String(location.pathname || '/').replace(/index\.html?$/i, '');
      if(p.charAt(p.length - 1) !== '/') p += '/';
      srcs.push(p + 'vendor/zxing.min.js');
    }catch(e){}
    srcs.push('/order-app/vendor/zxing.min.js');
    /* 배포본에 이 파일이 빠졌을 때를 대비한 예비 사본 (GitHub Pages · CORS 허용) */
    srcs.push('https://hanseong1007.github.io/order-app/vendor/zxing.min.js');
    var out = [];
    for(var i=0;i<srcs.length;i++){ if(srcs[i] && out.indexOf(srcs[i]) === -1) out.push(srcs[i]); }
    return out;
  }
  /* ZXing 은 필요할 때만 받아 둔다 (vendor/zxing.min.js · 같은 사이트 안의 파일) */
  function bcEnsureZX(){
    if(bcZXReady()) return Promise.resolve(true);
    if(SCAN.zxLoading) return SCAN.zxLoading;
    SCAN.zxLoading = new Promise(function(resolve){
      var srcs = bcZXSrcs(), i = 0;
      function done(ok){ SCAN.zxLoading = null; resolve(ok); }
      function next(){
        if(i >= srcs.length) return done(bcZXReady());
        var s = document.createElement('script');
        s.src = srcs[i++];
        s.async = true;
        s.onload = function(){ if(bcZXReady()) return done(true); next(); };
        s.onerror = function(){ next(); };
        document.head.appendChild(s);
      }
      next();
    });
    return SCAN.zxLoading;
  }
  function bcZXReader(){
    if(SCAN.zxReader) return SCAN.zxReader;
    var Z = window.ZXing;
    if(!Z || !Z.MultiFormatReader) return null;
    var hints = new Map();
    hints.set(Z.DecodeHintType.POSSIBLE_FORMATS, [
      Z.BarcodeFormat.EAN_13, Z.BarcodeFormat.EAN_8, Z.BarcodeFormat.UPC_A, Z.BarcodeFormat.UPC_E,
      Z.BarcodeFormat.CODE_128, Z.BarcodeFormat.CODE_39, Z.BarcodeFormat.QR_CODE
    ]);
    hints.set(Z.DecodeHintType.TRY_HARDER, true);
    var r = new Z.MultiFormatReader();
    r.setHints(hints);
    SCAN.zxReader = r; SCAN.zxHints = hints;
    return r;
  }
  function bcZXDecodeCanvas(cv){
    var Z = window.ZXing, r = bcZXReader();
    if(!Z || !r || !cv) return '';
    try{
      var lum = new Z.HTMLCanvasElementLuminanceSource(cv);
      var bmp = new Z.BinaryBitmap(new Z.HybridBinarizer(lum));
      var res = r.decode(bmp, SCAN.zxHints);
      return res ? String(res.getText() || '').replace(/\s+/g, '') : '';
    }catch(e){ return ''; }
  }
  function bcZXDecodeVideo(v){
    if(!v || !v.videoWidth || !v.videoHeight) return '';
    var cv = SCAN.zxCanvas;
    if(!cv) cv = SCAN.zxCanvas = document.createElement('canvas');
    var max = 1100;
    var scale = Math.min(1, max / Math.max(v.videoWidth, v.videoHeight));
    var cw = Math.max(1, Math.round(v.videoWidth * scale)), ch = Math.max(1, Math.round(v.videoHeight * scale));
    if(cv.width !== cw || cv.height !== ch){ cv.width = cw; cv.height = ch; }
    var ctx = cv.getContext('2d', { willReadFrequently: true });
    if(!ctx) return '';
    try{ ctx.drawImage(v, 0, 0, cw, ch); }catch(e){ return ''; }
    return bcZXDecodeCanvas(cv);
  }
  /* 이 브라우저에서 쓸 수 있는 엔진을 정한다 */
  function bcPrepareEngine(){
    return new Promise(function(resolve){
      if(SCAN.engine === 'zx'){ resolve(bcZXReady() ? 'zx' : 'none'); return; }
      if(SCAN.preferZX && bcZXReady()){ SCAN.detector = null; SCAN.engine = 'zx'; resolve('zx'); return; }
      var hasBD = ('BarcodeDetector' in window);
      if(!hasBD) return resolve(bcUseZX('이 브라우저는 기본 바코드 인식이 없어 내장 인식기로 읽습니다'));
      var list = null;
      try{
        if(window.BarcodeDetector.getSupportedFormats) list = window.BarcodeDetector.getSupportedFormats();
      }catch(e){}
      Promise.resolve(list).then(function(fmts){
        if(Array.isArray(fmts) && fmts.length){
          fmts = BC_FORMATS.filter(function(f){ return fmts.indexOf(f) !== -1; });
          if(fmts.length) SCAN.formats = fmts;
          else return resolve(bcUseZX('이 브라우저가 상품 바코드를 읽지 못해 내장 인식기로 읽습니다'));
        }
        SCAN.detector = bcMakeDetector();
        if(SCAN.detector){ SCAN.engine = 'native'; resolve('native'); return; }
        resolve(bcUseZX('기본 인식기를 열지 못해 내장 인식기로 읽습니다'));
      }, function(){
        SCAN.detector = bcMakeDetector();
        resolve(SCAN.detector ? 'native' : bcUseZX('기본 인식기를 열지 못해 내장 인식기로 읽습니다'));
      });
    });
  }
  /* 기본 인식기 대신 ZXing 으로 넘긴다. 준비되면 'zx', 아니면 'none' */
  function bcUseZX(msg){
    if(msg) bcSetMsg(msg + '…');
    return bcEnsureZX().then(function(ok){
      if(!ok){
        SCAN.engine = 'none';
        bcCameraFail('바코드 인식 기능을 불러오지 못했습니다. 아래 ‘사진으로 바코드 읽기’나 번호 입력을 써 주세요.');
        return 'none';
      }
      SCAN.detector = null;
      SCAN.engine = 'zx';
      if(msg) bcPill('내장 인식기로 읽습니다', 'warn');
      bcSetMsg('바코드를 네모 안에 맞춰 주세요');
      return 'zx';
    });
  }
  function bcCodeOf(r){
    if(!r) return '';
    var v = (r.rawValue !== undefined && r.rawValue !== null) ? r.rawValue : r.data;
    return String(v == null ? '' : v).replace(/\s+/g, '');
  }

  /* ---------- 손전등 ---------- */
  function bcTorchReset(){
    SCAN.track = null; SCAN.torch = false;
    var b = bcEl('bc-torch');
    if(b){ b.style.display = 'none'; b.classList.remove('on'); b.setAttribute('aria-pressed', 'false'); }
  }
  function bcTorchSetup(stream){
    SCAN.track = null; SCAN.torch = false;
    var b = bcEl('bc-torch');
    var cap = null, t = null;
    try{ t = stream && stream.getVideoTracks ? stream.getVideoTracks()[0] : null; }catch(e){ t = null; }
    SCAN.track = t || null;
    try{ cap = (t && t.getCapabilities) ? t.getCapabilities() : null; }catch(e){ cap = null; }
    if(b){
      b.style.display = (cap && cap.torch) ? 'grid' : 'none';
      b.classList.remove('on');
      b.setAttribute('aria-pressed', 'false');
    }
  }
  function bcTorchToggle(){
    var t = SCAN.track;
    if(!t || !t.applyConstraints){ toast('이 기기에서는 손전등을 켤 수 없습니다', true); return; }
    var on = !SCAN.torch;
    var b = bcEl('bc-torch');
    var p;
    try{ p = t.applyConstraints({ advanced: [{ torch: on }] }); }catch(e){ p = null; }
    Promise.resolve(p).then(function(){
      SCAN.torch = on;
      if(b){ b.classList.toggle('on', on); b.setAttribute('aria-pressed', on ? 'true' : 'false'); }
    }, function(){
      SCAN.torch = false;
      if(b){ b.classList.remove('on'); b.setAttribute('aria-pressed', 'false'); }
      toast('이 기기에서는 손전등을 켤 수 없습니다', true);
    });
  }

  function bcStopCamera(){
    if(SCAN.raf){ cancelAnimationFrame(SCAN.raf); SCAN.raf = null; }
    if(SCAN.stream){
      try{ SCAN.stream.getTracks().forEach(function(t){ try{ t.stop(); }catch(e){} }); }catch(e){}
      SCAN.stream = null;
    }
    var v = bcEl('bc-video');
    if(v){
      try{ v.pause(); }catch(e){}
      try{ v.srcObject = null; }catch(e){}
    }
    bcTorchReset();
    SCAN.busy = false;
  }
  function bcStopAll(){
    SCAN.open = false;
    bcStopCamera();
    SCAN.lastCode = ''; SCAN.lastAt = 0; SCAN.holdUntil = 0; SCAN.paused = false;
    SCAN.cool = {}; SCAN.added = []; SCAN.lastHit = ''; SCAN.pickHold = null;
    PICK.on = false; PICK.pend = []; PICK.list = []; PICK.exact = [];
    var pk = bcEl('modal-bc-pick');
    if(pk) pk.classList.remove('open');
    if(SCAN.pillT){ clearTimeout(SCAN.pillT); SCAN.pillT = null; }
    var p = bcEl('bc-pill'); if(p){ p.className = 'scanpill'; p.textContent = ''; }
  }
  function bcCameraFail(msg){
    var stage = bcEl('bc-stage');
    if(stage) stage.classList.add('off');
    bcStopCamera();
    var fb = bcEl('bc-fb-txt');
    if(fb) fb.textContent = msg;
    if(SCAN.mode !== 'item'){
      var sub = bcEl('bc-sub');
      if(sub) sub.textContent = '카메라 대신 사진으로 계속 찍어 담을 수 있습니다 · ‘📷 다음 바코드 찍기’를 누르세요';
    }
  }

  function bcStartCamera(){
    var stage = bcEl('bc-stage');
    if(stage) stage.classList.remove('off');
    if(!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia){
      bcCameraFail('이 주소에서는 카메라를 열 수 없습니다. 사진으로 읽거나 번호를 직접 넣어 주세요.');
      return;
    }
    bcSetMsg('카메라를 켜는 중…');
    bcPrepareEngine().then(function(engine){
      if(!SCAN.open || engine === 'none') return null;
      return bcGetStream().then(function(stream){
        if(!SCAN.open){
          try{ stream.getTracks().forEach(function(t){ t.stop(); }); }catch(e){}
          return;
        }
        bcAttachStream(stream);
      }, bcCameraError);
    }).catch(function(){});
  }
  /* 초점·해상도까지 요청하고, 거부되면 더 단순한 설정으로 다시 시도한다 */
  function bcGetStream(){
    var tries = [
      { audio:false, video:{ facingMode:{ ideal:'environment' }, width:{ ideal:1280 }, height:{ ideal:720 }, advanced:[{ focusMode:'continuous' }] } },
      { audio:false, video:{ facingMode:{ ideal:'environment' } } },
      { audio:false, video:true }
    ];
    var i = 0;
    function next(lastErr){
      if(i >= tries.length) return Promise.reject(lastErr || new Error('camera'));
      var c = tries[i++];
      var p;
      try{ p = navigator.mediaDevices.getUserMedia(c); }catch(e){ return next(e); }
      return Promise.resolve(p).catch(function(e){ return next(e); });
    }
    return next();
  }
  function bcAttachStream(stream){
    SCAN.stream = stream;
    var v = bcEl('bc-video');
    if(!v) return;
    try{ v.srcObject = stream; }catch(e){}
    v.setAttribute('playsinline','');
    try{
      var pp = v.play();
      if(pp && pp.catch) pp.catch(function(){});
    }catch(e){}
    bcTorchSetup(stream);
    if(!SCAN.paused) bcSetMsg('바코드를 네모 안에 맞춰 주세요');
    bcLoop();
  }
  function bcCameraError(err){
    var n = (err && err.name) || '';
    var m;
    if(n === 'NotAllowedError' || n === 'SecurityError'){
      m = '카메라 권한이 막혀 있습니다. 주소창의 자물쇠(설정)에서 카메라를 허용하거나, 사진으로 읽어 주세요.';
    } else if(n === 'NotFoundError' || n === 'OverconstrainedError'){
      m = '카메라를 찾지 못했습니다. 사진으로 읽거나 번호를 직접 넣어 주세요.';
    } else if(/^file:/i.test(location.protocol)){
      m = '파일로 연 화면(file://)에서는 카메라가 막힙니다. 사진으로 읽거나 번호를 직접 넣어 주세요.';
    } else {
      m = '카메라를 열지 못했습니다(' + ((err && err.message) || n || '오류') + '). 사진으로 읽어 주세요.';
    }
    bcCameraFail(m);
  }

  function bcPauseScan(){
    SCAN.paused = true;
    if(SCAN.raf){ cancelAnimationFrame(SCAN.raf); SCAN.raf = null; }
  }
  function bcResumeScan(){
    SCAN.paused = false;
    if(SCAN.open && SCAN.stream) bcLoop();
  }

  function bcLoop(){
    if(!SCAN.open || SCAN.paused || SCAN.engine === 'none') return;
    if(SCAN.raf){ cancelAnimationFrame(SCAN.raf); SCAN.raf = null; }
    function tick(ts){
      if(!SCAN.open || SCAN.paused || SCAN.engine === 'none') return;
      SCAN.raf = requestAnimationFrame(tick);
      var now = (typeof ts === 'number' && ts) ? ts : bcNow();
      if(SCAN.busy || !SCAN.stream) return;
      if(now < SCAN.holdUntil) return;
      if(now - SCAN.lastTry < 200) return;
      var v = bcEl('bc-video');
      if(!v || v.readyState < 2 || !v.videoWidth) return;
      SCAN.lastTry = now;
      SCAN.busy = true;
      if(SCAN.engine === 'zx'){
        var zc = bcZXDecodeVideo(v);
        SCAN.busy = false;
        if(zc) bcHandle(zc, 'camera');
        return;
      }
      var dp;
      try{ dp = SCAN.detector.detect(v); }
      catch(e){ SCAN.busy = false; bcEngineMiss(); return; }
      if(!dp || !dp.then){ SCAN.busy = false; return; }
      dp.then(function(list){
        SCAN.busy = false;
        if(!SCAN.open) return;
        if(!list || !list.length){ bcEngineMiss(); return; }
        SCAN.fails = 0;
        var code = bcCodeOf(list[0]);
        if(code) bcHandle(code, 'camera');
      }, function(){ SCAN.busy = false; bcEngineMiss(); });
    }
    SCAN.raf = requestAnimationFrame(tick);
  }
  /* 기본 인식기가 한 장도 못 읽은 채 ~8초가 지나면 내장 인식기로 한 번 바꿔 본다
     (웹뷰·특정 기기에서 BarcodeDetector 가 있기만 하고 동작하지 않는 경우) */
  function bcEngineMiss(){
    SCAN.fails = (SCAN.fails || 0) + 1;
    if(SCAN.fails >= 40 && !SCAN.triedZx && !SCAN.paused){
      SCAN.triedZx = true;
      SCAN.preferZX = true;
      bcPill('인식이 더뎌 다른 방식으로 다시 시도합니다', 'warn');
      bcUseZX('인식이 더뎌 내장 인식기로 읽습니다').then(function(engine){
        if(engine === 'zx'){
          SCAN.fails = 0;
          if(SCAN.stream && !SCAN.paused) bcLoop();
        }
      });
    }
  }

  /* EAN-13 / UPC-A differ by one leading zero in some scanners */
  function bcMatchBarcode(code, stored){
    var c = String(code || '').replace(/\s+/g, '');
    var s = String(stored || '').replace(/\s+/g, '');
    if(!c || !s) return false;
    if(c === s) return true;
    if(c.length === 12 && ('0' + c) === s) return true;
    if(s.length === 12 && ('0' + s) === c) return true;
    if(c.length === 13 && s.length === 12 && c.charAt(0) === '0' && c.slice(1) === s) return true;
    return false;
  }
  function bcFindItem(code){
    var c = String(code || '').replace(/\s+/g, '');
    if(!c) return null;
    for(var i=0;i<G.items.length;i++){
      if(bcMatchBarcode(c, G.items[i].barcode)) return G.items[i];
    }
    return null;
  }
  /* 가격이 내장된 2… 바코드: 앞 7자리(예: 2999900)가 '같은 가격대' 묶음 키다.
     가격이 6,500원 → 7,000원으로 바뀌면 뒤 6자리가 달라져도 같은 묶음으로 찾는다. */
  function bcDigits(v){ return String(v == null ? '' : v).replace(/\D/g, ''); }
  function bcGroupKey(code){
    var c = bcDigits(code);
    return (c.charAt(0) === '2' && c.length >= 7) ? c.slice(0, 7) : '';
  }
  function bcSameGroup(a, b){
    var ca = bcDigits(a), cb = bcDigits(b);
    if(ca.length < 7 || cb.length < 7) return false;
    return ca.charAt(0) === '2' && cb.charAt(0) === '2' && ca.slice(0, 7) === cb.slice(0, 7);
  }
  /* 이 거래처의 후보: 정확히 같은 바코드 먼저, 그다음 같은 7자리(가격대) 묶음. 같은 품목은 한 번만. */
  function bcCandidates(code){
    var c = bcDigits(code), exact = [], group = [], seen = {}, i, it;
    if(!c) return { all: [], exact: [], group: [] };
    for(i=0;i<G.items.length;i++){
      it = G.items[i];
      if(!it || seen[it.id]) continue;
      if(bcMatchBarcode(c, it.barcode)){ seen[it.id] = 1; exact.push(it); }
    }
    if(bcGroupKey(c)){
      for(i=0;i<G.items.length;i++){
        it = G.items[i];
        if(!it || seen[it.id]) continue;
        if(bcSameGroup(c, it.barcode)){ seen[it.id] = 1; group.push(it); }
      }
    }
    return { all: exact.concat(group), exact: exact, group: group };
  }
  function findByBarcode(code){
    var c = String(code || '').replace(/\s+/g, '');
    if(!c) return null;
    for(var i=0;i<G.items.length;i++){
      if(bcMatchBarcode(c, G.items[i].barcode)) return G.items[i];
    }
    return null;
  }
  /* 같은 바코드가 다른 거래처 품목에 있는지 */
  function bcFindElsewhere(code){
    for(var i=0;i<G.stores.length;i++){
      var sid = G.stores[i].id;
      if(sid === G.storeId) continue;
      var arr = itemsOf(sid);
      for(var j=0;j<arr.length;j++){
        if(bcMatchBarcode(code, arr[j].barcode)){
          return { storeId: sid, storeName: G.stores[i].name, item: arr[j] };
        }
      }
    }
    return null;
  }

  function bcShowHit(o){
    var box = bcEl('bc-hit');
    if(!box) return;
    box.classList.toggle('warn', o.kind === 'warn');
    box.classList.add('show');
    bcEl('bc-hit-name').textContent = o.name || '';
    bcEl('bc-hit-sub').textContent = o.sub || '';
    bcEl('bc-hit-code').textContent = o.code ? ('바코드 ' + o.code) : '';
    var acts = bcEl('bc-hit-acts');
    acts.innerHTML = '';
    (o.acts || []).forEach(function(a){
      var b;
      if(a.for){
        /* <label for=...> 는 사용자가 직접 누른 것으로 처리되어 파일 선택(카메라)이 바로 열린다 */
        b = document.createElement('label');
        b.setAttribute('for', a.for);
        b.setAttribute('role', 'button');
        b.setAttribute('tabindex', '0');
      } else {
        b = document.createElement('button');
        b.type = 'button';
        b.setAttribute('data-bc-act', a.act);
      }
      b.className = a.cls;
      b.textContent = a.label;
      acts.appendChild(b);
    });
  }
  function bcHideHit(){
    var box = bcEl('bc-hit');
    if(box) box.classList.remove('show','warn');
  }
  /* 사진으로만 찍는 상황(카메라 스트림 없음) + 카탈로그 모드 → 안내 칸에 ‘다음 바코드 찍기’를 넣는다 */
  function bcPhotoNext(){
    return (SCAN.mode !== 'item' && !SCAN.stream);
  }
  function bcActs(list, noPhoto){
    var out = [];
    if(!noPhoto && bcPhotoNext()) out.push({ label:'📷 다음 바코드 찍기', cls:'btn primary full', for:'bc-file' });
    return out.concat(list || []);
  }
  function bcResumeMsg(){
    bcSetMsg(SCAN.stream ? '바코드를 네모 안에 맞춰 주세요' : '사진으로 찍어 담거나 번호를 직접 넣어 주세요');
  }
  function bcAgain(){
    bcHideHit();
    SCAN.lastCode = ''; SCAN.lastAt = 0; SCAN.holdUntil = 0;
    SCAN.other = null;
    if(SCAN.stream){ bcResumeScan(); }
    else if(!bcEl('bc-stage').classList.contains('off')){ bcStartCamera(); }
    bcResumeMsg();
  }

  /* ---------- 담기 · 같은 바코드 후보 고르기 (1탭) ---------- */
  var PICK = { on: false, code: '', list: [], exact: [], pend: [] };
  function bcItemLabel(it){ return it.name + (it.spec ? ' (' + it.spec + ')' : ''); }
  /* 지금 스캔 모드(발주/반품)에 맞는 장바구니 열쇠·줄 */
  function bcCartKey(it){ return SCAN.ret ? retKey(it.id) : it.id; }
  function bcLineOf(it){ return G.cart[bcCartKey(it)] || null; }
  function bcAddItem(it){
    var key = bcCartKey(it);
    var prev = G.cart[key];
    var qty = ((prev && prev.qty) ? prev.qty : 0) + 1;
    var unit = (prev && prev.unit) || it.unit || '봉';
    var line = { qty: qty, unit: unit, seq: (prev && prev.seq > 0) ? prev.seq : nextSeq() };
    if(SCAN.ret) line.ret = 1;
    G.cart[key] = line;
    bcMarkAdded(key);
    bcRenderAdded();
    if(G.onlyOrdered) renderCatalog();
    renderBar();
    return qty;
  }
  /* +1 담은 뒤의 안내(알림·알약·배너) — 한 개짜리 스캔과 후보 선택이 같은 화면을 쓴다 */
  function bcAfterAdd(it, code, qty){
    var line = bcLineOf(it);
    var unit = (line && line.unit) || it.unit || '봉';
    var label = bcItemLabel(it);
    var rt = SCAN.ret ? '반품 ' : '';
    bcBeep(); bcBuzz();
    bcPill('✓ ' + rt + label + ' 담김 · 현재 ' + qty + unit, SCAN.ret ? 'ret' : '');
    var next = bcPhotoNext();
    bcShowHit({
      kind: 'ok',
      name: (next ? '✓ ' : '') + label,
      sub: (SCAN.ret ? '[반품] ' : '') + '+1 담김 · 현재 ' + qty + unit + (next ? ' · ‘다음 바코드 찍기’를 누르세요' : ''),
      code: code,
      acts: bcActs([
        { label:'수량 입력하기', cls: next ? 'btn soft' : 'btn primary', act:'done' },
        { label:'닫기', cls:'btn ghost2', act:'close' }
      ])
    });
    bcSetMsg(next ? '사진에서 담았습니다 · ‘📷 다음 바코드 찍기’로 이어서 찍으세요'
                   : (SCAN.ret ? '반품으로 담는 중입니다 · 계속 비추면 다음 바코드를 읽습니다' : '계속 비추면 다음 바코드를 읽습니다'));
    renderModeBar();
  }
  function bcPickLastMap(){
    try{ var v = lastView(); return (v && v.map) ? v.map : {}; }catch(e){ return {}; }
  }
  function bcPickHide(){
    PICK.on = false;
    var el = bcEl('modal-bc-pick');
    if(el) el.classList.remove('open');
    if(typeof openId !== 'undefined' && openId === 'modal-bc-pick') openId = SCAN.open ? 'modal-barcode' : null;
    if(!document.querySelector('.sheet.open')){
      document.body.style.overflow = '';
      document.body.classList.remove('sheet-open');
    }
  }
  /* 후보 창을 닫거나 하나를 담은 뒤: 밀려 있던 바코드(여러 장 사진)가 있으면 이어서, 없으면 스캔 재개 */
  function bcPickDone(resume){
    bcPickHide();
    if(PICK.pend.length){
      var nx = PICK.pend.shift();
      bcHandle(nx.code, nx.src);
      return;
    }
    if(resume && SCAN.open && SCAN.stream) bcResumeScan();
  }
  function bcPickOpen(code, cand){
    var last = bcPickLastMap();
    PICK.code = bcDigits(code) || String(code || '');
    PICK.exact = cand.exact.slice();
    PICK.list = cand.all.map(function(it){
      var lp = last[it.id] || last[retKey(it.id)];
      return { item: it, exact: cand.exact.indexOf(it) >= 0, lastQty: (lp && lp.qty) || 0 };
    });
    var sub = bcEl('bcp-sub');
    if(sub) sub.textContent = '바코드 ' + PICK.code + ' · 후보 ' + PICK.list.length + '개';
    var box = bcEl('bcp-list');
    if(box){
      box.innerHTML = PICK.list.map(function(e){
        var it = e.item;
        var unit = it.unit || '봉';
        var meta = [];
        if(it.spec) meta.push('<span>' + esc(it.spec) + '</span>');
        if(it.cat) meta.push('<span>·</span><span>' + esc(it.cat) + '</span>');
        if(it.barcode) meta.push('<span>·</span><span>' + esc(it.barcode) + '</span>');
        if(e.lastQty) meta.push('<span>·</span><span class="pk-badge last">지난번 ' + e.lastQty + esc(unit) + '</span>');
        return '<button class="pickrow" type="button" role="listitem" data-bc-pick="' + esc(it.id) + '"' +
            ' aria-label="' + esc(it.name) + (it.spec ? ' ' + esc(it.spec) : '') + ' 담기">' +
            '<span class="pk">' +
              '<span class="pk-nm">' + esc(it.name) +
                '<span class="pk-badge' + (e.exact ? '' : '') + '">' + (e.exact ? '이 바코드' : '같은 가격대') + '</span>' +
              '</span>' +
              '<span class="pk-mt">' + meta.join('') + '</span>' +
            '</span>' +
            '<span class="pk-add">+1</span>' +
          '</button>';
      }).join('');
    }
    PICK.on = true;
    openSheet('modal-bc-pick');
    bcPauseScan();
    bcBeep(880); bcBuzz();
    bcPill('후보 ' + PICK.list.length + '개 · 하나를 누르면 담깁니다');
    bcSetMsg('같은 바코드 품목이 ' + PICK.list.length + '개입니다 · 담을 품목을 한 번 눌러 주세요');
  }
  function bcPickChoose(itemId){
    var it = itemById(itemId);
    if(!it) return;
    var code = PICK.code;
    var qty = bcAddItem(it);
    bcAfterAdd(it, code, qty);
    var line = bcLineOf(it);
    var unit = (line && line.unit) || it.unit || '봉';
    toast((SCAN.ret ? '[반품] ' : '') + bcItemLabel(it) + ' 담았습니다 · 현재 ' + qty + unit);
    /* 담은 바코드가 화면에 남아 있어도 곧바로 같은 창이 또 뜨지 않게 잠깐 쉰다 */
    SCAN.pickHold = { code: bcDigits(code), until: bcNow() + 2200 };
    bcPickDone(true);
  }

  function bcHandle(raw, src){
    if(!SCAN.open) return;
    var code = String(raw == null ? '' : raw).replace(/\s+/g, '');
    if(!code){ toast('바코드 번호를 읽지 못했습니다', true); return; }
    var now = bcNow();
    var cand = bcCandidates(code);
    var it = (cand.all.length === 1) ? cand.all[0] : null;
    var continuous = (SCAN.mode !== 'item');

    /* 후보 고르는 창이 떠 있는 동안 들어온 바코드(여러 장 사진)는 차례를 기다렸다가 이어서 뜨운다 */
    if(PICK.on){
      if(src !== 'camera') PICK.pend.push({ code: code, src: src });
      return;
    }
    /* 후보에서 하나를 담은 직후 같은 바코드가 아직 화면에 있어도 바로 또 뜨지 않게 한다 */
    if(continuous && src === 'camera' && SCAN.pickHold &&
       SCAN.pickHold.code === bcDigits(code) && now < SCAN.pickHold.until) return;

    /* 연속 스캔: 화면에 같은 바코드가 계속 있으면 1.8초에 한 번만 센다.
       다른 상품으로 옮기면 쿨다운 없이 바로 읽는다. (번호 직접 입력·사진은 그대로) */
    if(continuous && src === 'camera'){
      var lastSeen = SCAN.cool[code] || 0;
      if(now - lastSeen < (cand.all.length ? BC_COOL : BC_UK_COOL)) return;
    }
    SCAN.cool[code] = now;
    SCAN.lastCode = code; SCAN.lastAt = now;
    if(continuous){
      SCAN.holdUntil = 0;      // 카메라·인식 루프는 계속 돈다
    } else {
      SCAN.holdUntil = now + 1500;
      bcPauseScan();           // 품목 관리 화면: 채우고 닫으면 끝
    }

    if(SCAN.mode === 'item'){
      // 품목 관리 화면에서 찍은 경우: 찾았든 못 찾았든 바코드 칸에 바로 넣고 닫는다
      bcBeep(); bcBuzz();
      var f = bcEl('fi-barcode');
      if(f) f.value = code;
      var from = it ? { item: it, storeName: '' } : bcFindElsewhere(code);
      var nameInp = bcEl('fi-name');
      if(from && !G.editingItemId && nameInp && !nameInp.value.trim()){
        nameInp.value = from.item.name || '';
        $('#fi-spec').value = from.item.spec || '';
        $('#fi-cat').value = from.item.cat || '기타';
        $('#fi-unit').value = from.item.unit || '봉';
      }
      SCAN.other = null;
      closeSheet('modal-barcode');
      if(it) toast(bcItemLabel(it) + ' 바코드를 넣었습니다');
      else if(cand.all.length > 1) toast('같은 바코드 품목이 ' + cand.all.length + '개 있습니다 · 품명을 직접 확인해 주세요');
      else if(from) toast(from.storeName + '에 있던 품목 정보를 채웠습니다 · 확인하고 저장하세요');
      else toast('바코드를 넣었습니다 · 품명을 적어 주세요');
      setTimeout(function(){ var n = bcEl('fi-name'); if(n) n.focus(); }, 220);
      return;
    }
    if(it){
      SCAN.other = null;
      bcAfterAdd(it, code, bcAddItem(it));
      return;
    }
    /* 같은 바코드를 쓰는 품목이 여럿(가격대 묶음 포함) → 1탭 후보 선택 창 */
    if(cand.all.length > 1){
      SCAN.other = null;
      bcPickOpen(code, cand);
      return;
    }

    // 이 거래처에는 없음 → 다른 거래처 품목인지 확인
    var other = bcFindElsewhere(code);
    if(other){
      var oi = other.item;
      SCAN.other = { storeId: other.storeId, storeName: other.storeName, item: oi, code: code };
      bcBeep(760); bcBuzz();
      bcShowHit({
        kind: 'warn',
        name: oi.name + (oi.spec ? ' (' + oi.spec + ')' : ''),
        sub: other.storeName + '에 있는 품목 · 이 거래처에는 없습니다',
        code: code,
        acts: bcActs((SCAN.mode === 'item')
          ? [{ label:'이 정보로 채우기', cls:'btn primary', act:'adopt' },
             { label:'닫기', cls:'btn ghost2', act:'close' }]
          : [{ label:'이 거래처 품목에 바로 추가', cls:'btn primary', act:'adopt' },
             { label:'닫기', cls:'btn ghost2', act:'close' }])
      });
      bcSetMsg('다른 거래처에 있는 품목입니다 · 계속 스캔합니다');
      bcPill('다른 거래처 품목: ' + oi.name, 'warn');
      return;
    }

    /* 농협 발주: 2… 바코드는 등록된 품목이 없어도 ‘미등록’으로 막지 않고 바로 담을 길을 준다 */
    if(nhIsOn() && bcDigits(code).charAt(0) === '2'){
      SCAN.other = null;
      bcBeep(760); bcBuzz();
      bcShowHit({
        kind: 'nh',
        name: '농협 2… 바코드',
        sub: '등록된 품목이 없습니다 · 라벨을 찍으면 품명·용량을 읽어 바로 담습니다',
        code: code,
        acts: bcActs([
          { label:'📷 라벨 찍어 바로 담기', cls:'btn primary full', act:'nhshot' },
          { label:'품명 직접 넣어 등록', cls:'btn soft', act:'nhform' },
          { label:'닫기', cls:'btn ghost2', act:'close' }
        ], true)
      });
      bcPill('농협 2… 바코드 ' + code, 'warn');
      bcSetMsg('농협 발주 · 라벨을 찍으면 품명·용량까지 읽어 바로 담습니다');
      return;
    }

    SCAN.other = null;
    bcBeep(660); bcBuzz();
    bcShowHit({
      kind: 'warn',
      name: '등록되지 않은 바코드',
      sub: '미등록 바코드: ' + code,
      code: code,
      acts: bcActs([
        { label:(SCAN.mode === 'item' ? '이 바코드 입력' : '이 바코드로 새 품목 등록'), cls:'btn primary', act:'new' },
        { label:'닫기', cls:'btn ghost2', act:'close' }
      ])
    });
    bcPill('미등록 바코드 ' + code, 'warn');
    bcSetMsg('이 바코드는 등록된 품목에 없습니다');
  }

  function bcAdoptOther(){
    var e = SCAN.other;
    if(!e) return;
    var o = e.item;
    if(!G.storeId){ toast('거래처를 먼저 선택해 주세요', true); return; }
    if(SCAN.mode === 'item'){
      $('#fi-name').value = o.name || '';
      $('#fi-spec').value = o.spec || '';
      $('#fi-barcode').value = o.barcode || e.code;
      $('#fi-cat').value = o.cat || '기타';
      $('#fi-unit').value = o.unit || '봉';
      if($('#fi-origin')) $('#fi-origin').value = o.origin || '';
      if($('#fi-expiry')) $('#fi-expiry').value = o.expiry || '';
      closeSheet('modal-barcode');
      toast('정보를 채웠습니다 · 저장을 누르면 이 거래처 품목이 됩니다');
      setTimeout(function(){ var n = $('#fi-name'); if(n) n.focus(); }, 220);
      return;
    }
    var copy = {
      id: uid('it'), name: o.name || '', spec: o.spec || '', barcode: o.barcode || e.code,
      cat: o.cat || '기타', unit: o.unit || '봉', sample: false,
      origin: o.origin || '', expiry: o.expiry || ''
    };
    G.items.push(copy);
    saveItems();
    var key = bcCartKey(copy);
    var prev = G.cart[key];
    var qty = ((prev && prev.qty) ? prev.qty : 0) + 1;
    var line = { qty: qty, unit: (prev && prev.unit) || copy.unit, seq: (prev && prev.seq > 0) ? prev.seq : nextSeq() };
    if(SCAN.ret) line.ret = 1;
    G.cart[key] = line;
    bcMarkAdded(key);
    bcRenderAdded();
    renderCatalog(); renderItemRows(); renderBar();
    bcBeep(); bcBuzz();
    var label2 = copy.name + (copy.spec ? ' (' + copy.spec + ')' : '');
    bcPill('✓ ' + (SCAN.ret ? '반품 ' : '') + label2 + ' 등록 · 현재 ' + qty + G.cart[key].unit, SCAN.ret ? 'ret' : '');
    var next2 = bcPhotoNext();
    bcShowHit({
      kind: 'ok',
      name: label2,
      sub: '이 거래처 품목에 등록하고 +1 담음' + (SCAN.ret ? ' · 반품' : '') + ' · 현재 ' + qty + G.cart[key].unit + (next2 ? ' · ‘다음 바코드 찍기’를 누르세요' : ''),
      code: e.code,
      acts: bcActs([
        { label:'수량 입력하기', cls: next2 ? 'btn soft' : 'btn primary', act:'done' },
        { label:'닫기', cls:'btn ghost2', act:'close' }
      ])
    });
    bcSetMsg(e.storeName + ' 품목을 이 거래처에 등록했습니다' + (next2 ? ' · ‘📷 다음 바코드 찍기’로 이어서 찍으세요' : ' · 계속 스캔합니다'));
  }

  /* 농협 2… 바코드를 찍었을 때: 바코드 창을 닫고 인앱 카메라로 라벨을 찍게 한다 */
  function bcNhShot(){
    var code = bcDigits(SCAN.lastCode || '');
    if(!G.storeId){ toast('거래처를 먼저 선택해 주세요', true); return; }
    if(!code) return;
    bcStopAll();
    SCAN.open = false;
    closeSheet('modal-barcode');
    setTimeout(function(){ shotOpen({ purpose:'nh', code: code }); }, 260);
  }

  function bcNewItem(code){
    var c = String(code || SCAN.lastCode || '').replace(/\s+/g, '');
    if(!G.storeId){ toast('거래처를 먼저 선택해 주세요', true); return; }
    if(SCAN.mode === 'item'){
      var f = bcEl('fi-barcode');
      if(f) f.value = c;
      closeSheet('modal-barcode');
      toast('바코드를 넣었습니다 · 품명을 적어 주세요');
      return;
    }
    closeSheet('modal-barcode');
    resetItemForm();
    openSheet('modal-items');
    var inp = bcEl('fi-barcode');
    if(inp) inp.value = c;
    toast('새 품목에 바코드를 넣었습니다 · 품명을 적어 주세요');
    setTimeout(function(){ var n = bcEl('fi-name'); if(n) n.focus(); }, 240);
  }

  /* ---------------- 🏷️ 라벨 촬영 (ML Kit · 무료 OCR) ----------------
     기존 📷 바코드 스캔과 별도 — 흰색 스티커 라벨을 찍어 품명·규격(용량)·원산지·소비기한·바코드를 읽어
     기존 품목과 자동 매칭하고, 없으면 새 품목 폼에 채운다. */
  function labelNormName(s){ return String(s||'').replace(/\s+/g,'').replace(/[()\[\]{}·,.\-_\/]/g,'').toLowerCase(); }
  function labelFindItem(o){
    if(!o) return null;
    var bc = bcDigits(o.barcode || '');
    if(bc.length >= 8){
      var cand = bcCandidates(bc);
      if(cand.exact.length === 1) return cand.exact[0];
      if(!cand.exact.length && cand.group.length === 1) return cand.group[0];
    }
    var nm = labelNormName(o.name || '');
    if(nm.length >= 2){
      for(var i=0;i<G.items.length;i++){ if(labelNormName(G.items[i].name) === nm) return G.items[i]; }
      for(var j=0;j<G.items.length;j++){
        var a = labelNormName(G.items[j].name);
        if(a.length >= 3 && (a.indexOf(nm) >= 0 || nm.indexOf(a) >= 0)) return G.items[j];
      }
    }
    return null;
  }
  function labelMatchText(o){
    var it = labelFindItem(o);
    if(!it) return null;
    return { name: it.name, label: '기존 품목과 일치: ' + it.name + (it.spec ? ' (' + it.spec + ')' : '') + ' · 이 품목에 담고 라벨 정보(규격·원산지·소비기한)를 반영합니다' };
  }
  /* 라벨에서 읽은(확인 창에서 고친) 값을 기존 품목에 반영한다.
     규격(중량)은 라벨 용량이 있으면 항상 그 값으로 맞추고, 원산지·소비기한은 읽힌 값이 있으면 저장,
     바코드는 비어 있을 때만 채운다. 반영한 항목 이름들을 돌려준다. */
  function labelApplyToItem(it, o){
    var applied = [];
    if(!it || !o) return applied;
    var cap = String(o.capacity || '').trim();
    if(cap){ it.spec = cap; applied.push('규격'); }
    var org = String(o.origin || '').trim();
    if(org){ it.origin = org; applied.push('원산지'); }
    var exp = String(o.expiry || '').trim();
    if(exp){ it.expiry = exp; applied.push('소비기한'); }
    var bc = String(o.barcode || '').replace(/\s+/g, '');
    if(bc && !it.barcode){ it.barcode = bc; applied.push('바코드'); }
    return applied;
  }
  function labelApplyItemForm(o){
    if(!o) return;
    if(o.name) $('#fi-name').value = o.name;
    if(o.capacity) $('#fi-spec').value = o.capacity;
    if(o.barcode) $('#fi-barcode').value = o.barcode;
    if(o.origin) $('#fi-origin').value = o.origin;
    if(o.expiry) $('#fi-expiry').value = o.expiry;
    toast('라벨에서 읽은 값으로 채웠습니다 · 확인하고 저장하세요');
    setTimeout(function(){ var n = $('#fi-name'); if(n && n.scrollIntoView) n.scrollIntoView({ block:'center', behavior:'smooth' }); }, 60);
  }
  function labelScanForCatalog(){
    if(!G.storeId){ toast('거래처를 먼저 선택해 주세요', true); return; }
    KdwLabelScan.scan({ match: labelMatchText }, function(o){
      if(!o) return;
      var it = labelFindItem(o);
      if(it){
        /* 기존 품목과 일치해도 라벨에서 읽은 정보를 품목에 저장하고 +1 담는다 */
        var applied = labelApplyToItem(it, o);
        if(applied.length) saveItems();
        var qty = bcAddItem(it);
        renderItemRows(); renderCatalog(); renderBar(); renderPills();
        var line = G.cart[it.id] || {};
        toast('🏷️ ' + bcItemLabel(it) + ' 담았습니다' +
          (applied.length ? ' · ' + applied.join('·') + ' 저장됨' : '') +
          ' · 현재 ' + qty + (line.unit || it.unit || '봉'));
        return;
      }
      /* 이 거래처에 없는 품목 → 품목 관리 창의 새 품목 폼에 읽은 값을 채워 연다 */
      resetItemForm();
      openSheet('modal-items');
      labelApplyItemForm(o);
    });
  }
  function labelScanForItemForm(){
    if(!G.storeId){ toast('거래처를 먼저 선택해 주세요', true); return; }
    KdwLabelScan.scan({ match: labelMatchText }, function(o){
      if(!o) return;
      labelApplyItemForm(o);
    });
  }

  /* 사진 한 장에서 바코드 찾기 — BarcodeDetector 가 있으면 그것으로, 없으면 ZXing 으로.
     사진이 돌아가 있을 수 있어 0/90/270/180도로 돌려 가며 한 번씩 본다. */
  function bcDetectImage(det, img){
    function decodeCanvas(cv){
      if(det){
        var dp;
        try{ dp = det.detect(cv); }
        catch(e){ return Promise.resolve(''); }
        return Promise.resolve(dp).then(function(list){
          if(list && list.length){ return bcCodeOf(list[0]) || ''; }
          return '';
        }, function(){ return ''; });
      }
      return Promise.resolve(bcZXDecodeCanvas(cv));
    }
    var w = img.naturalWidth || img.width, h = img.naturalHeight || img.height;
    if(!w || !h) return Promise.resolve('');
    var max = 1400;
    var scale = Math.min(1, max / Math.max(w, h));
    var cw = Math.max(1, Math.round(w * scale)), ch = Math.max(1, Math.round(h * scale));
    var angles = [0, 90, 270, 180];
    var i = 0;
    function next(){
      if(i >= angles.length) return Promise.resolve('');
      var a = angles[i++];
      var cv = null;
      try{
        var rot = (a === 90 || a === 270);
        cv = document.createElement('canvas');
        cv.width = rot ? ch : cw; cv.height = rot ? cw : ch;
        var ctx = cv.getContext('2d');
        if(!ctx) return next();
        ctx.fillStyle = '#fff';
        ctx.fillRect(0, 0, cv.width, cv.height);
        ctx.save();
        ctx.translate(cv.width/2, cv.height/2);
        ctx.rotate(a * Math.PI / 180);
        ctx.drawImage(img, -cw/2, -ch/2, cw, ch);
        ctx.restore();
      }catch(e){ return next(); }
      return decodeCanvas(cv).then(function(c){ return c ? c : next(); });
    }
    return next();
  }
  /* 사진 읽기에 쓸 엔진을 준비한다 */
  function bcPhotoEngine(){
    if(SCAN.detector || bcZXReady()) return Promise.resolve(true);
    return bcEnsureZX();
  }

  function bcFileList(files){
    var arr = [];
    if(files){ for(var i=0;i<files.length;i++){ if(files[i]) arr.push(files[i]); } }
    return arr;
  }

  /* 사진 한 장 → 바코드 번호 (못 찾으면 '') */
  function bcDecodeFileAsync(file, det){
    return new Promise(function(resolve){
      if(!file){ resolve(''); return; }
      var url;
      try{ url = URL.createObjectURL(file); }catch(e){ resolve(''); return; }
      var img = new Image();
      var done = false;
      function fin(code){
        if(done) return;
        done = true;
        try{ URL.revokeObjectURL(url); }catch(e){}
        resolve(code || '');
      }
      img.onload = function(){
        bcDetectImage(det, img).then(function(code){ fin(code); }, function(){ fin(''); });
      };
      img.onerror = function(){ fin(''); };
      img.src = url;
    });
  }

  function bcDecodeFile(file){
    if(!file){ return; }
    bcHideHit();
    bcSetMsg('사진에서 바코드를 찾고 있어요…');
    bcPhotoEngine().then(function(ok){
      if(!ok){
        bcSetMsg('이 브라우저는 사진 바코드 읽기를 지원하지 않습니다. 번호를 직접 넣어 주세요.');
        toast('사진 인식을 지원하지 않는 브라우저입니다', true);
        return;
      }
      bcSetMsg('사진에서 바코드를 찾는 중…');
      bcDecodeFileAsync(file, SCAN.detector || null).then(function(code){
        if(code){
          bcHandle(code, 'photo');
        } else {
          var next = bcPhotoNext();
          bcSetMsg('사진에서 바코드를 찾지 못했습니다 · ‘📷 다음 바코드 찍기’로 다시 찍어 보세요');
          toast('바코드를 찾지 못했습니다 · ‘📷 다음 바코드 찍기’로 다시 찍어 보세요', true);
          bcShowHit({
            kind: 'warn',
            name: '바코드를 찾지 못했습니다',
            sub: next ? '바코드가 크게 보이게 다시 찍어 보세요' : '사진이 흐리면 바코드가 크게 보이게 다시 찍어 보세요',
            code: '',
            acts: bcActs([{ label:'닫기', cls:'btn ghost2', act:'close' }])
          });
        }
      });
    });
  }

  /* 여러 장을 고르면 사진마다 차례로 읽어 담는다 */
  function bcDecodeFiles(files){
    var arr = bcFileList(files);
    if(!arr.length) return;
    if(arr.length === 1 || SCAN.mode === 'item'){ bcDecodeFile(arr[0]); return; }
    if(SCAN.multiBusy){ toast('사진을 읽는 중입니다 · 잠시만 기다려 주세요', true); return; }
    bcPhotoEngine().then(function(ok){
      if(!ok){
        bcSetMsg('이 브라우저는 사진 바코드 읽기를 지원하지 않습니다. 번호를 직접 넣어 주세요.');
        toast('사진 인식을 지원하지 않는 브라우저입니다', true);
        return;
      }
      var det = SCAN.detector || null;
      SCAN.multiBusy = true;
      bcHideHit();
      var total = arr.length, i = 0, okN = 0;
      function step(){
        if(i >= total){ finish(); return; }
        bcSetMsg('사진 ' + (i + 1) + '/' + total + '장에서 바코드를 찾는 중…');
        bcDecodeFileAsync(arr[i], det).then(function(code){
          i++;
          if(code){ okN++; bcHandle(code, 'photo'); }
          step();
        });
      }
      function finish(){
        SCAN.multiBusy = false;
        var miss = total - okN;
        if(!okN){
          var next = bcPhotoNext();
          bcSetMsg('사진 ' + total + '장에서 바코드를 찾지 못했습니다');
          toast('바코드를 찾지 못했습니다 · ‘📷 다음 바코드 찍기’로 다시 찍어 보세요', true);
          bcShowHit({
            kind: 'warn',
            name: '바코드를 찾지 못했습니다',
            sub: '사진 ' + total + '장에서 바코드를 못 찾았습니다 · 다시 찍어 보세요',
            code: '',
            acts: bcActs([{ label:'닫기', cls:'btn ghost2', act:'close' }])
          });
          return;
        }
        bcSetMsg('사진 ' + total + '장 중 ' + okN + '장에서 바코드를 읽어 담았습니다' + (miss ? (' · ' + miss + '장은 못 읽음') : ''));
        toast('사진 ' + total + '장 중 ' + okN + '장에서 바코드를 읽어 담았습니다');
        bcShowHit({
          kind: miss ? 'warn' : 'ok',
          name: '✓ ' + okN + '장에서 바코드를 읽어 담았습니다',
          sub: miss ? (miss + '장은 바코드를 못 찾았습니다 · 다시 찍어 보세요') : '아래 목록에서 수량을 고칠 수 있습니다',
          code: '',
          acts: bcActs([
            { label:'수량 입력하기', cls: miss ? 'btn soft' : 'btn primary', act:'done' },
            { label:'닫기', cls:'btn ghost2', act:'close' }
          ])
        });
        if(miss) toast(miss + '장은 바코드를 못 찾았습니다', true);
      }
      step();
    });
  }

  function bcManual(){
    var inp = bcEl('bc-manual');
    if(!inp) return;
    var v = String(inp.value || '').replace(/\s+/g, '');
    if(!v){ toast('바코드 번호를 입력해 주세요', true); inp.focus(); return; }
    inp.value = '';
    bcHandle(v, 'manual');
  }

  /* 스캔 완료 → 담긴 품목만 보기로 바로 넘어가 수량을 입력하게 한다 */
  function bcFinish(){
    var t = totals();
    closeSheet('modal-barcode');
    if(!t.types){ toast('담은 품목이 없습니다 · 바코드를 먼저 찍어 주세요', true); return; }
    setTab('catalog');
    G.onlyOrdered = true;
    G.search = '';
    var s = $('#search'); if(s) s.value = '';
    var sc = $('#search-clear'); if(sc) sc.classList.remove('on');
    G.limit = Math.max(PAGE, t.types);
    renderPills(); renderCatalog(); renderBar();
    toast('담긴 품목 ' + t.types + '종 · 수량 칸을 눌러 바로 입력하세요');
    try{
      var pane = $('#pane-catalog');
      if(pane && pane.scrollIntoView) pane.scrollIntoView({ block:'start', behavior:'smooth' });
    }catch(e){}
  }

  function bcOpen(mode){
    SCAN.mode = (mode === 'item') ? 'item' : 'catalog';
    SCAN.ret = (SCAN.mode === 'catalog') ? !!G.rmode : false;
    if(SCAN.mode === 'catalog') G.rmode = SCAN.ret;
    SCAN.engine = 'none'; SCAN.detector = null; SCAN.fails = 0; SCAN.triedZx = false;
    SCAN.lastCode = ''; SCAN.lastAt = 0; SCAN.holdUntil = 0; SCAN.lastTry = 0; SCAN.paused = false;
    SCAN.cool = {}; SCAN.added = []; SCAN.lastHit = '';
    if(SCAN.pillT){ clearTimeout(SCAN.pillT); SCAN.pillT = null; }
    var pl = bcEl('bc-pill'); if(pl){ pl.className = 'scanpill'; pl.textContent = ''; }
    SCAN.other = null;
    SCAN.pickHold = null;
    PICK.on = false; PICK.pend = []; PICK.list = []; PICK.exact = []; PICK.code = '';
    var pk0 = bcEl('modal-bc-pick');
    if(pk0) pk0.classList.remove('open');
    bcHideHit();
    var m = bcEl('bc-manual'); if(m) m.value = '';
    var f = bcEl('bc-file'); if(f) f.value = '';
    var fm = bcEl('bc-files-multi'); if(fm) fm.value = '';
    var ml = bcEl('bc-multi-lbl');
    if(ml) ml.style.display = (SCAN.mode === 'item') ? 'none' : '';
    var uprow = document.querySelector('#modal-barcode .scanphoto .uprow');
    if(uprow) uprow.classList.toggle('one', SCAN.mode === 'item');
    SCAN.multiBusy = false;
    var stage = bcEl('bc-stage'); if(stage) stage.classList.remove('off');
    var done = bcEl('btn-bc-done'); if(done) done.style.display = (SCAN.mode === 'item') ? 'none' : '';
    var msw = bcEl('bc-mode-sw'); if(msw) msw.style.display = (SCAN.mode === 'item') ? 'none' : '';
    bcRenderAdded();
    renderModeBar();
    var sub = bcEl('bc-sub');
    if(sub) sub.textContent = (SCAN.mode === 'item')
      ? '바코드를 비추면 품목 관리의 바코드 칸에 넣습니다.'
      : (SCAN.ret
          ? '반품으로 담습니다 · 바코드를 비추면 하나씩 [반품]으로 담깁니다.'
          : '바코드를 계속 비추면 하나씩 담깁니다 · 다 찍고 ‘스캔 완료’를 누르세요.');
    bcSetMsg('카메라를 준비하는 중…');
    openSheet('modal-barcode');
    SCAN.open = true;
    setTimeout(function(){ if(SCAN.open) bcStartCamera(); }, 70);
  }

  /* ---------------- sheets ---------------- */
  var openId = null;
  function openSheet(id){
    var el = document.getElementById(id);
    if(!el) return;
    el.classList.add('open');
    openId = id;
    document.body.style.overflow = 'hidden';
    document.body.classList.add('sheet-open');
    if(id === 'modal-stores') renderStoreRows();
    if(id === 'modal-items'){ resetItemSearch(); renderItemsHeader(); renderCopySelect(); renderItemRows(); }
    if(id === 'modal-history') renderHistory();
    if(id === 'modal-settings'){
      $('#set-key').value = storedGemKey(); renderKeyState(); renderStorageInfo(); renderAccount();
      var ar = $('#set-autoread'); if(ar) ar.checked = G.settings.autoRead !== false;
    }
    if(id === 'modal-account') renderAccount();
    if(id === 'modal-users'){ if(!isAdmin()){ closeSheet('modal-users'); toast('관리자만 사용자 관리에 들어갈 수 있습니다', true); return; } renderUsers(); }
  }
  function closeSheet(id){
    var el = document.getElementById(id || openId);
    if(el && el.id === 'modal-bc-pick'){ bcPickDone(true); return; }
    if(el && el.id === 'modal-barcode') bcStopAll();
    if(el && el.id === 'modal-shot'){ shotStop(); SHOT.open = false; }
    if(el) el.classList.remove('open');
    if(openId === (id || openId)){ openId = null; }
    if(!document.querySelector('.sheet.open')){
      document.body.style.overflow = '';
      document.body.classList.remove('sheet-open');
    }
  }
  function renderStorageInfo(){
    var stores = G.stores.length, hist = G.history.length;
    var items = 0;
    for(var sid in G.itemsMap){ if(Object.prototype.hasOwnProperty.call(G.itemsMap, sid) && Array.isArray(G.itemsMap[sid])) items += G.itemsMap[sid].length; }
    var bytes = 0;
    try{
      for(var i=0;i<window.localStorage.length;i++){
        var k = window.localStorage.key(i);
        if(k && k.indexOf('kd.') === 0) bytes += (window.localStorage.getItem(k) || '').length;
      }
    }catch(e){}
    $('#storage-info').textContent = '거래처 ' + stores + '곳 · 품목 총 ' + items + '개 · 발주 내역 ' + hist + '건 · 약 ' + Math.max(1, Math.round(bytes/1024)) + 'KB';
  }

  /* ---------------- 계정 · 사용자 관리 화면 ---------------- */
  function renderAccount(){
    if(!CUR) return;
    var nm = CUR.name || CUR.id;
    $('#acc-av').textContent = nm.slice(0,1);
    $('#acc-name').textContent = nm;
    $('#acc-name2').textContent = nm;
    $('#acc-id').textContent = CUR.id;
    $('#acc-role').textContent = isAdmin() ? '관리자' : '직원';
    $('#acc-role').className = 'tag2' + (isAdmin() ? '' : ' gray');
    $('#btn-users-open').style.display = isAdmin() ? '' : 'none';
    var bp = $('#btn-portal');
    if(bp) bp.style.display = portalSSO() ? '' : 'none';   /* 로그인한 사람은 누구나 포털로 돌아갈 수 있게 */
    $('#set-acc-name').textContent = nm;
    $('#set-acc-id').textContent = CUR.id;
    $('#acc-acts').innerHTML = CUR.mustChange
      ? '<span class="tag2 gray">초기 비밀번호를 바꿔 주세요</span>'
      : '';
  }
  function setPwMsg(txt, isErr){
    var el = $('#pw-msg');
    if(!el) return;
    el.textContent = txt;
    el.style.color = isErr ? 'var(--danger)' : 'var(--muted)';
    el.style.fontWeight = isErr ? '700' : '';
  }
  function openAccount(){
    if(!CUR) return;
    renderAccount();
    $('#pw-cur').value = ''; $('#pw-new').value = ''; $('#pw-new2').value = '';
    setPwMsg(CUR.mustChange
      ? '초기 비밀번호를 쓰고 있습니다. 지금 바꿔 두세요.'
      : '바꾸면 이 기기의 계정 정보만 바뀝니다. 다른 직원 휴대폰은 각자 바꿔야 합니다.', false);
    openSheet('modal-account');
  }
  function renderUsers(){
    if(!isAdmin()) return;
    var d = usersDoc(), html = [];
    $('#users-count').textContent = '(' + d.users.length + '명)';
    d.users.forEach(function(u){
      var me = CUR && CUR.id === u.id;
      var admin = isAdminId(u.id);
      html.push('<div class="urow' + (me ? ' me' : '') + '" data-uid="' + esc(u.id) + '">' +
        '<div class="ut"><b>' + esc(u.name || u.id) + '</b><span class="uid">' + esc(u.id) + '</span>' +
          '<span class="tag2' + (admin ? '' : ' gray') + '">' + (admin ? '관리자' : '직원') + '</span>' +
          (me ? ' <span class="tag2 gray">나</span>' : '') + '</div>' +
        '<div class="acts">' +
          (admin
            ? '<button class="btn ghost2" type="button" data-adminpw="1">관리자 비밀번호 바꾸기</button>'
            : '<button class="btn soft" type="button" data-reset="' + esc(u.id) + '">비밀번호 재설정</button>' +
              '<button class="btn ghost2" type="button" data-invite="' + esc(u.id) + '">초대 링크 복사</button>' +
              '<button class="btn danger" type="button" data-del="' + esc(u.id) + '">삭제</button>') +
        '</div>' +
        (admin ? '' : '<div class="ureset" data-resetbox="' + esc(u.id) + '" hidden>' +
          '<input class="minp" type="password" autocomplete="new-password" placeholder="새 비밀번호 (4자 이상)" data-resetpw="' + esc(u.id) + '">' +
          '<button class="mini" type="button" data-resetok="' + esc(u.id) + '" aria-label="비밀번호 저장" style="background:var(--brand);border-color:var(--brand);color:#fff">저장</button>' +
        '</div>') +
      '</div>');
    });
    $('#users-list').innerHTML = html.join('');
  }
  function onUsersClick(e){
    var t = e.target.closest('[data-reset],[data-invite],[data-del],[data-resetok],[data-adminpw]');
    if(!t) return;
    if(t.hasAttribute('data-adminpw')){ closeSheet('modal-users'); openAccount(); return; }
    if(t.hasAttribute('data-invite')){ inviteCopy([t.getAttribute('data-invite')], '초대 링크를 복사했습니다'); return; }
    if(t.hasAttribute('data-reset')){
      var id = t.getAttribute('data-reset');
      var box = document.querySelector('[data-resetbox="' + id + '"]');
      if(box){ box.hidden = !box.hidden; if(!box.hidden){ var inp0 = box.querySelector('input'); if(inp0) inp0.focus(); } }
      return;
    }
    if(t.hasAttribute('data-resetok')){
      var id2 = t.getAttribute('data-resetok');
      var i2 = document.querySelector('[data-resetpw="' + id2 + '"]');
      var r = resetPassword(id2, i2 ? i2.value : '');
      toast(r.msg, !r.ok);
      if(r.ok) renderUsers();
      return;
    }
    if(t.hasAttribute('data-del')){
      var id3 = t.getAttribute('data-del');
      if(t.getAttribute('data-arm') === '1'){
        var r3 = deleteUser(id3);
        toast(r3.msg, !r3.ok);
        renderUsers();
        return;
      }
      t.setAttribute('data-arm','1');
      t.textContent = '정말 삭제? (한 번 더)';
      setTimeout(function(){
        if(t && t.isConnected){ t.removeAttribute('data-arm'); t.textContent = '삭제'; }
      }, 4000);
      return;
    }
  }
  function inviteCopy(ids, okMsg){
    if(!isAdmin()){ toast('관리자만 초대 링크를 만들 수 있습니다', true); return; }
    var url = inviteUrl(ids);
    if(!url){ toast('보낼 직원 계정이 없습니다 · 직원을 먼저 추가하세요', true); return; }
    var box = $('#invite-out');
    if(box){ box.textContent = url; var w = $('#invite-out-wrap'); if(w) w.style.display = ''; }
    copyText(url).then(function(){
      toast(okMsg || '초대 링크를 복사했습니다 · 카톡에 붙여넣어 보내세요');
    }, function(){
      toast('복사가 안 되면 아래 초대 링크를 길게 눌러 복사하세요', true);
    });
  }
  function startApp(u, pw){
    CUR = u;
    setScope(u.id);
    /* 처음 비밀번호면 다른 화면을 쓰기 전에 바꾸게 한다 */
    var SEC = kdsec();
    if(SEC && SEC.needChange()){ SEC.forceChange({ onDone:function(){ location.reload(); } }); }
    if(!CAT.ok) unlockForUser(u, '');     // 이 기기에 감춰 둔 열쇠(관리자·초대받은 직원)로 목록을 연다
    if(!CAT.ok) syncUnlockCatalog(u);     // 시트에 실린 품목 목록 열쇠(kcat)로도 열어 본다
    load();
    $('#date-input').value = G.date;
    renderAccount();
    renderStoreSelect();
    renderPills();
    renderCatalog();
    renderPhotos();
    renderHistory();
    renderBar();
    renderLastRow();
    setTab('catalog');
    $('#login-pw').value = '';
    document.body.classList.remove('locked');
    syncSessionAccount();        /* 로그인된 세션이어도 시트 계정 이름·권한을 조용히 한 번 확인한다 */
    odPrepare(u, pw);            /* 이 기기 ↔ 다른 기기 발주 작업 동기화 */
  }
  function showGate(msg){
    document.body.classList.add('locked');
    var m = $('#login-msg');
    if(m && msg){ m.className = 'authmsg ok'; m.textContent = msg; }
  }
  function bindAuth(){
    $('#login-form').addEventListener('submit', function(e){
      e.preventDefault();
      var id = $('#login-id').value, pw = $('#login-pw').value, keep = $('#login-keep').checked;
      var msg = $('#login-msg');
      if(!String(id).trim() || !pw){ msg.className = 'authmsg'; msg.textContent = '아이디와 비밀번호를 넣어 주세요'; return; }
      var run = function(afterSync){
        var r = tryLogin(id, pw, keep);
        if(!r.ok){
          // 이 기기에 없거나 비밀번호가 안 맞으면, 시트에서 공용 계정을 한 번 받아 보고 다시 확인한다
          if(!afterSync && syncNeededBeforeLogin()){
            msg.className = 'authmsg ok'; msg.textContent = '계정 정보를 확인하는 중…';
            syncUsersFromSheet({}).then(function(){ run(true); });
            return;
          }
          msg.className = 'authmsg'; msg.textContent = r.msg; $('#login-pw').value = ''; $('#login-pw').focus(); return;
        }
        msg.className = 'authmsg ok'; msg.textContent = '';
        startApp(r.user, pw);
        if(isAdminId(r.user.id)) syncSelfHeal(r.user, pw).then(function(){ return syncUsersFromSheet({ seed:true }); });
        else syncSelfHeal(r.user, pw);
        if(r.locked) toast('품목 목록이 잠겨 있습니다. 관리자에게 새 초대 링크를 받아 주세요', true);
      };
      var S = kdsec();
      if(!S){ run(false); return; }
      msg.className = 'authmsg ok'; msg.textContent = '보안 서버에서 확인 중…';
      S.login(id, pw, { app:'order' }).then(function(j){
        if(!j || j.ok !== true){
          msg.className = 'authmsg'; msg.textContent = S.loginMessage(j);
          $('#login-pw').value = ''; $('#login-pw').focus(); return;
        }
        msg.className = 'authmsg ok'; msg.textContent = '';
        run(false);
      }).catch(function(){
        msg.className = 'authmsg'; msg.textContent = '보안 서버에 연결하지 못했습니다 · 인터넷을 확인하고 잠시 뒤 다시 시도해 주세요';
      });
    });
    $('#btn-pw-help').addEventListener('click', function(){
      var m = $('#login-msg');
      m.className = 'authmsg ok';
      m.textContent = '관리자에게 비밀번호 재설정을 요청하세요. (관리자 계정은 기기 데이터 초기화 시에만 초기값으로 복구됩니다.)';
    });
    $('#btn-account').addEventListener('click', openAccount);
    $('#btn-acc-open').addEventListener('click', function(){ closeSheet('modal-settings'); openAccount(); });
    $('#btn-logout').addEventListener('click', logout);
    var ub = $('#btn-odsync-unlock');
    if(ub) ub.addEventListener('click', function(){
      var pw = $('#odsync-pw').value;
      if(!pw){ toast('비밀번호를 넣어 주세요', true); return; }
      if(!window.ODSync){ toast('동기화를 쓸 수 없는 환경입니다', true); return; }
      toast('동기화 여는 중…');
      ODSync.unlock(pw).then(function(ok){
        if(!ok){ toast('비밀번호가 맞지 않거나 열쇠를 받지 못했습니다', true); return; }
        $('#odsync-pw').value = '';
        return ODSync.start().then(function(){ toast('기기 간 동기화를 켰습니다'); });
      });
    });
    var nb = $('#btn-odsync-now');
    if(nb) nb.addEventListener('click', function(){
      if(!window.ODSync || !CUR) return;
      ODSync.touch();
      ODSync.pull().then(function(){ return ODSync.push(); }).then(function(){ toast('동기화 · ' + ODSync.text()); });
    });
    var ob = $('#btn-odsync');
    if(ob) ob.addEventListener('click', function(){
      if(!window.ODSync || !CUR) return;
      var st = ODSync.state();
      if(st.state === 'locked'){ toast('동기화 열쇠가 없습니다 · 비밀번호로 한 번 로그인해 주세요', true); return; }
      toast('동기화 · ' + ODSync.text());
      try{ ODSync.touch(); }catch(e){}
      ODSync.pull().then(function(){ return ODSync.push(); }).then(function(){ toast('동기화 · ' + ODSync.text()); });
    });
    $('#btn-users-open').addEventListener('click', function(){ closeSheet('modal-account'); openSheet('modal-users'); });
    $('#btn-portal').addEventListener('click', function(){ location.href = portalHome(); });
    $('#btn-pw-change').addEventListener('click', function(){
      var a = $('#pw-new').value, b = $('#pw-new2').value;
      if(a !== b){ setPwMsg('새 비밀번호를 두 번 똑같이 넣어 주세요', true); return; }
      var r = changeOwnPassword($('#pw-cur').value, a);
      if(!r.ok){ setPwMsg(r.msg, true); return; }
      $('#pw-cur').value = ''; $('#pw-new').value = ''; $('#pw-new2').value = '';
      setPwMsg(r.msg, false); renderAccount(); renderUsers();
      toast(r.msg);
    });
    $('#btn-add-user').addEventListener('click', function(){
      var r = addUser($('#nu-id').value, $('#nu-name').value, $('#nu-pw').value);
      toast(r.msg || ((r.user.name || r.user.id) + ' 계정을 추가했습니다 · 초대 링크를 보내세요'), !r.ok);
      if(!r.ok) return;
      $('#nu-id').value = ''; $('#nu-name').value = ''; $('#nu-pw').value = '';
      renderUsers();
    });
    $('#btn-invite-all').addEventListener('click', function(){ inviteCopy(null, '전체 직원 초대 링크를 복사했습니다'); });
    $('#users-list').addEventListener('click', onUsersClick);
  }

  /* ---------------- tabs ---------------- */
  function setTab(t){
    G.tab = t;
    $('#tab-catalog').classList.toggle('on', t === 'catalog');
    $('#tab-photo').classList.toggle('on', t === 'photo');
    $('#tab-catalog').setAttribute('aria-selected', t === 'catalog' ? 'true' : 'false');
    $('#tab-photo').setAttribute('aria-selected', t === 'photo' ? 'true' : 'false');
    $('#pane-catalog').style.display = t === 'catalog' ? 'flex' : 'none';
    $('#pane-photo').style.display = t === 'photo' ? 'flex' : 'none';
  }

  /* ---------------- events ---------------- */
  function bind(){
    // store select
    $('#store-select').addEventListener('change', function(){
      applyStore(this.value || null);
    });
    $('#date-input').addEventListener('change', function(){
      G.date = this.value || todayISO();
      LS.setRaw(KEY.date, G.date);
      renderBar();
    });

    // tabs
    $('#tab-catalog').addEventListener('click', function(){ setTab('catalog'); });
    $('#tab-photo').addEventListener('click', function(){ setTab('photo'); });

    // search
    var search = $('#search');
    search.addEventListener('input', function(){
      G.search = this.value; G.limit = PAGE;
      if(this.value && G.onlyOrdered) G.onlyOrdered = false;   // 찾기는 전체 품목에서
      $('#search-clear').classList.toggle('on', !!this.value);
      renderPills();
      renderCatalog();
      updateOnlyUI();
    });
    $('#search-clear').addEventListener('click', function(){
      search.value = ''; G.search = ''; G.limit = PAGE; this.classList.remove('on'); renderCatalog(); search.focus();
    });

    // pills
    $('#pills').addEventListener('click', function(e){
      var only = e.target.closest('[data-only]');
      if(only){
        G.onlyOrdered = !G.onlyOrdered;
        if(G.onlyOrdered) G.limit = Math.max(PAGE, cartCount());
        renderPills(); renderCatalog(); renderBar();
        if(G.onlyOrdered) toast('담긴 품목만 봅니다 · 수량 칸을 눌러 직접 입력하세요');
        return;
      }
      var b = e.target.closest('[data-cat]');
      if(!b) return;
      G.onlyOrdered = false;
      G.cat = b.getAttribute('data-cat');
      G.limit = PAGE; renderPills(); renderCatalog(); renderBar();
    });
    $('#btn-show-all').addEventListener('click', function(){
      G.onlyOrdered = false;
      G.limit = PAGE;
      renderPills(); renderCatalog(); renderBar();
      toast('전체 품목을 다시 봅니다');
    });

    // 지난 발주 불러오기
    var lastBtn = $('#btn-load-last');
    if(lastBtn) lastBtn.addEventListener('click', onLoadLast);
    var lastRep = $('#btn-last-replace');
    if(lastRep) lastRep.addEventListener('click', function(){ applyLastOrder('replace'); });
    var lastMrg = $('#btn-last-merge');
    if(lastMrg) lastMrg.addEventListener('click', function(){ applyLastOrder('merge'); });

    // catalog interactions
    var list = $('#catalog-list');
    list.addEventListener('click', function(e){
      if(e.target.closest('[data-more]')){ G.limit += PAGE; renderCatalog(); return; }
      var inc = e.target.closest('[data-inc]');
      var dec = e.target.closest('[data-dec]');
      if(inc){
        var id = inc.getAttribute('data-inc');
        var cur = G.cart[id] ? G.cart[id].qty : 0;
        setQty(id, cur + 1);
        return;
      }
      if(dec){
        var id2 = dec.getAttribute('data-dec');
        var cur2 = G.cart[id2] ? G.cart[id2].qty : 0;
        setQty(id2, cur2 - 1);
        return;
      }
    });
    list.addEventListener('input', function(e){
      var q = e.target.closest('[data-qty]');
      if(!q) return;
      var id = q.getAttribute('data-qty');
      var raw = String(q.value).replace(/[^\d]/g, '');
      var v = raw === '' ? 0 : parseInt(raw, 10);
      if(isNaN(v) || v < 0) v = 0;
      if(v > 9999) v = 9999;
      setQty(id, v, true);
      if(v > 9999) q.value = 9999;
    });
    list.addEventListener('change', function(e){
      var q = e.target.closest('[data-qty]');
      if(q){
        var id = q.getAttribute('data-qty');
        var v = parseInt(q.value, 10);
        if(isNaN(v) || v < 0) v = 0;
        setQty(id, v, true);
        if(String(q.value) !== String(v)) q.value = v;
        // 담긴 품목만 보기에서 0으로 지우면 그 카드를 잠시 뒤에 걷어낸다
        if(G.onlyOrdered && v === 0){
          setTimeout(function(){ if(G.onlyOrdered && !(G.cart[id] && G.cart[id].qty > 0)) renderCatalog(); }, 180);
        }
        return;
      }
      var u = e.target.closest('[data-unit]');
      if(u){
        var id3 = u.getAttribute('data-unit');
        if(!G.cart[id3]){
          G.cart[id3] = { qty: 1, unit: u.value, seq: nextSeq() };
          if(isRetKey(id3)) G.cart[id3].ret = 1;
        }
        else G.cart[id3].unit = u.value;
        setQty(id3, G.cart[id3].qty);
        bcRenderAdded();
      }
    });

    $('#btn-clear-cart').addEventListener('click', function(){
      if(!Object.keys(G.cart).length) return;
      resetCart({});
      G.onlyOrdered = false;
      renderPills(); renderCatalog(); renderBar();
      toast('발주·반품 담은 품목을 모두 비웠습니다');
    });

    /* 담기 구분: 발주 / 반품 */
    $('#mode-sw').addEventListener('click', function(e){
      var b = e.target.closest('[data-mode]');
      if(!b) return;
      setRetMode(b.getAttribute('data-mode') === 'ret');
    });
    $('#bc-mode-sw').addEventListener('click', function(e){
      var b = e.target.closest('[data-bcmode]');
      if(!b) return;
      setScanRet(b.getAttribute('data-bcmode') === 'ret');
    });
    var torchBtn = $('#bc-torch');
    if(torchBtn) torchBtn.addEventListener('click', bcTorchToggle);

    // photo inputs
    $('#file-camera').addEventListener('change', function(){
      var fs = Array.prototype.slice.call(this.files || []);   /* 비우기 전에 목록을 떼어 둔다 */
      this.value = '';
      if(SHOT.open) closeSheet('modal-shot');
      addFiles(fs, { fromCamera:true }).then(function(slots){
        if(slots && slots.length) setTab('photo');
      });
    });
    $('#file-gallery').addEventListener('change', function(){
      var fs = Array.prototype.slice.call(this.files || []);
      this.value = '';
      if(SHOT.open) closeSheet('modal-shot');
      addFiles(fs, {}).then(function(slots){
        if(slots && slots.length) setTab('photo');
      });
    });
    // 사진 찍기 → 인앱 카메라
    $('#btn-shot-open').addEventListener('click', function(){ shotOpen({ purpose:'photo' }); });
    $('#btn-shot-take').addEventListener('click', shotTake);
    // 농협 발주 체크 (거래처 카드 · 바코드 창 두 곳이 같은 값을 본다)
    $('#nh-order').addEventListener('change', function(){ nhSet(this.checked); });
    $('#nh-order-bc').addEventListener('change', function(){ nhSet(this.checked); });

    var plist = $('#photo-list');
    plist.addEventListener('click', function(e){
      var del = e.target.closest('[data-pdel]');
      if(del){
        var pid = del.getAttribute('data-pdel');
        G.photos = G.photos.filter(function(p){ return p.id !== pid; });
        renderPhotos(); toast('사진을 뺐습니다'); return;
      }
      var inc = e.target.closest('[data-pinc]');
      if(inc){
        var b = photoById(inc.getAttribute('data-pinc'));
        if(b){ b.qty = Math.min(9999, (b.qty || 0) + 1); renderPhotos(); }
        return;
      }
      var dec = e.target.closest('[data-pdec]');
      if(dec){
        var b2 = photoById(dec.getAttribute('data-pdec'));
        if(b2){ b2.qty = Math.max(0, (b2.qty || 0) - 1); renderPhotos(); }
        return;
      }
      var ai = e.target.closest('[data-ai]');
      if(ai){ readLabel(ai.getAttribute('data-ai')); return; }
      var un = e.target.closest('[data-punmerge]');
      if(un){
        var bp = photoById(un.getAttribute('data-punmerge'));
        if(bp){
          var itm = bp.matchId ? itemById(bp.matchId) : null;
          var ck = bp.matchId ? (bp.ret ? retKey(bp.matchId) : bp.matchId) : '';
          var cc = ck ? G.cart[ck] : null;
          if(itm && cc){
            var left = Math.max(0, cc.qty - 1);
            if(left > 0) cc.qty = left; else delete G.cart[ck];
          }
          bp.qty = 1;
          saveCarts(); renderPhotos(); renderCatalog(); renderBar();
          toast('사진 줄로 되돌렸습니다 · 수량은 사진 칸에서 고치세요');
        }
        return;
      }
      var rt = e.target.closest('[data-pret]');
      if(rt){
        var rp = photoById(rt.getAttribute('data-pret'));
        if(rp){
          var rck = rp.matchId ? (rp.ret ? retKey(rp.matchId) : rp.matchId) : '';
          var rln = rck ? G.cart[rck] : null;
          if(rp.matchId && rln && rln.qty > 0){
            toast('이미 ' + (rp.ret ? '반품' : '발주') + '에 담겼습니다 · ‘사진 줄로’를 먼저 누르면 바꿀 수 있어요', true);
            return;
          }
          rp.ret = !rp.ret;
          renderPhotos();
          toast(rp.ret ? '이 사진을 반품으로 담습니다' : '이 사진을 발주로 담습니다');
        }
        return;
      }
    });
    plist.addEventListener('input', function(e){
      var nm = e.target.closest('[data-pname]');
      if(nm){
        var b = photoById(nm.getAttribute('data-pname'));
        if(b){ b.name = nm.value; renderBar(); }
        return;
      }
      var q = e.target.closest('[data-pqty]');
      if(q){
        var b2 = photoById(q.getAttribute('data-pqty'));
        if(b2){
          var v = parseInt(q.value,10); if(isNaN(v) || v < 0) v = 0;
          b2.qty = Math.min(9999, v);
          renderBar();
        }
      }
    });
    plist.addEventListener('change', function(e){
      var u = e.target.closest('[data-punit]');
      if(u){
        var b = photoById(u.getAttribute('data-punit'));
        if(b){ b.unit = u.value; renderBar(); }
      }
    });
    $('#btn-clear-photos').addEventListener('click', function(){
      G.photos = []; renderPhotos(); toast('사진을 모두 비웠습니다');
    });

    // store modals
    $('#btn-add-store').addEventListener('click', function(){ openSheet('modal-stores'); setTimeout(function(){ $('#new-store-name').focus(); }, 180); });
    $('#btn-manage-store').addEventListener('click', function(){ openSheet('modal-stores'); });
    $('#store-rows').addEventListener('click', function(e){
      var del = e.target.closest('[data-sdel]');
      if(del){ removeStore(del.getAttribute('data-sdel')); return; }
      var sv = e.target.closest('[data-ssave]');
      if(sv){ renameStore(sv.getAttribute('data-ssave')); return; }
    });
    $('#store-rows').addEventListener('keydown', function(e){
      var inp = e.target.closest('[data-sid]');
      if(inp && e.key === 'Enter'){ e.preventDefault(); renameStore(inp.getAttribute('data-sid')); }
    });
    function addStore(){
      var v = $('#new-store-name').value.trim();
      if(!v){ toast('거래처 이름을 입력하세요', true); $('#new-store-name').focus(); return; }
      var s = { id: uid('st'), name: v, memo:'' };
      G.stores.push(s);
      G.itemsMap[s.id] = [];
      saveStores(); saveItems();
      $('#new-store-name').value = '';
      renderStoreSelect();
      applyStore(s.id);
      toast('거래처를 추가했습니다: ' + v + ' · 품목은 따로 관리됩니다');
    }
    $('#btn-store-add2').addEventListener('click', addStore);
    $('#new-store-name').addEventListener('keydown', function(e){
      if(e.key === 'Enter'){ e.preventDefault(); addStore(); }
    });
    function removeStore(id){
      G.stores = G.stores.filter(function(s){ return s.id !== id; });
      delete G.itemsMap[id];
      delete G.carts[id];
      if(G.storeId === id){
        G.storeId = null;
        G.cart = {};
        G.storeId = G.stores.length ? G.stores[0].id : null;
        G.cart = (G.storeId && G.carts[G.storeId]) ? G.carts[G.storeId] : {};
        syncItems();
      }
      saveStores(); saveItems();
      LS.setRaw(KEY.store, G.storeId || '');
      renderStoreRows(); renderStoreSelect();
      renderItemsHeader(); renderCopySelect();
      renderCatalog(); renderLastRow(); renderItemRows(); renderBar();
      toast('거래처를 지웠습니다');
    }
    function renameStore(id){
      var inp = document.querySelector('[data-sid="' + id + '"]');
      if(!inp) return;
      var v = inp.value.trim();
      if(!v){ toast('이름을 입력하세요', true); return; }
      for(var i=0;i<G.stores.length;i++){ if(G.stores[i].id === id) G.stores[i].name = v; }
      saveStores(); renderStoreSelect(); renderBar(); renderLastRow();
      toast('이름을 저장했습니다');
    }

    // item modal
    $('#btn-manage-items').addEventListener('click', function(){
      if(!G.storeId){ toast('거래처를 먼저 선택해 주세요', true); return; }
      openSheet('modal-items');
    });
    $('#item-rows').addEventListener('click', function(e){
      var ed = e.target.closest('[data-iedit]');
      if(ed){ editItem(ed.getAttribute('data-iedit')); return; }
      var dl = e.target.closest('[data-idel]');
      if(dl){ deleteItem(dl.getAttribute('data-idel')); return; }
    });
    $('#item-search').addEventListener('input', function(){
      G.itemSearch = this.value;
      var clr = $('#item-search-clear');
      if(clr) clr.classList.toggle('on', !!this.value);
      renderItemRows();
    });
    $('#item-search-clear').addEventListener('click', function(){
      var inp = $('#item-search');
      if(inp) inp.value = '';
      G.itemSearch = '';
      this.classList.remove('on');
      renderItemRows();
      if(inp) inp.focus();
    });
    $('#btn-item-save').addEventListener('click', function(){ saveItemForm(false); });
    $('#btn-item-cancel').addEventListener('click', function(){ resetItemForm(); });
    $('#fi-name').addEventListener('keydown', function(e){ if(e.key === 'Enter'){ e.preventDefault(); saveItemForm(false); } });
    $('#btn-item-save-scan').addEventListener('click', function(){ saveItemForm(true); });

    // per-store copy
    $('#btn-copy-items').addEventListener('click', function(){ copyFromStore($('#copy-store').value); });

    // 기본 품목 불러오기
    $('#btn-load-defaults').addEventListener('click', function(){ applyDefaultsToStore(false); });

    // bulk upload
    $('#btn-bulk-template').addEventListener('click', downloadBulkTemplate);
    $('#btn-bulk-apply').addEventListener('click', function(){
      var t = $('#bulk-text');
      var n = bulkApply(t.value);
      if(n) t.value = '';
    });
    $('#bulk-file').addEventListener('change', function(){
      var f = this.files && this.files[0];
      this.value = '';
      bulkFile(f);
    });

    // settings
    $('#btn-settings').addEventListener('click', function(){ openSheet('modal-settings'); });
    $('#set-autoread').addEventListener('change', function(){
      G.settings.autoRead = !!this.checked;
      saveSettings();
      toast(this.checked ? '사진을 찍으면 AI가 바로 읽습니다' : '사진을 찍어도 AI가 저절로 읽지 않습니다');
    });
    $('#btn-key-save').addEventListener('click', function(){
      var v = normGemKey($('#set-key').value || '');
      if(v && !looksLikeGemKey(v)){ toast('키 모양이 아닙니다. AQ.… 또는 AIza… 로 시작하는 값을 넣어 주세요', true); return; }
      G.settings.geminiKey = v;
      $('#set-key').value = v;
      saveSettings(); renderStorageInfo(); renderKeyState();
      toast(v ? 'API 키를 저장했습니다' : 'API 키를 비웠습니다');
    });
    $('#btn-key-clear').addEventListener('click', function(){
      G.settings.geminiKey = ''; $('#set-key').value = ''; saveSettings(); renderStorageInfo(); renderKeyState();
      toast('API 키를 지웠습니다');
    });

    // history
    $('#btn-history').addEventListener('click', function(){ openSheet('modal-history'); });
    $('#hist-list').addEventListener('click', function(e){
      var ld = e.target.closest('[data-hload]');
      if(ld){ loadOrder(ld.getAttribute('data-hload')); return; }
      var dl = e.target.closest('[data-hdel]');
      if(dl){ deleteHistory(dl.getAttribute('data-hdel')); return; }
    });

    // summary
    $('#btn-summary').addEventListener('click', function(){
      var t = totals();
      if(!t.types){ toast('먼저 품목을 담아 주세요', true); return; }
      renderSummary();
      openSheet('sheet-summary');
    });
    $('#btn-copy').addEventListener('click', doCopy);
    $('#btn-csv').addEventListener('click', downloadCSV);
    $('#btn-share').addEventListener('click', doShare);
    $('#btn-save').addEventListener('click', saveOrder);

    // 발주서 안에서 수량 바로 고치기
    var sumBody = $('#sum-body');
    sumBody.addEventListener('click', function(e){
      var inc = e.target.closest('[data-sinc]');
      var dec = e.target.closest('[data-sdec]');
      if(!inc && !dec) return;
      var id = (inc || dec).getAttribute(inc ? 'data-sinc' : 'data-sdec');
      var cur = G.cart[id] ? G.cart[id].qty : 0;
      setQty(id, cur + (inc ? 1 : -1), true);
      var row = e.target.closest('tr');
      var inp = row ? row.querySelector('[data-sqty]') : null;
      if(inp) inp.value = G.cart[id] ? G.cart[id].qty : 0;
      refreshSummaryTotals();
      if(!G.cart[id]) setTimeout(function(){ if(!(G.cart[id] && G.cart[id].qty > 0)) renderSummary(); }, 160);
    });
    sumBody.addEventListener('input', function(e){
      var q = e.target.closest('[data-sqty]');
      if(!q) return;
      var id = q.getAttribute('data-sqty');
      var raw = String(q.value).replace(/[^\d]/g, '');
      var v = raw === '' ? 0 : parseInt(raw, 10);
      if(isNaN(v) || v < 0) v = 0;
      if(v > 9999) v = 9999;
      setQty(id, v, true);
      if(v > 9999) q.value = 9999;
      refreshSummaryTotals();
    });
    sumBody.addEventListener('change', function(e){
      var q = e.target.closest('[data-sqty]');
      if(!q) return;
      var id = q.getAttribute('data-sqty');
      var v = parseInt(q.value, 10);
      if(isNaN(v) || v < 0) v = 0;
      setQty(id, v, true);
      if(String(q.value) !== String(v)) q.value = v;
      refreshSummaryTotals();
      if(v === 0) setTimeout(function(){ if(!(G.cart[id] && G.cart[id].qty > 0)) renderSummary(); }, 180);
    });

    // barcode scanner
    $('#btn-scan-catalog').addEventListener('click', function(){ bcOpen('catalog'); });
    $('#btn-scan-item').addEventListener('click', function(){
      if(!G.storeId){ toast('거래처를 먼저 선택해 주세요', true); return; }
      bcOpen('item');
    });
    // 🏷️ 라벨 촬영 — 바코드 스캔과 별도 버튼 (품명·용량·소비기한)
    if($('#btn-label-catalog')) $('#btn-label-catalog').addEventListener('click', labelScanForCatalog);
    if($('#btn-label-item')) $('#btn-label-item').addEventListener('click', labelScanForItemForm);
    $('#bc-file').addEventListener('change', function(){
      var f = this.files && this.files[0];
      this.value = '';
      bcDecodeFile(f);
    });
    $('#bc-files-multi').addEventListener('change', function(){
      var arr = bcFileList(this.files);
      this.value = '';
      bcDecodeFiles(arr);
    });
    $('#bc-manual-ok').addEventListener('click', bcManual);
    $('#bc-manual').addEventListener('keydown', function(e){
      if(e.key === 'Enter'){ e.preventDefault(); bcManual(); }
    });
    $('#bc-hit').addEventListener('click', function(e){
      var b = e.target.closest('[data-bc-act]');
      if(!b) return;
      var act = b.getAttribute('data-bc-act');
      if(act === 'again'){ bcAgain(); return; }
      if(act === 'done'){ bcFinish(); return; }
      if(act === 'new'){ bcNewItem(); return; }
      if(act === 'adopt'){ bcAdoptOther(); return; }
      if(act === 'nhshot'){ bcNhShot(); return; }
      if(act === 'nhform'){ bcNewItem(); return; }
      if(act === 'close'){ closeSheet('modal-barcode'); return; }
    });
    $('#btn-bc-done').addEventListener('click', bcFinish);

    // 같은 바코드 후보 고르기 — 품목 줄을 한 번 누르면 +1 담기고 스캔이 이어진다
    $('#bcp-list').addEventListener('click', function(e){
      var row = e.target.closest('[data-bc-pick]');
      if(!row) return;
      bcPickChoose(row.getAttribute('data-bc-pick'));
    });

    // 방금 담은 품목 (스캔 창 안 목록)
    var bAdded = $('#bc-added');
    bAdded.addEventListener('click', function(e){
      var inc = e.target.closest('[data-binc]');
      var dec = e.target.closest('[data-bdec]');
      if(!inc && !dec) return;
      var id = (inc || dec).getAttribute(inc ? 'data-binc' : 'data-bdec');
      var cur = G.cart[id] ? G.cart[id].qty : 0;
      setQty(id, cur + (inc ? 1 : -1));
      SCAN.lastHit = id;
      bcRenderAdded();
    });
    bAdded.addEventListener('input', function(e){
      var q = e.target.closest('[data-bqty]');
      if(!q) return;
      var id = q.getAttribute('data-bqty');
      var raw = String(q.value).replace(/[^\d]/g, '');
      var v = raw === '' ? 0 : parseInt(raw, 10);
      if(isNaN(v) || v < 0) v = 0;
      if(v > 9999) v = 9999;
      setQty(id, v, true);
      if(v > 9999) q.value = 9999;
      var it = itemById(keyItemId(id)), c = G.cart[id];
      var sm = q.closest('.bcrow') ? q.closest('.bcrow').querySelector('small') : null;
      if(sm) sm.textContent = [it && it.spec, c ? (c.qty + (c.unit || (it && it.unit) || '봉')) : ''].filter(Boolean).join(' · ');
      var s = bcAddedSum();
      var nq = bcEl('bc-added-qty');
      if(nq) nq.textContent = s.n ? '수량 ' + s.total : '';
    });
    bAdded.addEventListener('change', function(e){
      if(e.target.closest('[data-bqty]')) bcRenderAdded();
    });
    document.addEventListener('visibilitychange', function(){
      if(!document.hidden && !document.body.classList.contains('locked')) syncSessionAccount();
      if(SHOT.open){
        if(document.hidden) shotStop();
        else if(!SHOT.busy && !SHOT.stream) shotStart();
      }
      if(!SCAN.open) return;
      if(document.hidden){
        bcStopCamera();
        bcSetMsg('카메라를 잠시 꺼 두었습니다 · 다시 보이면 켭니다');
      } else {
        bcStartCamera();
      }
    });
    window.addEventListener('pagehide', function(){ if(SCAN.open) bcStopAll(); });

    // close buttons / scrims
    document.addEventListener('click', function(e){
      var c = e.target.closest('[data-close]');
      if(c){ closeSheet(c.getAttribute('data-close')); }
    });
    document.addEventListener('keydown', function(e){
      if(e.key === 'Escape' && document.querySelector('.sheet.open')){ closeSheet(); }
    });
  }

  function photoById(id){
    for(var i=0;i<G.photos.length;i++){ if(G.photos[i].id === id) return G.photos[i]; }
    return null;
  }

  /* ============================================================
     기기 간 동기화 (sync-order.js)
       발주 작업 자료를 이 기기에서 바꾼 만큼만 암호문으로 시트에 올리고,
       다른 기기에서 바꾼 것은 열 때마다 받아 기록 단위로 합친다.
     ============================================================ */
  var OD_SYNC_URL = 'https://script.google.com/macros/s/AKfycbwP6tZPEWS95HsO781CdgUwRUtuzNj0DbRUDuZIKPMuenX4D4rHbsgbB3hJts0X26isaw/exec';
  var OD_TICK = { t:0 };

  function odKick(){
    if(!CUR || !window.ODSync) return;
    try{
      if(G.storeId) G.carts[G.storeId] = G.cart;
      saveCarts();
    }catch(e){}
    var now = Date.now();
    if(now - OD_TICK.t < 400) return;          // 화면을 여러 번 그려도 동기화 확인은 0.4초에 한 번
    OD_TICK.t = now;
    try{ ODSync.touch(); }catch(e){}
  }

  function odStatus(k, msg){
    var b = $('#btn-odsync'), ic = $('#odsync-ic'), lb = $('#odsync-lb');
    if(!b) return;
    var MAP = {
      off:    ['\u2601\ufe0e', '동기화'],
      locked: ['\ud83d\udd11', '열쇠 필요'],
      sync:   ['\u21bb', '확인 중'],
      saving: ['\u2191', '저장 중'],
      error:  ['\u0021', '동기화 오류'],
      ok:     ['\u2601\ufe0e', '동기화됨']
    };
    var v = MAP[k] || MAP.ok;
    b.className = 'iconbtn syncchip' + (k === 'off' ? ' off' : k === 'saving' ? ' saving' : k === 'error' ? ' err' : k === 'locked' ? ' lock' : '');
    if(ic) ic.textContent = v[0];
    if(lb) lb.textContent = v[1];
    b.title = k === 'error' ? (msg || '동기화 오류') : ('기기 간 동기화 · ' + v[1]);
    var note = $('#odsync-note'), lock = $('#odsync-lockrow'), now = $('#odsync-nowrow');
    if(note){
      note.textContent = k === 'locked'
        ? '이 기기에는 동기화 열쇠가 없습니다. 비밀번호를 한 번 넣어 켜 주세요.'
        : (k === 'error' ? ('동기화 오류 · ' + (msg || '') ) : ('같은 아이디로 들어간 다른 기기와 자동으로 맞춰집니다 · ' + v[1]));
    }
    if(lock) lock.style.display = (k === 'locked') ? '' : 'none';
    if(now) now.style.display = (k === 'locked' || k === 'off') ? 'none' : '';
  }

  function odCollect(){
    return { stores: G.stores, items: G.itemsMap, history: G.history, carts: G.carts, date: G.date };
  }

  function odApply(sec, val){
    if(sec === 'stores'){
      if(!Array.isArray(val)) return;
      if(val.length) G.stores = val;
      for(var i=0;i<G.stores.length;i++){ if(!Array.isArray(G.itemsMap[G.stores[i].id])) G.itemsMap[G.stores[i].id] = []; }
      var ok = false;
      for(var j=0;j<G.stores.length;j++){ if(G.stores[j].id === G.storeId) ok = true; }
      if(!ok){
        G.storeId = G.stores.length ? G.stores[0].id : null;
        LS.setRaw(KEY.store, G.storeId || '');
      }
      saveStores(); syncItems();
      if(G.storeId){ G.cart = G.carts[G.storeId] || G.cart; }
    } else if(sec === 'items'){
      if(val && typeof val === 'object'){ G.itemsMap = val; saveItems(); syncItems(); }
    } else if(sec === 'history'){
      if(Array.isArray(val)){ G.history = val; saveHistory(); }
    } else if(sec === 'carts'){
      if(val && typeof val === 'object'){
        G.carts = val;
        G.cart = (G.storeId && G.carts[G.storeId]) ? G.carts[G.storeId] : {};
        if(G.storeId) G.carts[G.storeId] = G.cart;
        saveCarts();
      }
    } else if(sec === 'date'){
      if(typeof val === 'string' && val){
        G.date = val; LS.setRaw(KEY.date, val);
        var el = $('#date-input'); if(el) el.value = val;
      }
    }
  }

  function odRepaint(n){
    try{
      /* 합쳐 온 장바구니를 화면 장바구니로 다시 잇는다 */
      if(G.storeId){ G.cart = G.carts[G.storeId] || G.cart; G.carts[G.storeId] = G.cart; }
      renderStoreSelect(); syncItems(); renderPills(); renderCatalog(); renderPhotos();
      renderItemRows(); renderHistory(); renderLastRow(); renderBar();
      window.__odErr = '';
    }catch(e){ window.__odErr = String((e && e.message) || e); }
    if(n > 0) toast('다른 기기에서 바뀐 내용 ' + n + '건을 반영했습니다');
  }

  function odPrepare(u, pw){
    if(!window.ODSync || !u){ return; }
    try{
      ODSync.init({
        url: OD_SYNC_URL, uid: u.id,
        adapter: { collect: odCollect, apply: odApply },
        onStatus: odStatus, onChange: odRepaint
      });
    }catch(e){ return; }
    var go = (pw && String(pw).length) ? ODSync.unlock(pw) : ODSync.unlockPortal();
    go.then(function(ok){
      if(ok) return ODSync.start();
      odStatus('locked');
      return false;
    }).catch(function(){ odStatus('locked'); });
  }

  /* ---------------- init ---------------- */
  window.__orderSync = {
    sync: function(){ return { state:SHEET_SYNC.state, at:SHEET_SYNC.at, error:SHEET_SYNC.error, dirty:LS.get(SYNC_DIRTY_KEY, false) === true }; },
    syncNow: syncUsersFromSheet,
    pushSheet: pushUsersToSheet,
    kcat: function(){ return LS.get(SYNC_KCAT_KEY, ''); },
    catOpen: function(){ return CAT.ok; },
    catKey: function(){ return CAT.ok ? CAT.key : ''; },
    itemCount: function(){ return DEFAULT_ITEMS.length; },
    odsync: function(){ return window.ODSync ? ODSync.state() : null; },
    odtext: function(){ return window.ODSync ? ODSync.text() : ''; },
    odpull: function(){ return window.ODSync ? ODSync.pull() : null; },
    oderr: function(){ return window.__odErr || ''; },
    gcart: function(){ return { store: G.storeId, n: Object.keys(G.cart).length, cart: G.cart, carts: G.carts[G.storeId] || null }; },
    odpush: function(){ return window.ODSync ? ODSync.push() : null; },
    creds: function(id){ var u = findUser(id); return u ? { salt:u.salt, hash:u.hash, sheetSalt:u.sheetSalt || '', hashes:u.sheetHashes || null } : null; }
  };

  function init(){
    var inv = handleInviteHash();                 // 초대 링크를 먼저 처리한다 (초대받은 새 기기에는 admin 계정을 만들지 않는다)
    usersDoc();                                   // 이 기기에 admin 계정이 있어야 하면 만든다
    var catSel = $('#fi-cat');
    if(catSel) catSel.innerHTML = ITEM_CATS.map(function(c){ return '<option>' + esc(c) + '</option>'; }).join('');
    var dl = $('#btn-load-defaults');
    if(dl) dl.textContent = '기본 품목 목록 불러오기 (' + CAT_COUNT + '개)';
    bind();
    bindAuth();

    var note = '';
    if(inv && inv.error){
      note = '초대 링크를 읽지 못했습니다. 관리자에게 새 링크를 받아 주세요.';
    } else if(inv && inv.added && inv.added.length){
      var names = inv.added.map(function(id){ var u = findUser(id); return u ? (u.name || id) : id; });
      note = '초대 링크로 ' + names.join(', ') + ' 계정을 이 기기에 넣었습니다. 비밀번호를 넣고 로그인하세요.';
      if(inv.added.length === 1) $('#login-id').value = inv.added[0];
    }

    var u = readSession() || readPortalSSO();
    /* 보안(2026-11-27): 서버 세션 토큰이 없거나 이 화면 권한이 없으면 포털 로그인으로 돌려보낸다 */
    var SEC = kdsec();
    if(SEC && !SEC.guard('order')) return;
    if(u && SEC && !SEC.session()){ clearSession(); u = null; }
    if(u){
      // 목록이 암호화되기 전에 쓰던 기기: 열쇠가 아직 없으면 한 번만 다시 로그인해서 열쇠를 받는다
      if(!CAT.ok && !unlockForUser(u, '')){
        showGate('새로 잠근 품목 목록을 열려면 비밀번호로 한 번만 다시 로그인해 주세요.');
        if(note) toast(note);
        return;
      }
      startApp(u);
      if(note) toast(note);
    } else {
      showGate(note);
    }
    // 공용 계정: 화면이 열리면 조용히 한 번 시트에서 계정을 받아 둔다
    if(!u) syncUsersFromSheet({ seed:false }).then(syncAfterApply);
  }

  if(document.readyState === 'loading'){ document.addEventListener('DOMContentLoaded', init); }
  else { init(); }
})();
