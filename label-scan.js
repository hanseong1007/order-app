/*! KdwLabelScan v1.1.0 — 경덕농수산 공용 「🏷️ 라벨 촬영 (품명·용량)」 모듈
 *  발주화면(order-app) · 창고재고(warehouse-wms) · 원물정보(raw-material) · 생산일지(production-log) 네 앱이 같은 파일을 쓴다.
 *  2026-12-23: 가운데 가이드 네모를 가로로 넓던 모양에서 세로로 긴 7:10 직사각형(가로 62%·세로 66%)으로 90° 회전.
 *
 *  ▸ APK 안(네이티브 Google ML Kit)
 *      window.KdwApp.scanLabel(콜백이름) 을 부르면 앱의 네이티브 라벨 촬영 화면(가운데 흰 가이드 네모)이 열리고,
 *      ML Kit 한국어 글자 인식 + 바코드 스캔 결과를 window[콜백이름](JSON문자열) 로 돌려준다.
 *      → 받은 줄(lines)을 아래 파서로 풀어 「인식 결과 확인·수정」 창을 띄운다.
 *  ▸ 일반 브라우저(휴대폰 웹·PC)
 *      가운데 흰 가이드 네모가 있는 카메라 화면에서 촬영(또는 앨범·파일 선택)
 *      → 가이드 영역만 잘라내고(흰 스티커 라벨이 보이면 그 부분까지 잘라) 무료 OCR(Tesseract.js, 한국어+영어)
 *      → 바코드는 BarcodeDetector 가 있으면 그것으로, 없으면 ZXing(내장 vendor/zxing.min.js)으로 읽는다.
 *      → 「인식 결과 확인·수정」 창 → 고른 값으로 callback(결과).
 *
 *  ▸ 파서 규칙(실제 라벨 사진 기준 — 2026-12-19 황태속살채 봉지 스티커)
 *      황태속살채                                  ← 제목(title)
 *      제품명:황태채   원산지:러시아                 ← productName / origin
 *      식품유형:건어포 / 성분:명태 100%              ← foodType / ingredients
 *      소비기한:2027년10월09일까지                   ← expiry (YYYY-MM-DD)
 *      내용량:100g                                   ← capacity
 *      8 809522 525853                               ← barcode → 8809522525853
 *
 *  의존: vendor/tesseract/* (tesseract.min.js·worker.min.js·tesseract-core-simd-lstm.wasm(.js)·lang/*.gz)
 *        vendor/zxing.min.js (앱에 이미 있거나 함께 둔다)
 */
(function (global) {
  'use strict';

  var VERSION = '1.1.0';
  var SCRIPT_BASE = (function () {
    try {
      var s = document.currentScript;
      if (s && s.src) return s.src.replace(/[^\/]+$/i, '');
    } catch (e) {}
    try {
      var p = String(location.pathname || '/').replace(/index\.html?$/i, '');
      if (p.charAt(p.length - 1) !== '/') p += '/';
      return location.origin + p;
    } catch (e2) {}
    return '';
  })();
  function asset(p) { return SCRIPT_BASE + p; }

  /* ══════════════════════════════════════════════════════════════════
     1. 글자 파싱 — 라벨 줄글 → {title, productName, capacity, expiry, origin, barcode, …}
     ══════════════════════════════════════════════════════════════════ */

  function toHalf(s) {
    return String(s == null ? '' : s)
      .replace(/[\uFF01-\uFF5E]/g, function (ch) { return String.fromCharCode(ch.charCodeAt(0) - 0xFEE0); })
      .replace(/\u3000/g, ' ');
  }
  function digits(s) { return toHalf(s).replace(/\D/g, ''); }
  function pad2(n) { n = String(n); return n.length < 2 ? '0' + n : n; }

  function cleanLine(s) {
    return toHalf(s)
      .replace(/[\u200b-\u200d\ufeff\u00a0]/g, ' ')
      .replace(/\s+/g, ' ')
      .replace(/^[\s|ㅣ•·"'“”‘’「」]+/, '')
      .replace(/[\s|ㅣ"'“”‘’「」]+$/, '')
      .trim();
  }

  /* 라벨 항목 이름들 (띄어쓰기·기호가 빠져도 알아보게 글자 사이 \s* 를 넣는다) */
  var KEY_DEFS = [
    ['productName', ['제품명', '상품명', '품명']],
    ['capacity', ['내용량', '내용 량', '중량', '정량', '규격', '포장단위']],
    ['expiryRaw', ['소비기한', '유통기한', '품질유지기한', '소비기한']],
    ['origin', ['원산지', '원료원산지', '제조국']],
    ['foodType', ['식품유형', '식품의유형', '류별']],
    ['ingredients', ['원료명및함량', '원료및함량', '원재료명', '성분']],
    ['maker', ['제조원', '제조자', '제조회사', '가공원', '업소명', '제조원·업소명']],
    ['importer', ['수입원', '수입자']],
    ['seller', ['소분/판매원', '소분판매원', '판매원', '소분원']],
    ['storage', ['보관방법', '보관조건']],
    ['returnInfo', ['교환및반품', '반품및교환', '교환처', '교환·반품']],
    ['reportNo', ['품목보고번호']],
    ['allergen', ['알레르기유발물질', '알레르기']],
    ['package', ['포장재질']],
    ['addr', ['주소', '소재지']],
    ['tel', ['전화번호', '전화', 'TEL']],
    ['madeDate', ['제조년월일', '제조연월일', '제조일자']]
  ];

  function comp(s) { return String(s || '').replace(/\s+/g, '').replace(/[·,\/]/g, ''); }

  var KEY_MAP = {};
  (function () {
    for (var i = 0; i < KEY_DEFS.length; i++) {
      var k = KEY_DEFS[i][0];
      for (var j = 0; j < KEY_DEFS[i][1].length; j++) {
        var n = comp(KEY_DEFS[i][1][j]);
        if (!KEY_MAP[n]) KEY_MAP[n] = k;
      }
    }
  })();

  function spacedKey(p) {
    return String(p).split('').map(function (ch) {
      if (ch === '/') return '\\s*[\\/·,]?\\s*';
      if (ch === ' ') return '\\s*';
      if (ch === '·') return '\\s*[·,]?\\s*';
      return ch.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\s*';
    }).join('');
  }

  var KEY_SRC = KEY_DEFS.map(function (d) { return d[1].map(spacedKey).join('|'); }).join('|');
  /* 줄 맨 앞이거나 앞에 구분(공백·쉼표 등)이 있고, 뒤에 : ; ； 가 붙은 것만 라벨 항목으로 본다 */
  var KEY_RE = new RegExp('(^|[\\s,;·\\/|\\-<>「」*※])(' + KEY_SRC + ')\\s*([:：;；])?\\s*', 'g');

  function cleanVal(v) {
    return String(v || '')
      .replace(/^[\s:：;；.\-·•|ㅣ_~]+/, '')
      .replace(/[\s:：;；.,·•\-_~]+$/, '')
      .trim();
  }

  function labelTokens(line) {
    var out = [], m;
    KEY_RE.lastIndex = 0;
    while ((m = KEY_RE.exec(line))) {
      if (m[0].length === 0) { KEY_RE.lastIndex++; continue; }
      var atStart = (m.index === 0);
      var hasColon = !!m[3];
      var kwNorm = comp(m[2]);
      var key = KEY_MAP[kwNorm];
      if (!key) continue;
      if (!atStart && !hasColon) continue;               /* 문장 속에 우연히 들어간 단어는 건너뜀 */
      out.push({ key: key, start: m.index + m[1].length, end: KEY_RE.lastIndex });
    }
    var res = [];
    for (var i = 0; i < out.length; i++) {
      var v = line.slice(out[i].end, i + 1 < out.length ? out[i + 1].start : line.length);
      res.push({ key: out[i].key, value: cleanVal(v) });
    }
    return res;
  }

  function ymd(y, mo, d) {
    y = +y; mo = +mo; d = +d;
    if (!(y >= 2000 && y <= 2100 && mo >= 1 && mo <= 12 && d >= 1 && d <= 31)) return '';
    return y + '-' + pad2(mo) + '-' + pad2(d);
  }

  function parseDateText(t) {
    if (!t) return '';
    var s = toHalf(t).replace(/\s+/g, '');
    var m = /(20\d{2})\s*[년.\-\/]\s*(\d{1,2})\s*[월.\-\/]\s*(\d{1,2})/.exec(s);
    if (m) return ymd(m[1], m[2], m[3]);
    m = /(20\d{2})(\d{2})(\d{2})/.exec(s);
    if (m) return ymd(m[1], m[2], m[3]);
    return '';
  }

  function normUnit(u) {
    var l = String(u || '').toLowerCase();
    if (l === 'l' || l === 'ℓ') return 'L';
    if (l === 'kg' || l === 'g' || l === 'mg' || l === 'ml' || l === 'oz') return l;
    return u;
  }

  function parseCapacity(text) {
    var s = toHalf(text || '').replace(/\s+/g, ' ');
    if (!s) return '';
    var m = /(\d{1,4}(?:[.,]\d{1,2})?)\s*(kg|g|mg|ml|l|ℓ|oz|개|봉|팩|입|포|박스|매|캔|병)(?![가-힣A-Za-z])/i.exec(s);
    if (!m) {
      /* 숫자 뒤에 단위가 붙어 있지 않아도 "100 g" 처럼 공백이 있으면 위에서 잡힌다 */
      return '';
    }
    return m[1].replace(',', '.') + normUnit(m[2]);
  }

  function findCapacityInLines(lines) {
    for (var i = 0; i < lines.length; i++) {
      var s = toHalf(lines[i]);
      if (/%/.test(s)) continue;
      if (/TEL|FAX/i.test(s)) continue;
      var m = /(?:^|[^\d])(\d{1,4}(?:[.,]\d{1,2})?)\s*(kg|g|mg|ml|l|ℓ|oz|개|봉|팩|입|포|박스|매|캔|병)/i.exec(s);
      if (m) return m[1].replace(',', '.') + normUnit(m[2]);
    }
    return '';
  }

  function ean13Valid(d) {
    if (!/^\d{13}$/.test(d)) return false;
    var sum = 0;
    for (var i = 0; i < 12; i++) sum += (+d.charAt(i)) * (i % 2 ? 3 : 1);
    return (10 - (sum % 10)) % 10 === (+d.charAt(12));
  }
  function ean8Valid(d) {
    if (!/^\d{8}$/.test(d)) return false;
    var sum = 0;
    for (var i = 0; i < 7; i++) sum += (+d.charAt(i)) * (i % 2 ? 3 : 1);
    return (10 - (sum % 10)) % 10 === (+d.charAt(7));
  }
  function normalizeBarcode(raw) {
    var d = digits(raw);
    if (d.length === 12 && ean13Valid('0' + d)) return '0' + d;
    return d;
  }
  function barcodeLooksValid(code) {
    var d = digits(code);
    if (d.length === 13) return ean13Valid(d);
    if (d.length === 12) return ean13Valid('0' + d);
    if (d.length === 8) return ean8Valid(d);
    return d.length >= 8 && d.length <= 14;
  }

  /* 글자 줄에서 바코드 숫자 찾기 — "8 809522 525853" 처럼 끊어 쓴 EAN-13 포함 */
  function findBarcodeInLines(lines) {
    var best = '', bestScore = 0;
    for (var i = 0; i < lines.length; i++) {
      var t = toHalf(lines[i])
        .replace(/[OoQ]/g, '0').replace(/[Il|]/g, '1').replace(/[Ss]/g, '5').replace(/[B]/g, '8');
      var clean = t.replace(/[^\d\s\-]/g, ' ');
      var parts = clean.match(/\d[\d\s\-]{7,22}\d/g) || [];
      for (var j = 0; j < parts.length; j++) {
        var d = parts[j].replace(/\D/g, '');
        var cand = '', score = 0;
        if (d.length === 13 && ean13Valid(d)) { cand = d; score = 4; }
        else if (d.length === 12 && ean13Valid('0' + d)) { cand = '0' + d; score = 3; }
        else if (d.length === 8 && ean8Valid(d)) { cand = d; score = 2; }
        else if (d.length === 13) { cand = d; score = 1; }
        if (score > bestScore) { best = cand; bestScore = score; }
      }
    }
    return best;
  }

  function isTitleCandidate(ln) {
    var s = cleanLine(ln);
    if (s.length < 2 || s.length > 20) return false;
    if (/[:：;；]/.test(s)) return false;
    if (/\d/.test(s)) return false;
    if (/[A-Za-z]{3,}/.test(s)) return false;
    if (/(농수산|수산|유통|상회|상사|식품|주식회사|\(주\)|㈜|경덕|TEL|FAX|www|\.com|까지|하세요|합니다|제품|생산|포장|원료|유한|공사)/i.test(s)) return false;
    var h = s.replace(/\s+/g, '');
    if (h.length < 2) return false;
    var hangul = (h.match(/[가-힣]/g) || []).length;
    return hangul >= 2 && hangul >= h.length * 0.7;
  }

  function pickTitle(lines, labelLineIdx, valueLine) {
    var isLabel = {};
    for (var li = 0; li < labelLineIdx.length; li++) isLabel[labelLineIdx[li]] = 1;
    var first = -1;
    for (var i = 0; i < labelLineIdx.length; i++) {
      if (labelLineIdx[i] > 0) { first = labelLineIdx[i]; break; }
    }
    var pool = first > 0 ? lines.slice(0, first) : lines.slice(0, Math.min(lines.length, 6));
    var picks = [];
    for (var j = 0; j < pool.length; j++) {
      if (isLabel[j] || (valueLine && valueLine[j])) continue;   /* 라벨 항목 줄·그 값 줄은 제목이 아니다 */
      if (isTitleCandidate(pool[j])) picks.push(pool[j]);
    }
    if (!picks.length && first > 0) {
      picks = lines.filter(function (ln, k) {
        return !isLabel[k] && !(valueLine && valueLine[k]) && isTitleCandidate(ln);
      });
    }
    return picks.length ? cleanLine(picks[picks.length - 1]) : '';
  }

  /**
   * 라벨 글자 줄 → 결과.
   * @param {string[]|string} linesOrText  ML Kit·Tesseract 이 읽은 줄(또는 줄바꿈 글자)
   * @param {string} engineBarcode  바코드 인식기(ML Kit·ZXing·BarcodeDetector)가 읽은 숫자(있으면 이걸 우선)
   */
  function parseLabel(linesOrText, engineBarcode) {
    var rawLines = [];
    if (Object.prototype.toString.call(linesOrText) === '[object Array]') {
      for (var a = 0; a < linesOrText.length; a++) rawLines.push(String(linesOrText[a] == null ? '' : linesOrText[a]));
    } else {
      rawLines = String(linesOrText == null ? '' : linesOrText).split(/\r?\n/);
    }
    var lines = [];
    for (var b = 0; b < rawLines.length; b++) {
      var cl = cleanLine(rawLines[b]);
      if (cl) lines.push(cl);
    }

    var fields = {};
    var labelIdx = [];
    var valueLine = {};
    var pendingKey = '';
    for (var i = 0; i < lines.length; i++) {
      var toks = labelTokens(lines[i]);
      if (!toks.length) {
        if (pendingKey && !fields[pendingKey]) {
          var cand = cleanVal(lines[i]);
          if (cand && cand.length <= 60 && digits(cand).length < 8) {
            fields[pendingKey] = cand;
            valueLine[i] = 1;
          }
        }
        pendingKey = '';
        continue;
      }
      labelIdx.push(i);
      for (var j = 0; j < toks.length; j++) {
        var t = toks[j];
        if (t.value) {
          if (!fields[t.key]) fields[t.key] = t.value;
          pendingKey = '';
        } else if (!fields[t.key]) {
          pendingKey = t.key;
        } else {
          pendingKey = '';
        }
      }
    }

    /* ── 소비기한 ── */
    var expiryRaw = fields.expiryRaw || '';
    var expiry = parseDateText(expiryRaw);
    if (!expiry) {
      /* 라벨 줄이 아니라도 본문 어딘가에 "2027년10월09일" 처럼 있으면 찾아본다 */
      for (var e = 0; e < lines.length; e++) {
        if (/(소비|유통|기한|까지)/.test(lines[e])) {
          var d2 = parseDateText(lines[e]);
          if (d2) { expiry = d2; break; }
        }
      }
    }
    if (!expiry) {
      for (var e2 = 0; e2 < lines.length; e2++) {
        var d3 = parseDateText(lines[e2]);
        if (d3) { expiry = d3; break; }
      }
    }

    /* ── 규격·용량 ── */
    var capacity = parseCapacity(fields.capacity || '');
    if (!capacity) capacity = parseCapacity(fields.productName || '');
    if (!capacity) capacity = findCapacityInLines(lines);
    if (!capacity && fields.capacity) {
      /* 사진 오른쪽이 잘려 "100g"의 g 가 안 보이는 경우처럼 숫자만 남았으면 그 값을 보여 준다 */
      var numOnly = toHalf(fields.capacity).replace(/[^0-9.,a-zA-Z가-힣]/g, '');
      if (/^\d{1,4}(?:[.,]\d+)?\s*[a-zA-Z가-힣]{0,2}$/.test(numOnly)) capacity = numOnly.replace(/\s+/g, '');
    }

    /* ── 바코드 ── */
    var barcode = '';
    var engineDigits = digits(engineBarcode);
    if (engineDigits.length >= 8 && engineDigits.length <= 14) barcode = engineDigits;
    if (!barcode) barcode = findBarcodeInLines(lines);

    /* ── 품명·제목 ── */
    var productName = cleanVal(fields.productName || '');
    var title = pickTitle(lines, labelIdx.length ? labelIdx : [0], valueLine);
    if (!productName && title) {
      var m2 = /^([가-힣A-Za-z0-9]+)\s*(?:(\d+(?:\.\d+)?\s*(?:kg|g|ml|L|개|봉|팩|입))?)$/.exec(title);
      if (m2) productName = '';
    }

    var madeRaw = fields.madeDate || '';
    var out = {
      title: title,
      productName: productName,
      capacity: capacity,
      expiry: expiry,
      expiryRaw: expiryRaw,
      origin: cleanVal(fields.origin || ''),
      barcode: barcode,
      barcodeValid: barcode ? barcodeLooksValid(barcode) : false,
      foodType: cleanVal(fields.foodType || ''),
      ingredients: cleanVal(fields.ingredients || ''),
      maker: cleanVal(fields.maker || ''),
      importer: cleanVal(fields.importer || ''),
      seller: cleanVal(fields.seller || ''),
      storage: cleanVal(fields.storage || ''),
      returnInfo: cleanVal(fields.returnInfo || ''),
      reportNo: cleanVal(fields.reportNo || ''),
      allergen: cleanVal(fields.allergen || ''),
      package: cleanVal(fields.package || ''),
      addr: cleanVal(fields.addr || ''),
      tel: cleanVal(fields.tel || ''),
      madeDate: parseDateText(madeRaw) || madeRaw,
      lines: lines,
      rawText: lines.join('\n')
    };
    out.name = out.title || out.productName || '';
    out.fieldCount = labelIdx.length;
    return out;
  }

  /* ══════════════════════════════════════════════════════════════════
     2. 작은 도구 — 요소·스타일·토스트
     ══════════════════════════════════════════════════════════════════ */

  var CSS = '' +
    '.kdls-mask{position:fixed;inset:0;z-index:4000;background:rgba(8,20,14,.62);display:flex;align-items:center;justify-content:center;padding:10px;box-sizing:border-box;font-family:inherit;line-height:1.4}' +
    '.kdls-sheet{background:#fff;color:#15231c;width:100%;max-width:480px;max-height:97vh;overflow:auto;border-radius:18px;box-shadow:0 18px 50px rgba(0,0,0,.35);display:flex;flex-direction:column}' +
    '.kdls-head{display:flex;align-items:center;gap:8px;padding:12px 14px;border-bottom:1px solid #e3ebe6;position:sticky;top:0;background:#fff;z-index:6}' +
    '.kdls-head b{font-size:15px;flex:1;min-width:0;line-height:1.3}' +
    '.kdls-head .kdls-sub{font-weight:600;font-size:11.5px;color:#5b6f65;margin-left:4px}' +
    '.kdls-x{border:0;background:#eef3f0;color:#345;border-radius:9px;height:32px;padding:0 11px;font-size:12.5px;font-weight:700;cursor:pointer}' +
    '.kdls-body{padding:12px 14px}' +
    '.kdls-stage{position:relative;background:#0a120e;border-radius:14px;overflow:hidden;aspect-ratio:3/4;max-height:58vh;margin:0 auto;width:100%;min-height:220px}' +
    '.kdls-stage video{position:absolute;inset:0;width:100%;height:100%;object-fit:cover;display:block}' +
    /* 가이드 네모 — 세로로 긴 7:10 직사각형(무대 3:4 안에서 가로 62%·세로 66%), 화면 가운데.
       APK 네이티브 LabelScanActivity 의 GUIDE_L/T/R/B(0.19/0.17/0.81/0.83)와 같은 비율. */
    '.kdls-guide{position:absolute;left:19%;right:19%;top:17%;bottom:17%;border:3px solid #fff;border-radius:12px;box-shadow:0 0 0 9999px rgba(0,0,0,.5);pointer-events:none;box-sizing:border-box}' +
    '.kdls-guide i{position:absolute;width:20px;height:20px;border:4px solid #4fe0b4;border-radius:5px;box-sizing:border-box}' +
    '.kdls-guide i:nth-child(1){left:-5px;top:-5px;border-right:0;border-bottom:0}' +
    '.kdls-guide i:nth-child(2){right:-5px;top:-5px;border-left:0;border-bottom:0}' +
    '.kdls-guide i:nth-child(3){left:-5px;bottom:-5px;border-right:0;border-top:0}' +
    '.kdls-guide i:nth-child(4){right:-5px;bottom:-5px;border-left:0;border-top:0}' +
    '.kdls-guide span{position:absolute;left:50%;transform:translateX(-50%);top:-27px;white-space:nowrap;background:#fff;color:#15231c;font-size:11px;font-weight:800;padding:3px 9px;border-radius:999px;max-width:none;overflow:hidden;text-overflow:ellipsis}' +
    '.kdls-fb{position:absolute;inset:0;display:none;align-items:center;justify-content:center;text-align:center;color:#fff;font-size:12.5px;line-height:1.5;padding:16px}' +
    '.kdls-stage.off video,.kdls-stage.off .kdls-guide{display:none}' +
    '.kdls-stage.off .kdls-fb{display:flex}' +
    '.kdls-pill{position:absolute;left:8px;bottom:8px;background:rgba(0,0,0,.62);color:#fff;font-size:11.5px;font-weight:800;padding:4px 9px;border-radius:999px;max-width:calc(100% - 16px);pointer-events:none}' +
    '.kdls-pill:empty{display:none}' +
    '.kdls-proc{position:absolute;inset:0;background:rgba(6,16,12,.78);color:#fff;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:9px;font-size:13px;font-weight:700;text-align:center;padding:16px;z-index:5}' +
    '.kdls-proc[hidden]{display:none}' +
    '.kdls-spin{width:30px;height:30px;border:3px solid rgba(255,255,255,.3);border-top-color:#4fe0b4;border-radius:50%;animation:kdls-rot .8s linear infinite}' +
    '@keyframes kdls-rot{to{transform:rotate(360deg)}}' +
    '.kdls-msg{margin:8px 2px 0;font-size:12.5px;color:#345;line-height:1.45;min-height:18px}' +
    '.kdls-btns{display:flex;gap:8px;margin-top:10px}' +
    '.kdls-btn{flex:1;display:inline-flex;align-items:center;justify-content:center;gap:6px;height:46px;border-radius:12px;border:1.5px solid #cfdad4;background:#fff;color:#15231c;font-size:14px;font-weight:800;cursor:pointer;text-align:center;padding:0 10px;box-sizing:border-box;margin:0}' +
    '.kdls-btn.primary{background:#1b7a5a;border-color:#1b7a5a;color:#fff}' +
    '.kdls-btn:disabled{opacity:.45}' +
    '.kdls-note{font-size:11px;color:#6a7f75;margin:9px 2px 0;line-height:1.45}' +
    '.kdls-field{margin:8px 0 0}' +
    '.kdls-field label{display:block;font-size:12px;font-weight:800;color:#39504a;margin:0 0 4px}' +
    '.kdls-field input{width:100%;box-sizing:border-box;height:42px;border:1.5px solid #cfdad4;border-radius:10px;padding:0 10px;font-size:15px;font-weight:600;color:#15231c;background:#fff;margin:0}' +
    '.kdls-grid2{display:grid;grid-template-columns:1fr 1fr;gap:8px}' +
    '.kdls-chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:6px}' +
    '.kdls-chip{border:1px solid #cfe0d8;background:#f2f8f5;color:#1b6a50;border-radius:999px;padding:4px 10px;font-size:11.5px;font-weight:800;cursor:pointer}' +
    '.kdls-chip.on{background:#1b7a5a;color:#fff;border-color:#1b7a5a}' +
    '.kdls-match{margin-top:8px;font-size:12px;font-weight:700;color:#1b6a50;background:#eef8f3;border:1px solid #bfe0d2;border-radius:9px;padding:6px 9px;display:none}' +
    '.kdls-expnote{margin-top:4px;font-size:11px;color:#6a7f75}' +
    '.kdls-raw{margin-top:10px;font-size:11.5px;color:#5b6f65}' +
    '.kdls-raw summary{cursor:pointer;font-weight:700}' +
    '.kdls-raw pre{margin:6px 0 0;white-space:pre-wrap;word-break:break-all;font-size:11px;background:#f4f7f5;border:1px solid #dde7e1;border-radius:8px;padding:8px;max-height:180px;overflow:auto;color:#2a3b34}' +
    '.kdls-foot{display:flex;gap:8px;padding:10px 14px 14px;position:sticky;bottom:0;background:#fff;border-top:1px solid #e3ebe6}';

  function injectStyle() {
    if (document.getElementById('kdls-style')) return;
    var st = document.createElement('style');
    st.id = 'kdls-style';
    st.textContent = CSS;
    document.head.appendChild(st);
  }

  var seq = 0;
  function validCbName(n) { return /^[A-Za-z_$][A-Za-z0-9_$.]*$/.test(n); }

  /* ══════════════════════════════════════════════════════════════════
     3. 캔버스 도구 — 자르기 · 흰 스티커 찾기 · OCR용 전처리
     ══════════════════════════════════════════════════════════════════ */

  function clampRect(r, W, H) {
    var x = Math.max(0, Math.round(r.x)), y = Math.max(0, Math.round(r.y));
    var x2 = Math.min(W, Math.round(r.x + r.w)), y2 = Math.min(H, Math.round(r.y + r.h));
    return { x: x, y: y, w: Math.max(1, x2 - x), h: Math.max(1, y2 - y) };
  }

  function cropCanvas(src, rect, targetW) {
    var r = clampRect(rect, src.width, src.height);
    var out = document.createElement('canvas');
    var sw = r.w, sh = r.h;
    var sc = 1;
    if (targetW) sc = Math.max(0.2, targetW / sw);
    out.width = Math.max(1, Math.round(sw * sc));
    out.height = Math.max(1, Math.round(sh * sc));
    var ctx = out.getContext('2d');
    ctx.imageSmoothingEnabled = true;
    if (ctx.imageSmoothingQuality) ctx.imageSmoothingQuality = 'high';
    ctx.drawImage(src, r.x, r.y, sw, sh, 0, 0, out.width, out.height);
    return out;
  }

  function imageToCanvas(img, maxSide) {
    var w = img.naturalWidth || img.width, h = img.naturalHeight || img.height;
    var sc = Math.min(1, (maxSide || 1800) / Math.max(w, h));
    var cv = document.createElement('canvas');
    cv.width = Math.max(1, Math.round(w * sc));
    cv.height = Math.max(1, Math.round(h * sc));
    cv.getContext('2d').drawImage(img, 0, 0, cv.width, cv.height);
    return cv;
  }

  /* 흰 스티커 라벨 영역 찾기 — 봉지 배경·붓글씨를 피해 스티커만 잘라 OCR 하려는 것.
     아주 작게 줄여서(가로 160칸) 흰 픽셀 덩어리를 찾고, 글자 때문에 갈라진 틈은 한 번 닫아(close) 준다. */
  function findWhiteLabelRect(cv) {
    var W = Math.min(160, cv.width);
    var H = Math.max(1, Math.round(W * cv.height / cv.width));
    var sm = document.createElement('canvas');
    sm.width = W; sm.height = H;
    var sctx = sm.getContext('2d', { willReadFrequently: true });
    sctx.drawImage(cv, 0, 0, W, H);
    var data;
    try { data = sctx.getImageData(0, 0, W, H).data; } catch (e) { return null; }
    var N = W * H;
    var white = new Uint8Array(N);
    for (var i = 0; i < N; i++) {
      var r = data[i * 4], g = data[i * 4 + 1], b = data[i * 4 + 2];
      var mx = Math.max(r, g, b), mn = Math.min(r, g, b);
      white[i] = (mn >= 168 && (mx - mn) <= 62) ? 1 : 0;
    }
    /* 닫기(팽창→침식): 글자 줄 때문에 끊긴 흰 덩어리를 이어 준다 */
    function morph(src, dilate) {
      var out = new Uint8Array(N);
      for (var y = 0; y < H; y++) {
        for (var x = 0; x < W; x++) {
          var on = 0;
          for (var dy = -1; dy <= 1 && !on; dy++) {
            for (var dx = -1; dx <= 1; dx++) {
              var xx = x + dx, yy = y + dy;
              if (xx < 0 || yy < 0 || xx >= W || yy >= H) { if (!dilate) { on = 0; break; } continue; }
              var v = src[yy * W + xx];
              if (dilate ? v : !v) { on = 1; break; }
            }
          }
          out[y * W + x] = on;
        }
      }
      return out;
    }
    var closed = white;
    for (var pass = 0; pass < 2; pass++) closed = morph(morph(closed, 1), 0);

    var seen = new Uint8Array(N), best = null;
    var stack = new Int32Array(N);
    for (var s = 0; s < N; s++) {
      if (!closed[s] || seen[s]) continue;
      var top = 0; stack[top++] = s; seen[s] = 1;
      var area = 0, minx = W, maxx = 0, miny = H, maxy = 0, wcount = 0;
      while (top > 0) {
        var p = stack[--top];
        var px = p % W, py = (p / W) | 0;
        area++;
        if (white[p]) wcount++;
        if (px < minx) minx = px; if (px > maxx) maxx = px;
        if (py < miny) miny = py; if (py > maxy) maxy = py;
        var nb = [p - 1, p + 1, p - W, p + W];
        for (var k = 0; k < 4; k++) {
          var q = nb[k];
          if (q < 0 || q >= N) continue;
          if (k === 0 && px === 0) continue;
          if (k === 1 && px === W - 1) continue;
          if (!closed[q] || seen[q]) continue;
          seen[q] = 1; stack[top++] = q;
        }
      }
      var bw = maxx - minx + 1, bh = maxy - miny + 1;
      var bbox = bw * bh;
      var fill = area / bbox;
      var ar = bw / bh;
      if (area < N * 0.015) continue;                 /* 너무 작은 흰 점은 무시 */
      if (fill < 0.42) continue;                      /* 네모꼴이 아님 */
      if (ar < 0.35 || ar > 6) continue;              /* 라벨 모양(세로로 긴 네모 0.35~ · 가로로 긴 네모 ~6) */
      if (bw < W * 0.18) continue;
      if (wcount / area < 0.30) continue;             /* 실제 흰 픽셀이 너무 적으면 배경 하이라이트 */
      if (!best || area > best.area) best = { minx: minx, miny: miny, maxx: maxx, maxy: maxy, area: area };
    }
    if (!best) return null;
    var pad = 0.025;
    var fx = best.minx / W - pad, fy = best.miny / H - pad;
    var fx2 = (best.maxx + 1) / W + pad, fy2 = (best.maxy + 1) / H + pad;
    fx = Math.max(0, fx); fy = Math.max(0, fy); fx2 = Math.min(1, fx2); fy2 = Math.min(1, fy2);
    return clampRect({ x: fx * cv.width, y: fy * cv.height, w: (fx2 - fx) * cv.width, h: (fy2 - fy) * cv.height },
      cv.width, cv.height);
  }

  /* OCR 하기 좋게: 회색조 + 명암 늘이기 + 이진화(검은 글씨 / 흰 바탕) */
  function prepForOcr(srcCanvas, targetW) {
    var w = srcCanvas.width, h = srcCanvas.height;
    var sc = targetW ? Math.max(0.2, targetW / w) : 1;
    var cw = Math.max(1, Math.round(w * sc)), ch = Math.max(1, Math.round(h * sc));
    var cv = document.createElement('canvas');
    cv.width = cw; cv.height = ch;
    var ctx = cv.getContext('2d', { willReadFrequently: true });
    ctx.imageSmoothingEnabled = true;
    if (ctx.imageSmoothingQuality) ctx.imageSmoothingQuality = 'high';
    ctx.drawImage(srcCanvas, 0, 0, cw, ch);
    try {
      var img = ctx.getImageData(0, 0, cw, ch);
      var d = img.data, n = cw * ch;
      var gray = new Uint8Array(n);
      var min = 255, max = 0;
      for (var i = 0; i < n; i++) {
        var g = (d[i * 4] * 0.299 + d[i * 4 + 1] * 0.587 + d[i * 4 + 2] * 0.114) | 0;
        gray[i] = g;
        if (g < min) min = g;
        if (g > max) max = g;
      }
      var span = Math.max(1, max - min);
      var stretch = span < 215;
      for (var j = 0; j < n; j++) {
        var v = stretch ? (gray[j] - min) * 255 / span : gray[j];
        var val = v < 150 ? 0 : 255;
        var p = j * 4;
        d[p] = d[p + 1] = d[p + 2] = val; d[p + 3] = 255;
      }
      ctx.putImageData(img, 0, 0);
    } catch (e) { /* 픽셀 처리를 못해도 원본 그림으로 계속 */ }
    return cv;
  }

  /* ══════════════════════════════════════════════════════════════════
     4. 바코드 — BarcodeDetector(있으면) → ZXing(내장 파일)
     ══════════════════════════════════════════════════════════════════ */

  var zxLoading = null, zxReader = null, zxHints = null;
  function ensureZX() {
    if (global.ZXing && global.ZXing.MultiFormatReader) return Promise.resolve(true);
    if (zxLoading) return zxLoading;
    zxLoading = new Promise(function (res) {
      var srcs = [asset('vendor/zxing.min.js')];
      if (asset('') !== '/') srcs.push('/order-app/vendor/zxing.min.js');
      var i = 0;
      (function next() {
        if (i >= srcs.length) { zxLoading = null; res(false); return; }
        var s = document.createElement('script');
        s.src = srcs[i++]; s.async = true;
        s.onload = function () { zxLoading = null; res(!!(global.ZXing && global.ZXing.MultiFormatReader)); };
        s.onerror = function () { next(); };
        document.head.appendChild(s);
      })();
    });
    return zxLoading;
  }
  function zxDecodeCanvas(cv) {
    var Z = global.ZXing;
    if (!Z || !Z.MultiFormatReader) return '';
    try {
      if (!zxReader) {
        var hints = new Map();
        hints.set(Z.DecodeHintType.POSSIBLE_FORMATS, [Z.BarcodeFormat.EAN_13, Z.BarcodeFormat.EAN_8, Z.BarcodeFormat.UPC_A,
          Z.BarcodeFormat.UPC_E, Z.BarcodeFormat.CODE_128, Z.BarcodeFormat.CODE_39, Z.BarcodeFormat.QR_CODE, Z.BarcodeFormat.ITF]);
        hints.set(Z.DecodeHintType.TRY_HARDER, true);
        zxReader = new Z.MultiFormatReader();
        zxReader.setHints(hints);
        zxHints = hints;
      }
      var lum = new Z.HTMLCanvasElementLuminanceSource(cv);
      var bmp = new Z.BinaryBitmap(new Z.HybridBinarizer(lum));
      var res = zxReader.decode(bmp, zxHints);
      var txt = res ? String(res.getText() || '').replace(/\s+/g, '') : '';
      return txt;
    } catch (e) { return ''; }
  }
  function detectorDecodeCanvas(det, cv) {
    return new Promise(function (res) {
      var p;
      try { p = det.detect(cv); } catch (e) { return res(''); }
      Promise.resolve(p).then(function (list) {
        if (list && list.length) {
          for (var i = 0; i < list.length; i++) {
            var v = String(list[i].rawValue == null ? '' : list[i].rawValue).replace(/\s+/g, '');
            if (digits(v).length >= 8) return res(v);
          }
        }
        res('');
      }, function () { res(''); });
    });
  }

  /* 여러 후보 그림(전체·라벨 영역·아래쪽 띠)에서 바코드를 읽는다 */
  function decodeBarcodeFrom(canvases) {
    var det = null;
    try {
      if ('BarcodeDetector' in window) {
        det = new window.BarcodeDetector({ formats: ['ean_13', 'ean_8', 'upc_a', 'upc_e', 'code_128', 'code_39', 'qr_code', 'itf'] });
      }
    } catch (e) { det = null; }

    var chain = Promise.resolve('');
    canvases.forEach(function (cv) {
      chain = chain.then(function (found) {
        if (found) return found;
        if (!cv || !cv.width) return '';
        return (det ? detectorDecodeCanvas(det, cv) : Promise.resolve(''))
          .catch(function () { return ''; })
          .then(function (code) {
            if (code && digits(code).length >= 8) return code;
            return ensureZX().then(function (ok) {
              if (!ok) return '';
              var z = zxDecodeCanvas(cv);
              if (z && digits(z).length >= 8) return z;
              return '';
            });
          });
      });
    });
    return chain;
  }

  /* ══════════════════════════════════════════════════════════════════
     5. OCR — Tesseract.js (무료 · 이 기기 안에서만)
     ══════════════════════════════════════════════════════════════════ */

  var ocrWorker = null, ocrLoading = null, ocrProgress = null;

  function loadScript(src) {
    return new Promise(function (res, rej) {
      var s = document.createElement('script');
      s.src = src; s.async = true;
      s.onload = function () { res(); };
      s.onerror = function () { rej(new Error('OCR 프로그램을 불러오지 못했습니다')); };
      document.head.appendChild(s);
    });
  }

  function getOcrWorker() {
    if (ocrWorker) return Promise.resolve(ocrWorker);
    if (ocrLoading) return ocrLoading;
    var start = Promise.resolve();
    if (!global.Tesseract) start = loadScript(asset('vendor/tesseract/tesseract.min.js'));
    ocrLoading = start.then(function () {
      return global.Tesseract.createWorker('kor+eng', 1, {
        workerPath: asset('vendor/tesseract/worker.min.js'),
        corePath: asset('vendor/tesseract/'),
        langPath: asset('vendor/tesseract/lang'),
        gzip: true,
        logger: function (m) {
          if (!ocrProgress || !m) return;
          var st = String(m.status || '');
          if (/recognizing|loading language|initializing|loading tesseract/i.test(st)) {
            ocrProgress(st, Number(m.progress) || 0);
          }
        }
      });
    }).then(function (w) {
      return w.setParameters({ preserve_interword_spaces: '1', tessedit_pageseg_mode: '6' }).catch(function () {}).then(function () {
        ocrWorker = w; ocrLoading = null; return w;
      });
    }, function (err) { ocrLoading = null; throw err; });
    return ocrLoading;
  }

  function ocrLinesFrom(data) {
    var out = [];
    if (data) {
      if (data.lines && data.lines.length) {
        for (var i = 0; i < data.lines.length; i++) {
          var t = cleanLine(data.lines[i].text || '');
          if (t) out.push(t);
        }
      }
      if (!out.length && data.text) {
        var parts = String(data.text).split(/\r?\n/);
        for (var j = 0; j < parts.length; j++) {
          var s = cleanLine(parts[j]);
          if (s) out.push(s);
        }
      }
    }
    return out;
  }

  /* ══════════════════════════════════════════════════════════════════
     6. 네이티브 다리(APK) — KdwApp.scanLabel(callbackName)
     ══════════════════════════════════════════════════════════════════ */

  function hasNative() {
    try { return !!(global.KdwApp && typeof global.KdwApp.scanLabel === 'function'); } catch (e) { return false; }
  }

  function scanNative(opts, cb) {
    injectStyle();
    var cbName = '__kdlsNative_' + (++seq) + '_' + Date.now();
    if (!validCbName(cbName)) cbName = '__kdlsNativeCb';
    var done = false;
    var wait = document.createElement('div');
    wait.className = 'kdls-mask';
    wait.innerHTML = '<div class="kdls-sheet" style="max-width:340px"><div class="kdls-body" style="text-align:center;padding:22px 16px">' +
      '<div class="kdls-spin" style="margin:0 auto 10px;border-color:rgba(20,60,45,.2);border-top-color:#1b7a5a"></div>' +
      '<b style="font-size:14px">앱 카메라(ML Kit)로 라벨을 읽는 중…</b>' +
      '<p class="kdls-note">가이드 네모 안에 흰색 스티커 라벨을 맞춰 주세요.</p></div></div>';
    document.body.appendChild(wait);
    function cleanup() { try { delete global[cbName]; } catch (e) { global[cbName] = undefined; } if (wait.parentNode) wait.parentNode.removeChild(wait); }
    global[cbName] = function (payload) {
      if (done) return;
      done = true;
      cleanup();
      var j = {};
      try { j = typeof payload === 'string' ? JSON.parse(payload) : (payload || {}); } catch (e) { j = {}; }
      if (!j || j.cancelled || j.cancel) { cb(null); return; }
      if (j.error) { cb(null, String(j.error)); return; }
      var lines = (Object.prototype.toString.call(j.lines) === '[object Array]') ? j.lines : String(j.text || '').split(/\r?\n/);
      var res = parseLabel(lines, j.barcode || '');
      res.source = 'mlkit';
      openResult(res, opts || {}, cb);
    };
    try {
      global.KdwApp.scanLabel(cbName);
    } catch (e) {
      done = true; cleanup();
      cb(null, '앱 카메라를 열지 못했습니다 · ' + ((e && e.message) || ''));
    }
  }

  /* ══════════════════════════════════════════════════════════════════
     7. 결과 확인·수정 창
     ══════════════════════════════════════════════════════════════════ */

  function openResult(res, opts, cb) {
    injectStyle();
    var root = document.createElement('div');
    root.className = 'kdls-mask';
    root.setAttribute('role', 'dialog');
    root.setAttribute('aria-modal', 'true');
    root.setAttribute('aria-label', '라벨 인식 결과');
    root.innerHTML = '' +
      '<div class="kdls-sheet">' +
        '<div class="kdls-head"><b>🏷️ 라벨 인식 결과 <span class="kdls-sub">' + (res.source === 'mlkit' ? 'ML Kit' : '이 기기 OCR') + '</span></b>' +
          '<button type="button" class="kdls-x" data-kdls="cancel">취소</button></div>' +
        '<div class="kdls-body">' +
          '<p class="kdls-msg" data-kdls="tip">읽어 들인 값을 확인하고 고친 뒤 [이 값으로 채우기]를 누르세요.</p>' +
          '<div class="kdls-field"><label for="kdls-r-name">품명</label>' +
            '<input id="kdls-r-name" type="text" autocomplete="off" placeholder="품명"></div>' +
          '<div class="kdls-chips" data-kdls="chips"></div>' +
          '<div class="kdls-grid2">' +
            '<div class="kdls-field"><label for="kdls-r-cap">규격·용량</label>' +
              '<input id="kdls-r-cap" type="text" autocomplete="off" placeholder="예: 100g"></div>' +
            '<div class="kdls-field"><label for="kdls-r-exp">소비기한</label>' +
              '<input id="kdls-r-exp" type="date"></div>' +
          '</div>' +
          '<div class="kdls-expnote" data-kdls="expnote"></div>' +
          '<div class="kdls-grid2">' +
            '<div class="kdls-field"><label for="kdls-r-origin">원산지</label>' +
              '<input id="kdls-r-origin" type="text" autocomplete="off" placeholder="예: 러시아"></div>' +
            '<div class="kdls-field"><label for="kdls-r-bc">바코드</label>' +
              '<input id="kdls-r-bc" type="text" inputmode="numeric" autocomplete="off" placeholder="숫자"></div>' +
          '</div>' +
          '<div class="kdls-match" data-kdls="match"></div>' +
          '<details class="kdls-raw"><summary>인식한 글자 원문 보기 (' + (res.lines ? res.lines.length : 0) + '줄)</summary>' +
            '<pre data-kdls="raw"></pre></details>' +
        '</div>' +
        '<div class="kdls-foot">' +
          '<button type="button" class="kdls-btn" data-kdls="cancel">취소</button>' +
          '<button type="button" class="kdls-btn primary" data-kdls="ok">이 값으로 채우기</button>' +
        '</div>' +
      '</div>';
    document.body.appendChild(root);

    function $(name) { return root.querySelector('[data-kdls="' + name + '"]'); }
    var nameEl = root.querySelector('#kdls-r-name');
    var capEl = root.querySelector('#kdls-r-cap');
    var expEl = root.querySelector('#kdls-r-exp');
    var orgEl = root.querySelector('#kdls-r-origin');
    var bcEl2 = root.querySelector('#kdls-r-bc');
    var chipsEl = $('chips'), matchEl = $('match'), expNote = $('expnote'), rawEl = $('raw');

    nameEl.value = res.title || res.productName || '';
    capEl.value = res.capacity || '';
    expEl.value = /^\d{4}-\d{2}-\d{2}$/.test(res.expiry || '') ? res.expiry : '';
    orgEl.value = res.origin || '';
    bcEl2.value = res.barcode || '';
    rawEl.textContent = res.rawText || '';
    if (res.warning) {
      var tipEl = $('tip');
      if (tipEl) { tipEl.textContent = '⚠ ' + res.warning; tipEl.style.color = '#9a5b00'; }
    }

    if (res.expiryRaw && !expEl.value) expNote.textContent = '라벨에 적힌 소비기한: ' + res.expiryRaw + ' · 날짜를 달력에서 골라 주세요.';
    else expNote.textContent = '';

    /* 제목·제품명을 한 번 눌러 품명으로 고를 수 있게 */
    var chipVals = [];
    if (res.title) chipVals.push({ label: '제목: ' + res.title, value: res.title });
    if (res.productName && comp(res.productName) !== comp(res.title)) chipVals.push({ label: '제품명: ' + res.productName, value: res.productName });
    chipsEl.innerHTML = chipVals.map(function (c, i) {
      return '<button type="button" class="kdls-chip" data-kdls-chip="' + i + '">' + escHtml(c.label) + '</button>';
    }).join('');
    var chipBtns = chipsEl.querySelectorAll('[data-kdls-chip]');
    function markChip() {
      for (var i = 0; i < chipBtns.length; i++) {
        chipBtns[i].classList.toggle('on', comp(chipVals[i].value) === comp(nameEl.value));
      }
    }
    for (var ci = 0; ci < chipBtns.length; ci++) {
      chipBtns[ci].addEventListener('click', function () {
        var idx = +this.getAttribute('data-kdls-chip');
        nameEl.value = chipVals[idx].value;
        markChip(); refreshMatch();
      });
    }
    markChip();

    function readVals() {
      var out = {};
      for (var k in res) if (Object.prototype.hasOwnProperty.call(res, k)) out[k] = res[k];
      out.name = String(nameEl.value || '').trim();
      out.capacity = String(capEl.value || '').trim();
      out.expiry = expEl.value || '';
      out.origin = String(orgEl.value || '').trim();
      out.barcode = String(bcEl2.value || '').replace(/\s+/g, '');
      return out;
    }
    function refreshMatch() {
      if (!opts || typeof opts.match !== 'function') { matchEl.style.display = 'none'; return; }
      var m = null;
      try { m = opts.match(readVals()); } catch (e) { m = null; }
      if (m) {
        matchEl.style.display = '';
        matchEl.textContent = (typeof m === 'string') ? m : ('✓ ' + (m.label || ('기존 품목과 일치: ' + m.name)));
      } else {
        matchEl.style.display = 'none';
      }
    }
    refreshMatch();
    [nameEl, bcEl2].forEach(function (el) {
      el.addEventListener('input', function () { markChip(); refreshMatch(); });
    });

    function close(cancel) {
      document.removeEventListener('keydown', onKey);
      if (root.parentNode) root.parentNode.removeChild(root);
      if (cancel) cb(null);
    }
    function onKey(e) { if (e.key === 'Escape') close(true); }
    document.addEventListener('keydown', onKey);
    root.addEventListener('click', function (e) { if (e.target === root) close(true); });
    var cancels = root.querySelectorAll('[data-kdls="cancel"]');
    for (var cc = 0; cc < cancels.length; cc++) cancels[cc].addEventListener('click', function () { close(true); });
    $('ok').addEventListener('click', function () {
      var out = readVals();
      if (!out.name) { out.name = out.title || out.productName || ''; }
      document.removeEventListener('keydown', onKey);
      if (root.parentNode) root.parentNode.removeChild(root);
      cb(out);
    });
    setTimeout(function () { try { nameEl.focus(); } catch (e) {} }, 80);
  }

  function escHtml(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  /* ══════════════════════════════════════════════════════════════════
     8. 웹 카메라 화면(가이드 네모) + 사진 선택 → 처리 → 결과 창
     ══════════════════════════════════════════════════════════════════ */

  function guideToVideoRect(video, stage, guide) {
    var sr = stage.getBoundingClientRect(), gr = guide.getBoundingClientRect();
    var vw = video.videoWidth || sr.width, vh = video.videoHeight || sr.height;
    var scale = Math.max(sr.width / vw, sr.height / vh);       /* video { object-fit: cover } */
    var dispW = vw * scale, dispH = vh * scale;
    var offX = sr.left + (sr.width - dispW) / 2, offY = sr.top + (sr.height - dispH) / 2;
    return clampRect({
      x: (gr.left - offX) / scale, y: (gr.top - offY) / scale,
      w: gr.width / scale, h: gr.height / scale
    }, vw, vh);
  }

  function openCam(opts, cb) {
    injectStyle();
    var root = document.createElement('div');
    root.className = 'kdls-mask';
    root.setAttribute('role', 'dialog');
    root.setAttribute('aria-modal', 'true');
    root.setAttribute('aria-label', '라벨 촬영');
    root.innerHTML = '' +
      '<div class="kdls-sheet">' +
        '<div class="kdls-head"><b>🏷️ 라벨 촬영 <span class="kdls-sub">품명·용량·소비기한</span></b>' +
          '<button type="button" class="kdls-x" data-kdls="close">닫기</button></div>' +
        '<div class="kdls-body">' +
          '<div class="kdls-stage" data-kdls="stage">' +
            '<video data-kdls="video" playsinline muted autoplay aria-label="라벨 카메라 화면"></video>' +
            '<div class="kdls-guide" data-kdls="guide" aria-hidden="true"><i></i><i></i><i></i><i></i><span>흰색 스티커 라벨을 세로 네모 안에 맞춰 주세요</span></div>' +
            '<div class="kdls-fb" data-kdls="fb">카메라를 켜는 중…</div>' +
            '<div class="kdls-pill" data-kdls="pill"></div>' +
            '<div class="kdls-proc" data-kdls="proc" hidden><div class="kdls-spin"></div><span data-kdls="procmsg">라벨을 읽는 중…</span></div>' +
          '</div>' +
          '<p class="kdls-msg" data-kdls="msg">카메라를 준비하는 중…</p>' +
          '<div class="kdls-btns">' +
            '<button type="button" class="kdls-btn primary" data-kdls="shot" disabled>📸 촬영</button>' +
            '<label class="kdls-btn" for="kdls-file">🖼️ 사진 선택</label>' +
            '<input id="kdls-file" type="file" accept="image/*" data-kdls="file" hidden>' +
          '</div>' +
          '<p class="kdls-note">흰색 스티커 라벨을 세로 네모 안에 맞춘 뒤 [📸 촬영]을 누르세요. 카메라가 안 되면 [🖼️ 사진 선택]으로 앨범·파일에서 고르면 됩니다. 글자 인식은 이 기기 안에서만 하고 사진은 어디로도 보내지 않습니다.</p>' +
        '</div>' +
      '</div>';
    document.body.appendChild(root);

    function $(name) { return root.querySelector('[data-kdls="' + name + '"]'); }
    var stage = $('stage'), video = $('video'), guide = $('guide'), msg = $('msg'),
        pill = $('pill'), proc = $('proc'), procmsg = $('procmsg'), shotBtn = $('shot');
    var stream = null, closed = false;

    function stopStream() {
      if (stream) { try { stream.getTracks().forEach(function (t) { t.stop(); }); } catch (e) {} }
      stream = null;
      try { video.pause(); video.srcObject = null; } catch (e) {}
    }
    function end() {
      if (closed) return;
      closed = true;
      document.removeEventListener('keydown', onKey);
      stopStream();
      if (root.parentNode) root.parentNode.removeChild(root);
    }
    function onKey(e) { if (e.key === 'Escape') end(); }
    document.addEventListener('keydown', onKey);
    $('close').addEventListener('click', end);
    root.addEventListener('click', function (e) { if (e.target === root) end(); });

    function setProc(txt) {
      if (txt) { proc.hidden = false; procmsg.textContent = txt; }
      else proc.hidden = true;
    }

    function failCam(txt) {
      stage.classList.add('off');
      $('fb').textContent = txt;
      shotBtn.disabled = true;
      msg.textContent = '아래 [🖼️ 사진 선택]으로 앨범·파일에서 라벨 사진을 고를 수 있습니다.';
    }

    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      failCam('이 브라우저에서는 카메라를 열 수 없습니다.');
    } else {
      var req;
      try {
        req = navigator.mediaDevices.getUserMedia({
          audio: false,
          video: { facingMode: { ideal: 'environment' }, width: { ideal: 1920 }, height: { ideal: 1080 } }
        });
      } catch (e) { failCam('카메라를 열지 못했습니다.'); }
      if (req) {
        req.then(function (s) {
          if (closed) { try { s.getTracks().forEach(function (t) { t.stop(); }); } catch (e) {} return; }
          stream = s;
          try { video.srcObject = s; } catch (e) {}
          var pr = video.play(); if (pr && pr.catch) pr.catch(function () {});
          shotBtn.disabled = false;
          msg.textContent = '흰색 스티커 라벨을 세로 네모 안에 맞추고 [📸 촬영]을 누르세요.';
        }, function (err) {
          var n = (err && err.name) || '';
          var t = '카메라를 열지 못했습니다.';
          if (n === 'NotAllowedError' || n === 'SecurityError') t = '카메라 권한이 꺼져 있습니다. 주소창의 자물쇠에서 카메라를 허용하거나, 아래 [🖼️ 사진 선택]을 눌러 주세요.';
          else if (n === 'NotFoundError' || n === 'OverconstrainedError') t = '이 기기에서 카메라를 찾지 못했습니다.';
          else if (n === 'NotReadableError') t = '다른 앱이 카메라를 쓰고 있습니다. 그 앱을 닫고 다시 여세요.';
          failCam(t);
        });
      }
    }

    function showResult(res) {
      end();
      openResult(res, opts, cb);
    }
    function finish(result, errText) {
      end();
      if (!result) {
        if (errText) alertBox(errText);
        cb(null);
        return;
      }
      openResult(result, opts, cb);
    }

    /* 공통 처리: 전체 그림 + (카메라면) 가이드 영역 그림 */
    function ocrPass(worker, canvas, psm) {
      return worker.setParameters({ tessedit_pageseg_mode: String(psm) }).catch(function () {}).then(function () {
        return worker.recognize(canvas);
      }).then(function (r) { return ocrLinesFrom(r && r.data); });
    }
    function scoreParse(r) {
      if (!r) return -1;
      return (r.fieldCount || 0) + (r.title ? 2 : 0) + (r.productName ? 1 : 0) + (r.capacity ? 1 : 0) +
        (r.expiry ? 1 : 0) + (r.origin ? 1 : 0) + (r.barcode ? 1 : 0);
    }
    function mergeParse(a, b) {
      /* a 를 바탕으로, 비어 있는 항목만 b 에서 채운다 */
      var out = {};
      for (var k in a) if (Object.prototype.hasOwnProperty.call(a, k)) out[k] = a[k];
      var keys = ['title', 'productName', 'capacity', 'expiry', 'expiryRaw', 'origin', 'barcode',
        'foodType', 'ingredients', 'maker', 'importer', 'seller', 'storage', 'returnInfo',
        'reportNo', 'allergen', 'package', 'addr', 'tel', 'madeDate'];
      for (var i = 0; i < keys.length; i++) {
        if (!out[keys[i]] && b[keys[i]]) out[keys[i]] = b[keys[i]];
      }
      out.name = out.title || out.productName || '';
      out.fieldCount = Math.max(a.fieldCount || 0, b.fieldCount || 0);
      if (!out.barcode && b.barcode) out.barcode = b.barcode;
      if (out.barcode && typeof out.barcodeValid !== 'boolean') out.barcodeValid = barcodeLooksValid(out.barcode);
      return out;
    }

    function runPipeline(fullCanvas, guideCanvas, fromCamera) {
      var labelCanvas = guideCanvas || null;
      if (!labelCanvas) {
        /* 앨범 사진: 흰 스티커 라벨을 찾으면 그 부분만 잘라 글자를 읽는다 (봉지 붓글씨·배경을 피함) */
        var wr = findWhiteLabelRect(fullCanvas);
        if (wr && wr.w > 40 && wr.h > 24) {
          labelCanvas = cropCanvas(fullCanvas, wr, 1500);
        } else {
          labelCanvas = cropCanvas(fullCanvas, { x: 0, y: 0, w: fullCanvas.width, h: fullCanvas.height }, 1500);
        }
      } else {
        /* 카메라 가이드 영역 안에서 흰 스티커가 더 작게 보이면 그 부분만 한 번 더 잘라 준다 */
        var wr2 = findWhiteLabelRect(labelCanvas);
        if (wr2 && wr2.w > labelCanvas.width * 0.35 && wr2.h > labelCanvas.height * 0.25 &&
            (wr2.w * wr2.h) < labelCanvas.width * labelCanvas.height * 0.92) {
          labelCanvas = cropCanvas(labelCanvas, wr2, 1500);
        } else {
          labelCanvas = cropCanvas(labelCanvas, { x: 0, y: 0, w: labelCanvas.width, h: labelCanvas.height }, 1500);
        }
      }

      /* 바코드 후보: 라벨 영역, 라벨 아래쪽 띠(바코드는 보통 맨 아래), 전체 사진(앨범) */
      var ocrPrep = prepForOcr(labelCanvas, 1500);
      var bottom = cropCanvas(labelCanvas, { x: 0, y: labelCanvas.height * 0.55, w: labelCanvas.width, h: labelCanvas.height * 0.45 }, 1500);
      var bcCands = [ocrPrep, bottom];
      if (!fromCamera) bcCands.push(fullCanvas);

      setProc('바코드를 찾는 중…');
      decodeBarcodeFrom(bcCands).then(function (code) {
        setProc('글자를 읽는 중…');
        ocrProgress = function (st, p) {
          var pc = Math.round((p || 0) * 100);
          setProc('글자 읽는 중…' + (pc > 0 ? ' ' + pc + '%' : ''));
        };
        return getOcrWorker().then(function (w) {
          /* 1차: 한 덩어리 글(PSM 6) — 제목이 없거나 항목이 적으면 2차: 크기가 섞인 한 칸 글(PSM 4) */
          return ocrPass(w, ocrPrep, 6).then(function (lines1) {
            var res1 = parseLabel(lines1, code || '');
            res1.source = 'ocr';
            if (res1.title && res1.fieldCount >= 3) return res1;
            setProc('다시 읽는 중…');
            return ocrPass(w, ocrPrep, 4).then(function (lines2) {
              var res2 = parseLabel(lines2, code || '');
              res2.source = 'ocr';
              return scoreParse(res2) > scoreParse(res1) ? mergeParse(res2, res1) : mergeParse(res1, res2);
            }, function () { return res1; });
          });
        }).then(function (res) {
          ocrProgress = null;
          return { code: code || '', res: res };
        }, function (err) {
          ocrProgress = null;
          return { code: code || '', res: null, ocrError: err };
        });
      }).then(function (o) {
        setProc(null);
        if (o.ocrError || !o.res) {
          finish(null, '글자 인식(OCR)을 하지 못했습니다 · ' + ((o.ocrError && o.ocrError.message) || '') +
            '\n인터넷 연결을 확인하거나 다시 시도해 주세요.');
          return;
        }
        var res = o.res;
        res.source = 'ocr';
        if (!res.fieldCount && !res.barcode && !fromCamera) {
          /* 라벨 글자를 거의 못 읽었으면, 앨범 사진일 때 전체를 한 장 더 읽어 본다 */
          setProc('다시 읽는 중…');
          var fullPrep = prepForOcr(cropCanvas(fullCanvas, { x: 0, y: 0, w: fullCanvas.width, h: fullCanvas.height }, 1500), 1500);
          getOcrWorker().then(function (w) {
            return ocrPass(w, fullPrep, 6).then(function (lines2) {
              var res2 = parseLabel(lines2, o.code);
              res2.source = 'ocr';
              var best = scoreParse(res2) > scoreParse(res) ? mergeParse(res2, res) : mergeParse(res, res2);
              best.warning = '라벨 글자를 또렷하게 읽지 못했습니다 · 값을 확인하고 고쳐 주세요';
              setProc(null);
              showResult(best);
            }, function () {
              setProc(null);
              res.warning = '라벨 글자를 또렷하게 읽지 못했습니다 · 값을 확인하고 고쳐 주세요';
              showResult(res);
            });
          }, function () {
            setProc(null);
            showResult(res);
          });
          return;
        }
        if (!res.fieldCount && !res.barcode) res.warning = '라벨 글자를 또렷하게 읽지 못했습니다 · 값을 확인하고 고쳐 주세요';
        showResult(res);
      }, function (err) {
        setProc(null);
        finish(null, '라벨을 읽지 못했습니다 · ' + ((err && err.message) || '다시 시도해 주세요'));
      });
    }

    shotBtn.addEventListener('click', function () {
      if (!stream || !video.videoWidth) { msg.textContent = '카메라 화면을 아직 받지 못했습니다 · [🖼️ 사진 선택]을 눌러 주세요.'; return; }
      setProc('사진을 정리하는 중…');
      var vw = video.videoWidth, vh = video.videoHeight;
      var sc = Math.min(1, 1800 / Math.max(vw, vh));
      var full = document.createElement('canvas');
      full.width = Math.max(1, Math.round(vw * sc)); full.height = Math.max(1, Math.round(vh * sc));
      full.getContext('2d').drawImage(video, 0, 0, full.width, full.height);
      var gr = guideToVideoRect(video, stage, guide);
      var grs = clampRect({ x: gr.x * sc, y: gr.y * sc, w: gr.w * sc, h: gr.h * sc }, full.width, full.height);
      var gcv = document.createElement('canvas');
      gcv.width = grs.w; gcv.height = grs.h;
      gcv.getContext('2d').drawImage(full, grs.x, grs.y, grs.w, grs.h, 0, 0, grs.w, grs.h);
      runPipeline(full, gcv, true);
    });

    $('file').addEventListener('change', function (e) {
      var f = e.target.files && e.target.files[0];
      e.target.value = '';
      if (!f) return;
      setProc('사진을 여는 중…');
      var img = new Image();
      var url = URL.createObjectURL(f);
      img.onload = function () {
        URL.revokeObjectURL(url);
        /* 앨범 사진은 원본 해상도를 살린다 — 미리 줄이면 작은 라벨 글자가 흐려져 OCR 이 나빠진다 */
        var full = imageToCanvas(img, 2600);
        runPipeline(full, null, false);
      };
      img.onerror = function () {
        URL.revokeObjectURL(url);
        setProc(null);
        msg.textContent = '사진을 열지 못했습니다 · 다른 사진을 골라 주세요.';
      };
      img.src = url;
    });
  }

  function alertBox(txt) {
    injectStyle();
    var root = document.createElement('div');
    root.className = 'kdls-mask';
    root.innerHTML = '<div class="kdls-sheet" style="max-width:360px"><div class="kdls-body" style="padding:18px 16px">' +
      '<b style="font-size:14px">🏷️ 라벨 촬영</b><p class="kdls-msg" style="white-space:pre-wrap"></p></div>' +
      '<div class="kdls-foot"><button type="button" class="kdls-btn primary">확인</button></div></div>';
    root.querySelector('.kdls-msg').textContent = txt;
    root.querySelector('button').addEventListener('click', function () { if (root.parentNode) root.parentNode.removeChild(root); });
    document.body.appendChild(root);
  }

  /* ══════════════════════════════════════════════════════════════════
     9. 공개 API
     ══════════════════════════════════════════════════════════════════ */

  /**
   * 라벨 촬영 → 인식 → 확인·수정 → cb(결과 | null)
   * @param {object} [opts]  { match(result) → {name,label}|string|null  // 기존 품목 자동 매칭 안내 }
   * @param {function} cb
   */
  function scan(opts, cb) {
    if (typeof opts === 'function') { cb = opts; opts = {}; }
    opts = opts || {};
    cb = cb || function () {};
    if (hasNative()) { scanNative(opts, cb); return; }
    openCam(opts, cb);
  }

  global.KdwLabelScan = {
    version: VERSION,
    scan: scan,
    parseLabel: parseLabel,
    parseDate: parseDateText,
    parseCapacity: parseCapacity,
    hasNative: hasNative,
    findWhiteLabelRect: findWhiteLabelRect,
    prepForOcr: prepForOcr,
    barcodeLooksValid: barcodeLooksValid,
    /* 시험용 */
    __debug: {
      labelTokens: labelTokens,
      findBarcodeInLines: findBarcodeInLines,
      pickTitle: pickTitle,
      isTitleCandidate: isTitleCandidate,
      ean13Valid: ean13Valid,
      assetBase: function () { return SCRIPT_BASE; }
    }
  };
})(window);
