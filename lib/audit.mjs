// Zero-dependency Node.js PDF graphics/text stream analyzer for leaky black-box redactions.
// Parity implementation of pdf_redaction_audit/audit.py using only Node built-ins (fs, zlib).

import fs from 'node:fs';
import zlib from 'node:zlib';

const REF_RE = /(\d+)\s+\d+\s+R\b/g;
const NUM_RE = /[+-]?(?:\d+\.?\d*|\.\d+)/g;

function extractDictString(raw) {
  const start = raw.indexOf('<<');
  if (start < 0) return '';
  let depth = 0;
  let inParen = 0;
  for (let i = start; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch === '\\' && inParen > 0) {
      i += 1;
      continue;
    }
    if (ch === '(') {
      inParen += 1;
      continue;
    }
    if (ch === ')' && inParen > 0) {
      inParen -= 1;
      continue;
    }
    if (inParen === 0) {
      if (raw[i] === '<' && raw[i + 1] === '<') {
        depth += 1;
        i += 1;
        continue;
      }
      if (raw[i] === '>' && raw[i + 1] === '>') {
        depth -= 1;
        i += 1;
        if (depth === 0) return raw.slice(start, i + 1);
      }
    }
  }
  return raw.slice(start);
}

function decodeStream(dictStr, rawBuf) {
  let data = rawBuf;
  if (dictStr.includes('/ASCIIHexDecode') || dictStr.includes('/AHx')) {
    let hex = data.toString('latin1').replace(/\s+/g, '').replace(/>+$/, '');
    if (hex.length % 2 === 1) hex += '0';
    try {
      data = Buffer.from(hex, 'hex');
    } catch {
      // keep raw
    }
  }
  if (dictStr.includes('/FlateDecode') || dictStr.includes('/Fl')) {
    for (const fn of [zlib.inflateSync, zlib.inflateRawSync, zlib.unzipSync]) {
      try {
        return fn(data);
      } catch {
        // try next
      }
    }
    const trimmed = Buffer.from(data.toString('latin1').trim(), 'latin1');
    for (const fn of [zlib.inflateSync, zlib.inflateRawSync]) {
      try {
        return fn(trimmed);
      } catch {
        // try next
      }
    }
  }
  return data;
}

function parsePdfObjects(pdfBuf) {
  const latin = pdfBuf.toString('latin1');
  const objects = new Map();
  const objRe = /(?:^|[\r\n])\s*(\d+)\s+(\d+)\s+obj\b([\s\S]*?)endobj/g;
  let m;
  while ((m = objRe.exec(latin)) !== null) {
    const objNum = Number(m[1]);
    const body = m[3];
    const bodyStart = m.index + m[0].indexOf(body);
    const streamIdx = body.indexOf('stream');
    const dictStr = extractDictString(streamIdx >= 0 ? body.slice(0, streamIdx) : body);
    let streamBuf = null;
    if (streamIdx >= 0) {
      let after = streamIdx + 6;
      if (body[after] === '\r' && body[after + 1] === '\n') after += 2;
      else if (body[after] === '\n' || body[after] === '\r') after += 1;
      const endIdx = body.lastIndexOf('endstream');
      if (endIdx >= after) {
        let trimEnd = endIdx;
        if (trimEnd >= after + 2 && body[trimEnd - 2] === '\r' && body[trimEnd - 1] === '\n') {
          trimEnd -= 2;
        } else if (trimEnd >= after + 1 && (body[trimEnd - 1] === '\n' || body[trimEnd - 1] === '\r')) {
          trimEnd -= 1;
        }
        const rawSlice = pdfBuf.subarray(bodyStart + after, bodyStart + trimEnd);
        streamBuf = decodeStream(dictStr, rawSlice);
      }
    }
    objects.set(objNum, { raw: body, dict: dictStr, stream: streamBuf });
  }

  // Unpack PDF 1.5+ /ObjStm compressed objects
  for (const obj of [...objects.values()]) {
    if (/\/Type\s*\/ObjStm\b/.test(obj.dict) && obj.stream) {
      const firstM = /\/First\s+(\d+)/.exec(obj.dict);
      const nM = /\/N\s+(\d+)/.exec(obj.dict);
      if (firstM && nM) {
        const firstOff = Number(firstM[1]);
        const count = Number(nM[1]);
        const header = obj.stream.subarray(0, firstOff).toString('latin1').trim().split(/\s+/);
        const pairs = [];
        for (let i = 0; i + 1 < Math.min(header.length, count * 2); i += 2) {
          const oNum = Number(header[i]);
          const rel = Number(header[i + 1]);
          if (Number.isFinite(oNum) && Number.isFinite(rel)) pairs.push([oNum, rel]);
        }
        const payload = obj.stream.subarray(firstOff).toString('latin1');
        for (let i = 0; i < pairs.length; i += 1) {
          const [oNum, rel] = pairs[i];
          const end = i + 1 < pairs.length ? pairs[i + 1][1] : payload.length;
          if (!objects.has(oNum)) {
            const chunk = payload.slice(rel, end);
            objects.set(oNum, { raw: chunk, dict: extractDictString(chunk), stream: null });
          }
        }
      }
    }
  }
  return objects;
}

function dictEntrySlice(dictStr, key) {
  const escaped = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(`${escaped}(?=[\\s\\[<(/]|$)`);
  const m = re.exec(dictStr);
  if (!m) return '';
  const rest = dictStr.slice(m.index + m[0].length).replace(/^\s+/, '');
  if (!rest) return '';
  if (rest.startsWith('[')) {
    let depth = 0;
    for (let i = 0; i < rest.length; i += 1) {
      if (rest[i] === '[') depth += 1;
      else if (rest[i] === ']') {
        depth -= 1;
        if (depth === 0) return rest.slice(0, i + 1);
      }
    }
    return rest;
  }
  if (rest.startsWith('<<')) return extractDictString(rest);
  const refM = /^\d+\s+\d+\s+R\b/.exec(rest);
  if (refM) return refM[0];
  const tokM = /^(?:[^\s[\]<>/]+|\/[A-Za-z0-9_.+-]+)/.exec(rest);
  return tokM ? tokM[0] : '';
}

function parseNumberArray(str) {
  const out = [];
  let m;
  NUM_RE.lastIndex = 0;
  while ((m = NUM_RE.exec(str)) !== null) out.push(Number(m[0]));
  return out;
}

function findRefs(str) {
  const out = [];
  let m;
  REF_RE.lastIndex = 0;
  while ((m = REF_RE.exec(str)) !== null) out.push(Number(m[1]));
  return out;
}

function findPages(objects) {
  let rootPages = null;
  for (const obj of objects.values()) {
    if (/\/Type\s*\/Catalog\b/.test(obj.dict)) {
      const refs = findRefs(dictEntrySlice(obj.dict, '/Pages'));
      if (refs.length > 0) {
        rootPages = refs[0];
        break;
      }
    }
  }

  const ordered = [];
  const visited = new Set();
  function walk(num) {
    if (visited.has(num) || !objects.has(num)) return;
    visited.add(num);
    const d = objects.get(num).dict;
    if (/\/Type\s*\/Pages\b/.test(d)) {
      for (const kid of findRefs(dictEntrySlice(d, '/Kids'))) walk(kid);
    } else if (/\/Type\s*\/Page\b/.test(d)) {
      ordered.push(num);
    }
  }
  if (rootPages !== null) walk(rootPages);
  if (ordered.length === 0) {
    for (const num of [...objects.keys()].sort((a, b) => a - b)) {
      const d = objects.get(num).dict;
      if (/\/Type\s*\/Page\b/.test(d) && !/\/Type\s*\/Pages\b/.test(d)) ordered.push(num);
    }
  }
  return ordered;
}

function getPageMediaBox(pageNum, objects) {
  let cur = pageNum;
  const seen = new Set();
  while (cur !== null && !seen.has(cur) && objects.has(cur)) {
    seen.add(cur);
    const d = objects.get(cur).dict;
    const nums = parseNumberArray(dictEntrySlice(d, '/MediaBox'));
    if (nums.length === 4) return nums;
    const parents = findRefs(dictEntrySlice(d, '/Parent'));
    cur = parents.length > 0 ? parents[0] : null;
  }
  return [0, 0, 612, 792];
}

function getPageXObjects(pageDict, objects) {
  let res = dictEntrySlice(pageDict, '/Resources');
  if (res && !res.startsWith('<<')) {
    const refs = findRefs(res);
    if (refs.length > 0 && objects.has(refs[0])) res = objects.get(refs[0]).dict;
  }
  if (!res) return {};
  let xobj = dictEntrySlice(res, '/XObject');
  if (xobj && !xobj.startsWith('<<')) {
    const refs = findRefs(xobj);
    if (refs.length > 0 && objects.has(refs[0])) xobj = objects.get(refs[0]).dict;
  }
  if (!xobj) return {};
  const map = {};
  const re = /(\/[A-Za-z0-9_.+-]+)\s+(\d+)\s+\d+\s+R\b/g;
  let m;
  while ((m = re.exec(xobj)) !== null) map[m[1]] = Number(m[2]);
  return map;
}

function decodePdfLiteral(buf) {
  const out = [];
  for (let i = 0; i < buf.length; i += 1) {
    const b = buf[i];
    if (b === 92 && i + 1 < buf.length) {
      const nxt = buf[i + 1];
      if (nxt === 110) { out.push(10); i += 1; }
      else if (nxt === 114) { out.push(13); i += 1; }
      else if (nxt === 116) { out.push(9); i += 1; }
      else if (nxt === 98) { out.push(8); i += 1; }
      else if (nxt === 102) { out.push(12); i += 1; }
      else if (nxt === 40 || nxt === 41 || nxt === 92) { out.push(nxt); i += 1; }
      else if (nxt === 10 || nxt === 13) {
        i += 1;
        if (nxt === 13 && i + 1 < buf.length && buf[i + 1] === 10) i += 1;
      } else if (nxt >= 48 && nxt <= 55) {
        let oct = String.fromCharCode(nxt);
        i += 1;
        for (let k = 0; k < 2 && i + 1 < buf.length && buf[i + 1] >= 48 && buf[i + 1] <= 55; k += 1) {
          i += 1;
          oct += String.fromCharCode(buf[i]);
        }
        out.push(parseInt(oct, 8) & 0xff);
      } else {
        out.push(nxt);
        i += 1;
      }
    } else {
      out.push(b);
    }
  }
  const bytes = Buffer.from(out);
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    return decodeUtf16Be(bytes.subarray(2));
  }
  return bytes.toString('latin1');
}

function decodeUtf16Be(buf) {
  let out = '';
  for (let i = 0; i + 1 < buf.length; i += 2) {
    out += String.fromCharCode((buf[i] << 8) | buf[i + 1]);
  }
  return out;
}

function decodePdfHex(hexBuf) {
  let hex = hexBuf.toString('latin1').replace(/\s+/g, '');
  if (hex.length % 2 === 1) hex += '0';
  let raw;
  try {
    raw = Buffer.from(hex, 'hex');
  } catch {
    return '';
  }
  if (raw.length >= 2 && raw[0] === 0xfe && raw[1] === 0xff) {
    return decodeUtf16Be(raw.subarray(2));
  }
  if (raw.length >= 2 && raw.length % 2 === 0 && raw[0] === 0 && raw[1] >= 0x20) {
    return decodeUtf16Be(raw);
  }
  return raw.toString('latin1');
}

function isWs(c) {
  return c === 32 || c === 9 || c === 13 || c === 10 || c === 12 || c === 0;
}

function isDelim(c) {
  return (
    isWs(c) ||
    c === 40 || c === 41 || c === 60 || c === 62 ||
    c === 91 || c === 93 || c === 123 || c === 125 ||
    c === 47 || c === 37
  );
}

function tokenizeContentStream(buf) {
  const tokens = [];
  let i = 0;
  const n = buf.length;
  while (i < n) {
    const c = buf[i];
    if (isWs(c)) { i += 1; continue; }
    if (c === 37) {
      while (i < n && buf[i] !== 10 && buf[i] !== 13) i += 1;
      continue;
    }
    if (c === 40) {
      let depth = 1;
      i += 1;
      const start = i;
      while (i < n && depth > 0) {
        const ch = buf[i];
        if (ch === 92) { i += 2; continue; }
        if (ch === 40) depth += 1;
        else if (ch === 41) {
          depth -= 1;
          if (depth === 0) break;
        }
        i += 1;
      }
      tokens.push(['str', decodePdfLiteral(buf.subarray(start, i))]);
      i += 1;
      continue;
    }
    if (c === 60) {
      if (i + 1 < n && buf[i + 1] === 60) {
        tokens.push(['dict_start', '<<']);
        i += 2;
        continue;
      }
      i += 1;
      const start = i;
      while (i < n && buf[i] !== 62) i += 1;
      tokens.push(['str', decodePdfHex(buf.subarray(start, i))]);
      i += 1;
      continue;
    }
    if (c === 62) {
      if (i + 1 < n && buf[i + 1] === 62) {
        tokens.push(['dict_end', '>>']);
        i += 2;
      } else {
        i += 1;
      }
      continue;
    }
    if (c === 91) { tokens.push(['arr_start', '[']); i += 1; continue; }
    if (c === 93) { tokens.push(['arr_end', ']']); i += 1; continue; }
    if (c === 47) {
      const start = i;
      i += 1;
      while (i < n && !isDelim(buf[i])) i += 1;
      tokens.push(['name', buf.subarray(start, i).toString('latin1')]);
      continue;
    }
    const start = i;
    while (i < n && !isDelim(buf[i])) i += 1;
    const word = buf.subarray(start, i).toString('latin1');
    const num = Number(word);
    if (word.length > 0 && Number.isFinite(num) && /^[+-]?(?:\d+\.?\d*|\.\d+)$/.test(word)) {
      tokens.push(['num', num]);
    } else {
      tokens.push(['op', word]);
    }
  }
  return tokens;
}

function matMul(m1, m2) {
  const [a1, b1, c1, d1, e1, f1] = m1;
  const [a2, b2, c2, d2, e2, f2] = m2;
  return [
    a1 * a2 + b1 * c2,
    a1 * b2 + b1 * d2,
    c1 * a2 + d1 * c2,
    c1 * b2 + d1 * d2,
    e1 * a2 + f1 * c2 + e2,
    e1 * b2 + f1 * d2 + f2,
  ];
}

function applyMat(m, x, y) {
  return [m[0] * x + m[2] * y + m[4], m[1] * x + m[3] * y + m[5]];
}

function rectBbox(ctm, x, y, w, h) {
  const pts = [
    applyMat(ctm, x, y),
    applyMat(ctm, x + w, y),
    applyMat(ctm, x, y + h),
    applyMat(ctm, x + w, y + h),
  ];
  const xs = pts.map((p) => p[0]);
  const ys = pts.map((p) => p[1]);
  return [Math.min(...xs), Math.min(...ys), Math.max(...xs), Math.max(...ys)];
}

function rgbLum(r, g, b) {
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function cmykLum(c, m, y, k) {
  return rgbLum((1 - c) * (1 - k), (1 - m) * (1 - k), (1 - y) * (1 - k));
}

function colorArrayLum(nums) {
  if (nums.length === 1) return nums[0];
  if (nums.length === 3) return rgbLum(nums[0], nums[1], nums[2]);
  if (nums.length === 4) return cmykLum(nums[0], nums[1], nums[2], nums[3]);
  return null;
}

function interpretStream(
  streamBuf,
  objects,
  xobjects,
  pageArea,
  opts,
  initialCtm = [1, 0, 0, 1, 0, 0],
  depth = 0,
) {
  const tokens = tokenizeContentStream(streamBuf);
  const boxes = [];
  const spans = [];

  let ctm = initialCtm;
  let fillLum = 0.0;
  let strokeLum = 0.0;
  let lineWidth = 1.0;
  const gstack = [];

  const pathRects = [];
  const pathPts = [];

  let inText = false;
  let tm = [1, 0, 0, 1, 0, 0];
  let tlm = [1, 0, 0, 1, 0, 0];
  let fontSize = 12.0;
  let leading = 0.0;
  let horizScale = 1.0;

  let operands = [];
  let inArray = false;
  let curArray = [];

  function maybeRecordBox(source, bbox) {
    const [x0, y0, x1, y1] = bbox;
    const w = x1 - x0;
    const h = y1 - y0;
    if (w < opts.minBoxWidth || h < opts.minBoxHeight) return;
    if (pageArea > 0 && (w * h) / pageArea > opts.maxPageCoverage) return;
    boxes.push({ source, bbox });
  }

  function emitText(text) {
    if (!text) return;
    const trm = matMul(tm, ctm);
    const sx = Math.hypot(trm[0], trm[1]) || 1.0;
    const sy = Math.hypot(trm[2], trm[3]) || 1.0;
    const effH = Math.max(Math.abs(fontSize) * sy, 4.0);
    const rawAdv = text.length * Math.abs(fontSize) * 0.52 * horizScale;
    const effW = Math.max(rawAdv * sx, 2.0);
    const [ox, oy] = [trm[4], trm[5]];
    spans.push({
      text,
      bbox: [ox, oy - effH * 0.22, ox + effW, oy + effH * 0.85],
    });
    tm = matMul([1, 0, 0, 1, rawAdv, 0], tm);
  }

  for (const [kind, val] of tokens) {
    if (kind === 'arr_start') { inArray = true; curArray = []; continue; }
    if (kind === 'arr_end') { inArray = false; operands.push(['arr', curArray]); continue; }
    if (inArray) { curArray.push([kind, val]); continue; }
    if (kind !== 'op') { operands.push([kind, val]); continue; }

    const op = val;
    const nums = operands.filter(([k]) => k === 'num').map(([, v]) => v);

    if (op === 'q') {
      gstack.push([ctm, fillLum, strokeLum, lineWidth]);
    } else if (op === 'Q') {
      if (gstack.length > 0) [ctm, fillLum, strokeLum, lineWidth] = gstack.pop();
    } else if (op === 'cm' && nums.length >= 6) {
      ctm = matMul(nums.slice(-6), ctm);
    } else if (op === 'w' && nums.length >= 1) {
      lineWidth = Math.abs(nums[nums.length - 1]);
    } else if (op === 'g' && nums.length >= 1) {
      fillLum = nums[nums.length - 1];
    } else if (op === 'rg' && nums.length >= 3) {
      fillLum = rgbLum(nums[nums.length - 3], nums[nums.length - 2], nums[nums.length - 1]);
    } else if (op === 'k' && nums.length >= 4) {
      fillLum = cmykLum(nums[nums.length - 4], nums[nums.length - 3], nums[nums.length - 2], nums[nums.length - 1]);
    } else if (op === 'sc' || op === 'scn') {
      const lum = colorArrayLum(nums);
      if (lum !== null) fillLum = lum;
    } else if (op === 'G' && nums.length >= 1) {
      strokeLum = nums[nums.length - 1];
    } else if (op === 'RG' && nums.length >= 3) {
      strokeLum = rgbLum(nums[nums.length - 3], nums[nums.length - 2], nums[nums.length - 1]);
    } else if (op === 'K' && nums.length >= 4) {
      strokeLum = cmykLum(nums[nums.length - 4], nums[nums.length - 3], nums[nums.length - 2], nums[nums.length - 1]);
    } else if (op === 'SC' || op === 'SCN') {
      const lum = colorArrayLum(nums);
      if (lum !== null) strokeLum = lum;
    } else if (op === 're' && nums.length >= 4) {
      const [x, y, w, h] = nums.slice(-4);
      pathRects.push(rectBbox(ctm, x, y, w, h));
    } else if ((op === 'm' || op === 'l') && nums.length >= 2) {
      pathPts.push(applyMat(ctm, nums[nums.length - 2], nums[nums.length - 1]));
    } else if (op === 'c' && nums.length >= 6) {
      pathPts.push(applyMat(ctm, nums[nums.length - 2], nums[nums.length - 1]));
    } else if (['f', 'F', 'f*', 'B', 'B*', 'b', 'b*'].includes(op)) {
      if (fillLum <= opts.darknessThreshold) {
        for (const rb of pathRects) maybeRecordBox('content_rect', rb);
        if (pathPts.length >= 3) {
          const xs = pathPts.map((p) => p[0]);
          const ys = pathPts.map((p) => p[1]);
          maybeRecordBox('content_polygon', [Math.min(...xs), Math.min(...ys), Math.max(...xs), Math.max(...ys)]);
        }
      }
      pathRects.length = 0;
      pathPts.length = 0;
    } else if (op === 'S' || op === 's') {
      const scale = Math.hypot(ctm[0], ctm[1]) || 1.0;
      const effLw = lineWidth * scale;
      if (strokeLum <= opts.darknessThreshold && effLw >= opts.minBoxHeight && pathPts.length >= 2) {
        const xs = pathPts.map((p) => p[0]);
        const ys = pathPts.map((p) => p[1]);
        const half = effLw / 2.0;
        maybeRecordBox('content_stroke', [
          Math.min(...xs) - half,
          Math.min(...ys) - half,
          Math.max(...xs) + half,
          Math.max(...ys) + half,
        ]);
      }
      pathRects.length = 0;
      pathPts.length = 0;
    } else if (op === 'n') {
      pathRects.length = 0;
      pathPts.length = 0;
    } else if (op === 'Do' && depth < 4) {
      const names = operands.filter(([k]) => k === 'name').map(([, v]) => v);
      const last = names[names.length - 1];
      if (last && Object.prototype.hasOwnProperty.call(xobjects, last)) {
        const xobj = objects.get(xobjects[last]);
        if (xobj && xobj.stream && /\/Subtype\s*\/Form\b/.test(xobj.dict)) {
          let subCtm = ctm;
          const mnums = parseNumberArray(dictEntrySlice(xobj.dict, '/Matrix'));
          if (mnums.length === 6) subCtm = matMul(mnums, ctm);
          const subX = getPageXObjects(xobj.dict, objects);
          const mergedX = Object.keys(subX).length > 0 ? subX : xobjects;
          const sub = interpretStream(xobj.stream, objects, mergedX, pageArea, opts, subCtm, depth + 1);
          boxes.push(...sub.boxes);
          spans.push(...sub.spans);
        }
      }
    } else if (op === 'BT') {
      inText = true;
      tm = [1, 0, 0, 1, 0, 0];
      tlm = tm;
    } else if (op === 'ET') {
      inText = false;
    } else if (op === 'Tf' && nums.length >= 1) {
      fontSize = Math.abs(nums[nums.length - 1]) || 12.0;
    } else if (op === 'TL' && nums.length >= 1) {
      leading = nums[nums.length - 1];
    } else if (op === 'Tz' && nums.length >= 1) {
      horizScale = nums[nums.length - 1] / 100.0;
    } else if (inText && op === 'Tm' && nums.length >= 6) {
      tm = nums.slice(-6);
      tlm = tm;
    } else if (inText && op === 'Td' && nums.length >= 2) {
      tlm = matMul([1, 0, 0, 1, nums[nums.length - 2], nums[nums.length - 1]], tlm);
      tm = tlm;
    } else if (inText && op === 'TD' && nums.length >= 2) {
      leading = -nums[nums.length - 1];
      tlm = matMul([1, 0, 0, 1, nums[nums.length - 2], nums[nums.length - 1]], tlm);
      tm = tlm;
    } else if (inText && op === 'T*') {
      tlm = matMul([1, 0, 0, 1, 0, -leading], tlm);
      tm = tlm;
    } else if (inText && op === 'Tj') {
      const strs = operands.filter(([k]) => k === 'str').map(([, v]) => v);
      if (strs.length > 0) emitText(strs[strs.length - 1]);
    } else if (inText && (op === "'" || op === '"')) {
      tlm = matMul([1, 0, 0, 1, 0, -leading], tlm);
      tm = tlm;
      const strs = operands.filter(([k]) => k === 'str').map(([, v]) => v);
      if (strs.length > 0) emitText(strs[strs.length - 1]);
    } else if (inText && op === 'TJ') {
      const arrs = operands.filter(([k]) => k === 'arr').map(([, v]) => v);
      if (arrs.length > 0) {
        let buf = '';
        for (const [ik, iv] of arrs[arrs.length - 1]) {
          if (ik === 'str') buf += iv;
          else if (ik === 'num' && iv < -180) buf += ' ';
        }
        if (buf) emitText(buf);
      }
    }

    operands = [];
  }

  return { boxes, spans };
}

function collectAnnotRedactions(pageDict, objects, opts) {
  let slice = dictEntrySlice(pageDict, '/Annots');
  if (!slice) return [];
  if (!slice.startsWith('[')) {
    const refs = findRefs(slice);
    if (refs.length > 0 && objects.has(refs[0])) slice = objects.get(refs[0]).raw;
  }
  const out = [];
  for (const anum of findRefs(slice)) {
    const aobj = objects.get(anum);
    if (!aobj) continue;
    const ad = aobj.dict;
    const isRedact = /\/Subtype\s*\/Redact\b/.test(ad);
    const isSquare = /\/Subtype\s*\/Square\b/.test(ad);
    if (!isRedact && !isSquare) continue;
    const rn = parseNumberArray(dictEntrySlice(ad, '/Rect'));
    if (rn.length !== 4) continue;
    const x0 = Math.min(rn[0], rn[2]);
    const y0 = Math.min(rn[1], rn[3]);
    const x1 = Math.max(rn[0], rn[2]);
    const y1 = Math.max(rn[1], rn[3]);
    if (x1 - x0 < opts.minBoxWidth || y1 - y0 < opts.minBoxHeight) continue;
    if (isRedact) {
      out.push({ source: 'annot_redact', bbox: [x0, y0, x1, y1] });
    } else {
      const ic = parseNumberArray(dictEntrySlice(ad, '/IC'));
      const c = parseNumberArray(dictEntrySlice(ad, '/C'));
      const lum = ic.length > 0 ? colorArrayLum(ic) : colorArrayLum(c);
      if (lum !== null && lum <= opts.darknessThreshold) {
        out.push({ source: 'annot_square', bbox: [x0, y0, x1, y1] });
      }
    }
  }
  return out;
}

function overlapSegment(box, span, pad = 1.5) {
  const [bx0, by0, bx1, by1] = [box[0] - pad, box[1] - pad, box[2] + pad, box[3] + pad];
  const [sx0, sy0, sx1, sy1] = span.bbox;
  const ovY = Math.min(by1, sy1) - Math.max(by0, sy0);
  if (ovY <= 0) return '';
  const ovX0 = Math.max(bx0, sx0);
  const ovX1 = Math.min(bx1, sx1);
  if (ovX1 <= ovX0) return '';
  const spanW = sx1 - sx0;
  const text = span.text;
  if (spanW <= 0 || (ovX0 <= sx0 + 1.0 && ovX1 >= sx1 - 1.0)) return text.trim();
  const n = text.length;
  const startIdx = Math.max(0, Math.floor(((ovX0 - sx0) / spanW) * n));
  const endIdx = Math.min(n, Math.ceil(((ovX1 - sx0) / spanW) * n));
  return text.slice(startIdx, endIdx).trim();
}

export function auditPdfBuffer(pdfBuf, options = {}) {
  const opts = {
    filename: options.filename ?? '<memory>',
    darknessThreshold: options.darknessThreshold ?? 0.15,
    minBoxWidth: options.minBoxWidth ?? 8.0,
    minBoxHeight: options.minBoxHeight ?? 5.0,
    maxPageCoverage: options.maxPageCoverage ?? 0.75,
    reveal: Boolean(options.reveal),
  };

  const head = pdfBuf.subarray(0, 64).toString('latin1').trimStart();
  if (!head.startsWith('%PDF-')) {
    throw new Error(`Not a valid PDF file (missing %PDF- header): ${opts.filename}`);
  }

  const objects = parsePdfObjects(pdfBuf);
  const pageNums = findPages(objects);

  const pages = [];
  const leakyPages = [];
  let totalBoxes = 0;
  let totalLeakyBoxes = 0;
  let totalLeakedSpans = 0;
  let totalLeakedChars = 0;

  pageNums.forEach((pnum, idx) => {
    const pageNo = idx + 1;
    const pdict = objects.get(pnum).dict;
    const mb = getPageMediaBox(pnum, objects);
    const pageArea = Math.max(0, (mb[2] - mb[0]) * (mb[3] - mb[1]));
    const xobjects = getPageXObjects(pdict, objects);

    const contentsSlice = dictEntrySlice(pdict, '/Contents');
    const chunks = [];
    for (const ref of findRefs(contentsSlice)) {
      const cobj = objects.get(ref);
      if (cobj && cobj.stream) chunks.push(cobj.stream);
    }
    const combined = chunks.length > 0 ? Buffer.concat(chunks.flatMap((c, i) => (i ? [Buffer.from('\n'), c] : [c]))) : Buffer.alloc(0);

    const { boxes, spans } = interpretStream(combined, objects, xobjects, pageArea, opts);
    boxes.push(...collectAnnotRedactions(pdict, objects, opts));

    const findings = [];
    let pageSpans = 0;
    let pageChars = 0;

    for (const box of boxes) {
      const segs = [];
      for (const span of spans) {
        const seg = overlapSegment(box.bbox, span);
        if (seg) segs.push(seg);
      }
      if (segs.length > 0) {
        const chars = segs.reduce((acc, s) => acc + s.length, 0);
        const item = {
          source: box.source,
          bbox: box.bbox.map((v) => Math.round(v * 100) / 100),
          leaked_spans: segs.length,
          leaked_chars: chars,
        };
        if (opts.reveal) item.leaked_preview = segs.join(' | ');
        findings.push(item);
        pageSpans += segs.length;
        pageChars += chars;
      }
    }

    pages.push({
      page: pageNo,
      redaction_boxes: boxes.length,
      leaky_boxes: findings.length,
      leaked_spans: pageSpans,
      leaked_chars: pageChars,
      total_text_spans: spans.length,
      findings,
    });

    totalBoxes += boxes.length;
    totalLeakyBoxes += findings.length;
    totalLeakedSpans += pageSpans;
    totalLeakedChars += pageChars;
    if (findings.length > 0) leakyPages.push(pageNo);
  });

  return {
    file: opts.filename,
    pages_audited: pages.length,
    is_leaky: totalLeakyBoxes > 0,
    leaky_pages: leakyPages,
    total_redaction_boxes: totalBoxes,
    total_leaky_boxes: totalLeakyBoxes,
    total_leaked_spans: totalLeakedSpans,
    total_leaked_chars: totalLeakedChars,
    pages,
  };
}

export function auditPdfFile(filePath, options = {}) {
  const buf = fs.readFileSync(filePath);
  return auditPdfBuffer(buf, { ...options, filename: String(filePath) });
}
