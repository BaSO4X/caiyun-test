#!/usr/bin/env node
'use strict';
/**
 * 中国移动云盘 (yun.139.com) 并发分片上传器 —— 单文件真并行
 *
 * 破解要点
 * ────────
 * 网页版单文件只能串行（约 4.5~7 MB/s），根因是服务端对分片做「链式 SHA256」：
 *   EOS 返回 400 InvalidPartOrder / "fail to get previous part hash context"
 *   —— 它要拿上一片的 hash 上下文才能校验下一片。
 *
 * 绕过方式（同源协议：华为云 koodrive multipart / parallelHashCtx）：
 *   parallelHashCtx.h = 该分片【起始位置】的 SHA256 内部状态（8 个 uint32）
 *   客户端自己顺序扫一遍文件算出每片的中间状态，随 partInfos 一起传给服务端；
 *   服务端拿到上下文后不再需要按序推导 → 分片可以任意顺序、任意并发 PUT。
 *
 *   顺带条件（缺一不可）：
 *     · 请求字段 parallelUpload: true
 *     · 每个 partInfo 的 parallelHashCtx = { partOffset, h:[8个uint32] }
 *     · contentHashAlgorithm 必须是 'SHA256'
 *     · 分片边界 64 字节对齐（20MB 天然对齐：20971520 = 327680×64）
 *
 * 结果：单文件（云端只有一个文件、无拆分无合并），32 并发直传，最后 complete 做整体
 *       SHA256 校验，完整性保证。
 *
 * 用法：
 *   node caiyun_up.js <本地文件> [--concurrency 32] [--part-size 20971520]
 *                                 [--parent <目录fileId|/>] [--name 云端文件名]
 *                                 [--config config.json] [--no-resume] [--serial]
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const API_BASE = 'https://personal-kd-njs.yun.139.com/hcy';
const DEFAULT_PART_SIZE = 20 * 1024 * 1024;
const MAX_PART_URL = 100;
const HASH_ALGO = 'SHA256';

// ══════════════════════════ SHA-256 状态机（可导出中间态） ══════════════════════════
const K = new Uint32Array([
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
]);
const H0 = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);

/** h: Uint32Array(8) 就地更新；buf.length 必须是 64 的倍数 */
function sha256Blocks(h, buf, w) {
  for (let off = 0; off < buf.length; off += 64) {
    for (let i = 0; i < 16; i++) {
      const j = off + (i << 2);
      w[i] = (buf[j] << 24) | (buf[j + 1] << 16) | (buf[j + 2] << 8) | buf[j + 3];
    }
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15], y = w[i - 2];
      const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      hh = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + b) >>> 0; h[2] = (h[2] + c) >>> 0; h[3] = (h[3] + d) >>> 0;
    h[4] = (h[4] + e) >>> 0; h[5] = (h[5] + f) >>> 0; h[6] = (h[6] + g) >>> 0; h[7] = (h[7] + hh) >>> 0;
  }
}

// ══════════════════════════ 签名 ══════════════════════════
function md5hex(s) { return crypto.createHash('md5').update(s).digest('hex'); }
function randStr(n) {
  const cs = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  let s = ''; for (let i = 0; i < n; i++) s += cs[Math.floor(Math.random() * cs.length)];
  return s;
}
function fmtTs(d) {
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ` +
         `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}
function makeSign(dataObj) {
  let s = '';
  if (dataObj) { s = encodeURIComponent(JSON.stringify(dataObj)); s = s.split('').sort().join(''); }
  const r = md5hex(Buffer.from(s, 'utf8').toString('base64'));
  const ts = fmtTs(new Date());
  const rnd = randStr(16);
  const sign = md5hex(r + md5hex(ts + ':' + rnd)).toUpperCase();
  return `${ts},${rnd},${sign}`;
}

// ══════════════════════════ HTTP ══════════════════════════
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * 凭据来源优先级：
 *   1) 环境变量 CAIYUN_CONFIG_JSON  —— 整份 config JSON（GitHub Actions secret 用这个）
 *   2) 环境变量 CAIYUN_AUTHORIZATION + CAIYUN_COOKIE [+ CAIYUN_SKEY] —— 拆开传
 *   3) config.json 文件
 * CI 里绝不把凭据写进文件，避免残留。
 */
function configFromEnv() {
  const raw = process.env.CAIYUN_CONFIG_JSON;
  if (raw && raw.trim()) {
    let cfg;
    try { cfg = JSON.parse(raw); } catch (e) { throw new Error('CAIYUN_CONFIG_JSON 不是合法 JSON: ' + e.message); }
    return cfg;
  }
  const auth = process.env.CAIYUN_AUTHORIZATION;
  const cookie = process.env.CAIYUN_COOKIE;
  if (auth && cookie) {
    const cfg = {
      baseHeaders: {
        Accept: 'application/json, text/plain, */*',
        'Content-Type': 'application/json;charset=UTF-8',
        caller: 'web',
        'x-yun-module-type': 100,
        'x-yun-op-type': 1,
        'X-Deviceinfo': process.env.CAIYUN_DEVICEINFO || '||9|7.18.3|edge||06aa192cc8671157312eeab276e3f2d0||windows 10||zh-CN|||',
        'CMS-DEVICE': 'default',
        'x-yun-channel-source': '10000034',
        'x-huawei-channelSrc': '10000034',
        'x-SvcType': 1,
        'x-yun-svc-type': 1,
        'x-m4c-caller': 'PC',
        'x-m4c-src': '10002',
        'x-inner-ntwk': '2',
        'mcloud-route': '001',
        'mcloud-version': '7.18.3',
        'mcloud-channel': '1000101',
        'mcloud-client': '10701',
        'mcloud-skey': process.env.CAIYUN_SKEY || '',
        'INNER-HCY-ROUTER-HTTPS': 1,
        'x-yun-app-channel': '10000034',
        'x-yun-client-info': process.env.CAIYUN_CLIENTINFO || '||9|7.18.3|edge||06aa192cc8671157312eeab276e3f2d0||windows 10||zh-CN|||ZWRnZQ==||',
        Authorization: auth,
        'x-yun-api-version': 'v1',
      },
      cookie,
      userAgent: process.env.CAIYUN_UA || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/160.0.0.0 Safari/537.36 Edg/160.0.0.0',
    };
    if (!cfg.baseHeaders['mcloud-skey']) delete cfg.baseHeaders['mcloud-skey'];
    return cfg;
  }
  return null;
}

function loadConfig(p) {
  // 优先环境变量；没有才回落文件。CI 里文件通常不存在，要给出可操作的报错。
  let cfg = configFromEnv();
  if (!cfg) {
    if (!fs.existsSync(p)) {
      throw new Error(
        `未找到凭据。二选一：\n` +
        `  · 设置环境变量 CAIYUN_CONFIG_JSON（CI 推荐）\n` +
        `  · 或提供 config.json 于 ${p}`
      );
    }
    cfg = JSON.parse(fs.readFileSync(p, 'utf8'));
  }
  if (!cfg.baseHeaders || !cfg.baseHeaders.Authorization) throw new Error('凭据缺少 Authorization');
  if (!cfg.cookie) throw new Error('凭据缺少 cookie');
  return cfg;
}

function apiHeaders(cfg, dataObj) {
  const h = Object.assign({}, cfg.baseHeaders);
  h['Cookie'] = cfg.cookie;
  if (cfg.userAgent) h['User-Agent'] = cfg.userAgent;
  h['mcloud-sign'] = makeSign(dataObj);
  return h;
}

async function api(cfg, p, body, { retries = 4 } = {}) {
  let lastErr;
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      const res = await fetch(API_BASE + p, {
        method: 'POST', headers: apiHeaders(cfg, body), body: JSON.stringify(body),
      });
      const text = await res.text();
      let json;
      try { json = JSON.parse(text); } catch { throw new Error(`${p} 非 JSON ${res.status}: ${text.slice(0, 160)}`); }
      if (!json.success) throw new Error(`${p} 失败 code=${json.code} msg=${json.message || ''}`);
      return json.data;
    } catch (e) {
      lastErr = e;
      if (attempt < retries) await sleep(800 * Math.pow(2, attempt));
    }
  }
  throw lastErr;
}

// ══════════════════════════ 分片 & 哈希 ══════════════════════════
function buildParts(size, partSize) {
  const total = Math.ceil(size / partSize);
  const parts = [];
  for (let i = 0; i < total; i++) {
    const offset = i * partSize;
    parts.push({ partNumber: i + 1, offset, size: Math.min(partSize, size - offset) });
  }
  return parts;
}

/**
 * 单遍扫文件：
 *   · ctxs[i] = 第 i 片起始处的 SHA256 内部状态（8×uint32）
 *   · contentHash = 整文件 SHA256 hex
 *
 * 分片边界必须 64 字节对齐才能导出中间状态。partSize=20MB 天然满足，
 * 但【最后一个分片】的尾块通常不是 64 倍数 —— 这没关系：
 * 协议里 hashCtx 只需要「该片起始处」的状态，而末片起始位置是
 * (n-1)*partSize，仍是 64 倍数。所以只要求非末片 size 对齐。
 */
function scanFile(file, parts, onProgress) {
  const h = Uint32Array.from(H0);
  const w = new Uint32Array(64);
  const ctxs = new Array(parts.length);
  const CHUNK = 8 * 1024 * 1024;
  const buf = Buffer.allocUnsafe(CHUNK);
  const fullHash = crypto.createHash('sha256');
  let done = 0, lastTick = 0;

  for (let pi = 0; pi < parts.length; pi++) {
    const p = parts[pi];
    const isLast = pi === parts.length - 1;
    // 起始偏移必须 64 对齐（否则无法在此处导出状态）
    if (p.offset % 64 !== 0) {
      throw new Error(`分片 ${p.partNumber} 起始偏移 ${p.offset} 未按 64 字节对齐，无法导出 SHA256 上下文`);
    }
    ctxs[pi] = Array.from(h);
    let remaining = p.size, pos = p.offset;
    while (remaining > 0) {
      const n = Math.min(CHUNK, remaining);
      let got = 0;
      while (got < n) {
        const r = fs.readSync(fd_global, buf, got, n - got, pos + got);
        if (r <= 0) throw new Error('读文件提前结束');
        got += r;
      }
      let view = buf.subarray(0, n);
      // 只有 64 对齐的整块才能喂给状态机；末片尾部残块单独交给 crypto 计算 contentHash
      const usable = view.length - (view.length % 64);
      if (usable > 0) sha256Blocks(h, view.subarray(0, usable), w);
      fullHash.update(view);
      pos += n; remaining -= n; done += n;
      const now = Date.now();
      if (onProgress && now - lastTick > 300) { lastTick = now; onProgress(done); }
    }
  }
  if (onProgress) onProgress(done);
  return { ctxs, contentHash: fullHash.digest('hex') };
}

// 全局 fd（scanFile 内用同步读，避免层层传参）
let fd_global = null;

function readSlice(fd, offset, len) {
  const b = Buffer.allocUnsafe(len);
  let r = 0;
  while (r < len) {
    const n = fs.readSync(fd, b, r, len - r, offset + r);
    if (n <= 0) throw new Error(`读取文件在 offset=${offset + r} 处提前结束`);
    r += n;
  }
  return b;
}

// ══════════════════════════ 会话 API ══════════════════════════
function partInfoObj(p, ctxs, isLast) {
  const pi = {
    parallelHashCtx: { partOffset: p.offset },
    partNumber: p.partNumber,
    partSize: p.size,
  };
  // 协议：并发上传时「除第一个分片外」各片必填 hashCtx；
  // 最后一个分片取起始处状态即可（起始偏移天然 64 对齐），照常带上。
  pi.parallelHashCtx.h = ctxs[p.partNumber - 1];
  return pi;
}

async function createSession(cfg, { name, size, contentHash, parentFileId, parts, ctxs, parallel }) {
  const initial = parts.slice(0, MAX_PART_URL).map((p) => partInfoObj(p, ctxs));
  const body = {
    parentFileId: parentFileId || '/',
    name, type: 'file', size,
    fileRenameMode: 'auto_rename',
    contentType: 'application/octet-stream',
    contentHash,
    contentHashAlgorithm: HASH_ALGO,
    parallelUpload: !!parallel,
    partInfos: initial,
  };
  return api(cfg, '/file/create', body);
}

async function getUploadUrls(cfg, fileId, uploadId, parts, ctxs, parallel) {
  const out = new Map();
  for (let i = 0; i < parts.length; i += MAX_PART_URL) {
    const chunk = parts.slice(i, i + MAX_PART_URL);
    const body = {
      fileId, uploadId,
      partInfos: chunk.map((p) => partInfoObj(p, ctxs)),
    };
    const data = await api(cfg, '/file/getUploadUrl', body);
    (data.partInfos || []).forEach((pi) => { if (pi.uploadUrl) out.set(pi.partNumber, pi.uploadUrl); });
  }
  return out;
}

async function completeUpload(cfg, fileId, uploadId, contentHash) {
  return api(cfg, '/file/complete', { fileId, uploadId, contentHash, contentHashAlgorithm: HASH_ALGO });
}

// ══════════════════════════ PUT ══════════════════════════
/** 用 AbortController 做超时；返回 {ok, status, err} */
async function putOnce(url, buf, timeoutMs) {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: buf,
      signal: ac.signal,
    });
    clearTimeout(timer);
    if (res.status === 200 || res.status === 204) {
      await res.arrayBuffer().catch(() => {});
      return { ok: true };
    }
    const t = await res.text().catch(() => '');
    return { ok: false, status: res.status, err: t.slice(0, 120) };
  } catch (e) {
    clearTimeout(timer);
    return { ok: false, aborted: true, err: e.name || e.message };
  }
}

const PUT_TIMEOUT = 240000;   // 单片硬超时（20MB 正常 0.5~3s）

async function putPart(url, buf, { retries = 5 } = {}) {
  let last = null;
  for (let attempt = 0; attempt <= retries; attempt++) {
    last = await putOnce(url, buf, PUT_TIMEOUT);
    if (last.ok) return last;
    // 4xx（非超时/限流）是硬错误，别浪费重试
    if (last.status && last.status >= 400 && last.status < 500 && last.status !== 408 && last.status !== 429) {
      throw new Error(`PUT ${last.status} ${last.err}`);
    }
    if (attempt < retries) await sleep(400 * Math.pow(2, attempt));
  }
  throw new Error(`分片重试耗尽: ${last && (last.err || last.status)}`);
}

// ══════════════════════════ 主流程 ══════════════════════════
function statePathFor(file) { return file + '.caiyun-upload.json'; }

async function uploadParallel(cfg, file, opts) {
  const concurrency = opts.concurrency || 32;
  const partSize = opts.partSize || DEFAULT_PART_SIZE;
  const parentFileId = opts.parentFileId || '/';
  const useResume = opts.resume !== false;
  const serial = !!opts.serial;

  const stat = fs.statSync(file);
  const size = stat.size;
  const name = opts.name || path.basename(file);
  const sp = statePathFor(file);
  const parts = buildParts(size, partSize);

  console.log(`文件: ${file}`);
  console.log(`大小: ${(size / 1073741824).toFixed(3)} GB (${size} 字节)`);
  console.log(`分片: ${(partSize / 1048576).toFixed(0)} MB × ${parts.length} 片   并发: ${serial ? 1 : concurrency}` + (serial ? '   [串行模式]' : '   [parallelUpload+hashCtx 并行]'));

  // ── 1) 扫描：每片起始 SHA256 上下文 + 整文件 contentHash
  let state = null;
  if (useResume && fs.existsSync(sp)) {
    try { state = JSON.parse(fs.readFileSync(sp, 'utf8')); if (state.size !== size) state = null; } catch { state = null; }
  }

  let ctxs, contentHash;
  if (state && state.contentHash && state.ctxs && state.ctxs.length === parts.length) {
    ctxs = state.ctxs; contentHash = state.contentHash;
    console.log('复用已缓存的分片 hashCtx 与 contentHash');
  } else {
    fd_global = fs.openSync(file, 'r');
    const t0 = Date.now();
    const r = scanFile(file, parts, (done) => {
      process.stdout.write(`\r  计算分片 SHA256 上下文 ${((done / size) * 100).toFixed(0)}%   `);
    });
    fs.closeSync(fd_global); fd_global = null;
    ctxs = r.ctxs; contentHash = r.contentHash;
    process.stdout.write(`\r  扫描完成 ${((Date.now() - t0) / 1000).toFixed(1)}s  contentHash=${contentHash.slice(0, 16)}…\n`);
    if (useResume) {
      state = { size, contentHash, ctxs, fileId: null, uploadId: null, doneParts: [] };
      fs.writeFileSync(sp, JSON.stringify(state));
    }
  }

  // ── 2) 建会话（或复用断点）
  let fileId = state && state.fileId, uploadId = state && state.uploadId;
  let doneParts = new Set((state && state.doneParts) || []);
  let firstUrls = null;   // create 响应里自带的首批分片 URL
  if (!fileId || !uploadId) {
    const created = await createSession(cfg, { name, size, contentHash, parentFileId, parts, ctxs, parallel: !serial });
    if (created.rapidUpload || created.exist) {
      console.log('秒传命中：服务端已有相同内容，无需上传。');
      if (useResume) fs.rmSync(sp, { force: true });
      return { fileId: created.fileId, rapid: true };
    }
    fileId = created.fileId; uploadId = created.uploadId;
    console.log(`会话已创建 fileId=${fileId} uploadId=${uploadId}`);
    firstUrls = new Map();
    (created.partInfos || []).forEach((pi) => { if (pi.uploadUrl) firstUrls.set(pi.partNumber, pi.uploadUrl); });
    if (useResume) {
      state.fileId = fileId; state.uploadId = uploadId; state.doneParts = [];
      fs.writeFileSync(sp, JSON.stringify(state));
    }
  } else {
    console.log(`断点续传: 复用会话 fileId=${fileId}，已完成 ${doneParts.size}/${parts.length} 片`);
  }

  // ── 3) 取分片 URL（已有首批则只补缺）
  const pending = parts.filter((p) => !doneParts.has(p.partNumber));
  let urlMap;
  if (firstUrls && firstUrls.size) {
    urlMap = firstUrls;
    const missing = pending.filter((p) => !urlMap.has(p.partNumber));
    if (missing.length) {
      console.log(`补取 ${missing.length} 个分片地址…`);
      const more = await getUploadUrls(cfg, fileId, uploadId, missing, ctxs, !serial);
      more.forEach((v, k) => urlMap.set(k, v));
    }
  } else {
    console.log(`获取 ${pending.length} 个分片地址…`);
    const tUrl = Date.now();
    urlMap = await getUploadUrls(cfg, fileId, uploadId, pending, ctxs, !serial);
    console.log(`  已取 ${urlMap.size} 个 (${((Date.now() - tUrl) / 1000).toFixed(1)}s)`);
  }

  // ── 4) 上传：预读 + 受控并发（避免 32×20MB 同时分配 → GC 卡顿）
  const fd = fs.openSync(file, 'r');
  const queue = pending.slice();
  let sentBytes = 0, completed = 0;
  const totalBytes = pending.reduce((a, p) => a + p.size, 0);
  const t0 = Date.now();
  let lastT = t0, lastBytes = 0;
  const failures = [];
  const workers = Math.max(1, serial ? 1 : Math.min(concurrency, pending.length || 1));

  // 读盘用独立线程池：Node 的 fs.read 异步走 libuv 线程池，不阻塞事件循环
  async function readSliceAsync(fd, offset, len) {
    const buf = Buffer.allocUnsafe(len);
    let r = 0;
    while (r < len) {
      const n = await new Promise((res, rej) =>
        fs.read(fd, buf, r, len - r, offset + r, (e, br) => (e ? rej(e) : res(br))));
      if (n <= 0) throw new Error(`读取文件在 offset=${offset + r} 处提前结束`);
      r += n;
    }
    return buf;
  }

  const reporter = setInterval(() => {
    const now = Date.now();
    const dt = (now - lastT) / 1000;
    const inst = dt > 0 ? (sentBytes - lastBytes) / dt / 1048576 : 0;
    lastT = now; lastBytes = sentBytes;
    const secs = (now - t0) / 1000;
    const avg = secs > 0 ? sentBytes / secs / 1048576 : 0;
    const pct = totalBytes ? (sentBytes / totalBytes) * 100 : 100;
    process.stdout.write(
      `\r  ${pct.toFixed(1).padStart(5)}%  ${String(completed).padStart(3)}/${pending.length} 片  ` +
      `瞬时 ${inst.toFixed(1).padStart(5)} MB/s  平均 ${avg.toFixed(1).padStart(5)} MB/s (${(avg * 8).toFixed(0).padStart(4)} Mbps)   `);
  }, 500);

  async function worker() {
    for (;;) {
      const p = queue.shift();
      if (!p) return;
      const url = urlMap.get(p.partNumber);
      if (!url) { failures.push({ part: p.partNumber, err: '无 uploadUrl' }); continue; }
      try {
        const buf = await readSliceAsync(fd, p.offset, p.size);
        await putPart(url, buf);
        doneParts.add(p.partNumber);
        sentBytes += p.size; completed++;
        if (useResume && completed % 8 === 0) {
          state.doneParts = [...doneParts];
          fs.writeFileSync(sp, JSON.stringify(state));
        }
      } catch (e) {
        failures.push({ part: p.partNumber, err: e.message });
      }
    }
  }

  try {
    await Promise.all(Array.from({ length: workers }, worker));
  } finally {
    clearInterval(reporter);
    fs.closeSync(fd);
    process.stdout.write('\n');
  }

  const secs = (Date.now() - t0) / 1000;
  const mbps = secs > 0 ? sentBytes / secs / 1048576 : 0;
  console.log(`上传完成: ${(sentBytes / 1048576).toFixed(0)} MB / ${secs.toFixed(1)}s = ${mbps.toFixed(2)} MB/s (${(mbps * 8).toFixed(0)} Mbps)`);
  if (failures.length) {
    console.log(`失败 ${failures.length} 片，状态已保存，重跑可续传：`);
    console.log(failures.slice(0, 10));
    if (useResume) { state.doneParts = [...doneParts]; fs.writeFileSync(sp, JSON.stringify(state)); }
    throw new Error('部分分片上传失败');
  }
  if (useResume) { state.doneParts = [...doneParts]; fs.writeFileSync(sp, JSON.stringify(state)); }

  // ── 5) 合并 + 整体校验
  console.log('提交 complete（服务端校验整体 contentHash）…');
  const tc = Date.now();
  const res = await completeUpload(cfg, fileId, uploadId, contentHash);
  console.log(`complete 成功 (${((Date.now() - tc) / 1000).toFixed(1)}s): ${JSON.stringify(res).slice(0, 200)}`);
  if (useResume) fs.rmSync(sp, { force: true });
  return { fileId, mbps, seconds: secs, parts: parts.length, bytes: sentBytes };
}

// ══════════════════════════ CLI ══════════════════════════
function parseArgs(argv) {
  const a = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const t = argv[i];
    if (t.startsWith('--')) {
      const k = t.slice(2);
      if (k === 'no-resume') { a.resume = false; continue; }
      if (k === 'serial') { a.serial = true; continue; }
      const v = argv[i + 1];
      if (v === undefined || v.startsWith('--')) a[k] = true;
      else { a[k] = v; i++; }
    } else a._.push(t);
  }
  return a;
}

(async () => {
  const argv = parseArgs(process.argv.slice(2));
  // CI 友好：参数也可由环境变量给出
  const file = argv._[0] || process.env.CAIYUN_FILE;
  if (!file) {
    console.error('用法: node caiyun_up.js <本地文件> [--concurrency 32] [--part-size 20971520] [--parent /] [--name x] [--config config.json] [--serial] [--no-resume]');
    console.error('  或设置环境变量 CAIYUN_FILE / CAIYUN_CONCURRENCY / CAIYUN_PARENT / CAIYUN_NAME');
    process.exit(1);
  }
  const cfgPath = argv.config || process.env.CAIYUN_CONFIG_FILE || path.join(__dirname, 'config.json');
  const isCI = !!process.env.CI || !!process.env.GITHUB_ACTIONS;

  const cfg = loadConfig(cfgPath);
  const r = await uploadParallel(cfg, path.resolve(file), {
    concurrency: argv.concurrency
      ? parseInt(argv.concurrency, 10)
      : parseInt(process.env.CAIYUN_CONCURRENCY || '32', 10),
    partSize: argv['part-size'] ? parseInt(argv['part-size'], 10) : DEFAULT_PART_SIZE,
    parentFileId: argv.parent || process.env.CAIYUN_PARENT || '/',
    name: typeof argv.name === 'string' ? argv.name : (process.env.CAIYUN_NAME || undefined),
    resume: argv.resume !== false,
    serial: !!argv.serial,
  });
  console.log('完成:', JSON.stringify(r));

  // 写 GitHub Actions step summary
  if (isCI && process.env.GITHUB_STEP_SUMMARY && !r.rapid) {
    const gb = r.bytes ? (r.bytes / 1073741824).toFixed(2) : null;
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, [
      '## 移动云盘上传结果',
      '',
      `| 项目 | 值 |`,
      `| --- | --- |`,
      `| 文件 | \`${path.basename(file)}\` |`,
      `| 大小 | ${gb ? gb + ' GB' : '—'} |`,
      `| 云端 fileId | \`${r.fileId}\` |`,
      `| 分片数 | ${r.parts} |`,
      `| 用时 | ${r.seconds.toFixed(1)} s |`,
      `| 吞吐 | ${r.mbps.toFixed(2)} MB/s |`,
      `| 带宽 | ${(r.mbps * 8).toFixed(0)} Mbps |`,
      '',
    ].join('\n'));
  }
})().catch((e) => { console.error('\n失败:', e.message); process.exit(1); });
