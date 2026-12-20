'use strict';
// 诊断：控制面(API) vs 数据面(EOS PUT) 到底哪个不通
// 在 Azure runner 上跑，逐层定位：
//   1) DNS 解析
//   2) TCP 443 握手
//   3) TLS 握手 + 首字节
//   4) 小 PUT（1MB）能否成功
//   5) 大 PUT（20MB）要多久
const fs = require('fs');
const path = require('path');
const net = require('net');
const tls = require('tls');
const crypto = require('crypto');
const { performance } = require('perf_hooks');

const API_HOST = 'personal-kd-njs.yun.139.com';
const EOS_HOST = 'hcyykj-eos-hhht5-01.eos.huhehaote-8.cmecloud.cn';

function ms(t0) { return (performance.now() - t0).toFixed(0) + 'ms'; }

async function resolve(host) {
  const { promises: dns } = require('dns');
  const t0 = performance.now();
  try {
    const r = await dns.lookup(host, { all: true });
    return { ok: true, ms: +ms(t0).replace('ms', ''), addrs: r.map(x => x.address).slice(0, 4) };
  } catch (e) {
    return { ok: false, ms: +ms(t0).replace('ms', ''), err: e.code || e.message };
  }
}

function tcpConnect(host, port = 443, timeout = 15000) {
  return new Promise((resolve) => {
    const t0 = performance.now();
    const s = new net.Socket();
    let done = false;
    const fin = (v) => { if (!done) { done = true; s.destroy(); resolve(v); } };
    s.setTimeout(timeout);
    s.on('connect', () => fin({ ok: true, ms: +ms(t0).replace('ms', '') }));
    s.on('timeout', () => fin({ ok: false, ms: +ms(t0).replace('ms', ''), err: 'timeout' }));
    s.on('error', (e) => fin({ ok: false, ms: +ms(t0).replace('ms', ''), err: e.code || e.message }));
    try { s.connect(port, host); } catch (e) { fin({ ok: false, err: e.message }); }
  });
}

function tlsHandshake(host, timeout = 20000) {
  return new Promise((resolve) => {
    const t0 = performance.now();
    let done = false;
    const fin = (v) => { if (!done) { done = true; try { sock.destroy(); } catch {} resolve(v); } };
    const sock = tls.connect({ host, port: 443, servername: host, rejectUnauthorized: false, timeout }, () => {
      fin({ ok: true, ms: +ms(t0).replace('ms', ''), proto: sock.getProtocol(), cipher: sock.getCipher() && sock.getCipher().name });
    });
    sock.on('timeout', () => fin({ ok: false, ms: +ms(t0).replace('ms', ''), err: 'timeout' }));
    sock.on('error', (e) => fin({ ok: false, ms: +ms(t0).replace('ms', ''), err: e.code || e.message }));
  });
}

// 直接对 EOS 做一次 HEAD，看能不能拿到响应
async function httpHead(host, timeoutMs = 20000) {
  const { URL } = require('url');
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  const t0 = performance.now();
  try {
    const r = await fetch(`https://${host}/`, { method: 'HEAD', signal: ac.signal });
    clearTimeout(timer);
    return { ok: true, ms: +ms(t0).replace('ms', ''), status: r.status };
  } catch (e) {
    clearTimeout(timer);
    return { ok: false, ms: +ms(t0).replace('ms', ''), err: e.name === 'AbortError' ? 'timeout' : (e.cause && e.cause.code) || e.message };
  }
}

// 走完整上传链路，只传 1 片，测真实数据面
async function realPutTest(sizeMB) {
  const { spawn } = require('child_process');
  return new Promise((resolve) => {
    const dir = fs.mkdtempSync(path.join(require('os').tmpdir(), 'diag-'));
    const f = path.join(dir, `diag-${sizeMB}mb.bin`);
    // 快速伪随机填充
    const CHUNK = Math.min(4 * 1048576, sizeMB * 1048576);
    const buf = Buffer.allocUnsafe(CHUNK);
    let st = (Date.now() ^ 0x9e3779b9) >>> 0 || 1;
    for (let i = 0; i < CHUNK; i += 4) {
      st ^= st << 13; st >>>= 0; st ^= st >>> 17; st ^= st << 5; st >>>= 0;
      buf[i] = st & 0xff;
      if (i + 1 < CHUNK) buf[i + 1] = (st >>> 8) & 0xff;
      if (i + 2 < CHUNK) buf[i + 2] = (st >>> 16) & 0xff;
      if (i + 3 < CHUNK) buf[i + 3] = (st >>> 24) & 0xff;
    }
    const fd = fs.openSync(f, 'w');
    const total = sizeMB * 1048576;
    for (let w = 0; w < total; w += CHUNK) fs.writeSync(fd, buf, 0, Math.min(CHUNK, total - w));
    fs.closeSync(fd);

    const t0 = Date.now();
    const out = [];
    const p = spawn(process.execPath, [
      path.join(__dirname, 'caiyun_up.js'), f,
      '--concurrency', '1', '--part-size', String(Math.min(total, 20 * 1048576)),
      '--name', `diag-${sizeMB}mb-${Date.now()}.bin`, '--no-resume',
    ], { cwd: __dirname, env: process.env });
    const killer = setTimeout(() => { try { p.kill('SIGKILL'); } catch {} }, 120000); // 最多等 2 分钟
    p.stdout.on('data', d => out.push(d.toString()));
    p.stderr.on('data', d => out.push(d.toString()));
    p.on('close', (code) => {
      clearTimeout(killer);
      const s = out.join('');
      const m = s.match(/上传完成:\s*([\d.]+)\s*MB\s*\/\s*([\d.]+)s\s*=\s*([\d.]+)\s*MB\/s/);
      try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
      resolve({
        ok: !!m, code, wallSec: (Date.now() - t0) / 1000,
        mbps: m ? parseFloat(m[3]) : null,
        tail: m ? null : s.split('\n').filter(l => l.trim()).slice(-6).join('\n'),
      });
    });
  });
}

(async () => {
  console.log('════════════ 数据面 vs 控制面 诊断 ════════════');
  const now = new Date().toISOString();
  console.log(`时间: ${now}`);
  console.log(`出口IP: ${(await fetch('https://api.ipify.org').then(r => r.text()).catch(() => '未知'))}`);
  console.log('');

  for (const host of [API_HOST, EOS_HOST]) {
    console.log(`── ${host}`);
    const d = await resolve(host);
    console.log(`   DNS     : ${d.ok ? `✓ ${d.ms}ms  ${d.addrs.join(', ')}` : `✗ ${d.err}`}`);
    const c = await tcpConnect(host);
    console.log(`   TCP 443 : ${c.ok ? `✓ ${c.ms}` : `✗ ${c.ms} ${c.err}`}`);
    if (c.ok) {
      const t = await tlsHandshake(host);
      console.log(`   TLS     : ${t.ok ? `✓ ${t.ms}  ${t.proto}` : `✗ ${t.ms} ${t.err}`}`);
    }
    const h = await httpHead(host);
    console.log(`   HTTP HEAD: ${h.ok ? `✓ ${h.ms} status=${h.status}` : `✗ ${h.ms} ${h.err}`}`);
    console.log('');
  }

  console.log('── 真实上传链路（单并发，1片）');
  const r1 = await realPutTest(20);
  if (r1.ok) console.log(`   20MB 单片: ✓ ${r1.wallSec.toFixed(1)}s  ${r1.mbps.toFixed(2)} MB/s`);
  else {
    console.log(`   20MB 单片: ✗ 失败/超时 (${r1.wallSec.toFixed(0)}s, exit=${r1.code})`);
    if (r1.tail) console.log('   ' + r1.tail.replace(/\n/g, '\n   '));
  }

  console.log('');
  console.log('════════════ 结论 ════════════');
  if (!r1.ok) {
    console.log('数据面 PUT 不通 —— Azure 出口到移动云呼和浩特 EOS 被阻断或极慢。');
    console.log('这种环境下并发再高也无用，须换国内 runner 或让 runner 走代理。');
  } else if (r1.mbps < 5) {
    console.log('数据面通但很慢 —— 跨境链路质量差，并发可部分弥补。');
  } else {
    console.log('数据面正常，可在 Azure 上做并发上传。');
  }
})().catch(e => { console.error('诊断失败:', e.message); process.exit(1); });
