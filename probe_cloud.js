#!/usr/bin/env node
'use strict';
/**
 * 移动云盘上传 —— 云端环境探测 + 并发自适配 + 测速
 *
 * 作用：
 *   1. 报告 Runner 硬件（CPU 核数 / 内存 / 磁盘 / 系统 / Node 版本）
 *   2. 探测出口带宽与到 EOS 节点的 RTT
 *   3. 阶梯测速：按硬件能力自动选几档并发，实测出最优值
 *   4. 输出机器可读 JSON，供 CI 后续步骤使用
 *
 * 用法：
 *   node probe_cloud.js                 # 只探测环境 + RTT，不上传
 *   node probe_cloud.js --bench 16,32,64,128   # 阶梯测速（需要凭据）
 *   node probe_cloud.js --bench auto --size 400 # 自动档位，每档 400MB
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { execSync, spawn } = require('child_process');

const args = process.argv.slice(2);
function arg(name, def) {
  const i = args.indexOf('--' + name);
  return i >= 0 && args[i + 1] ? args[i + 1] : def;
}

function hasArg(name) { return args.includes('--' + name); }

// ───────────────────────── 环境探测 ─────────────────────────
function inspectEnv() {
  const cpus = os.cpus();
  const totalMB = Math.round(os.totalmem() / 1048576);
  const freeMB = Math.round(os.freemem() / 1048576);

  // 磁盘：取临时目录所在盘
  let diskFreeGB = null, diskTotalGB = null;
  try {
    // Node 18.15+ 在 Linux/macOS 有 statfsSync；Windows 上不可用，退回 PowerShell
    if (typeof fs.statfsSync === 'function' && process.platform !== 'win32') {
      const st = fs.statfsSync(os.tmpdir());
      diskFreeGB = +((st.bavail * st.bsize) / 1073741824).toFixed(1);
      diskTotalGB = +((st.blocks * st.bsize) / 1073741824).toFixed(1);
    } else if (process.platform === 'win32') {
      const drive = (os.tmpdir().match(/^([A-Za-z]:)/) || ['C:'])[0];
      const out = execSync(
        `powershell -NoProfile -Command "(Get-PSDrive -Name '${drive[0]}').Free; (Get-PSDrive -Name '${drive[0]}').Used"`,
        { encoding: 'utf8', windowsHide: true }
      ).trim().split(/\s+/).map(Number);
      if (out.length >= 2 && !out.some(isNaN)) {
        diskFreeGB = +(out[0] / 1073741824).toFixed(1);
        diskTotalGB = +((out[0] + out[1]) / 1073741824).toFixed(1);
      }
    }
  } catch {}

  const env = {
    platform: process.platform,
    arch: process.arch,
    release: os.release(),
    nodeVersion: process.version,
    cpuModel: cpus.length ? cpus[0].model.trim() : 'unknown',
    cpuCores: cpus.length,
    memTotalMB: totalMB,
    memFreeMB: freeMB,
    diskFreeGB, diskTotalGB,
    isGitHubActions: !!process.env.GITHUB_ACTIONS,
    runnerName: process.env.RUNNER_NAME || null,
    runnerOS: process.env.RUNNER_OS || null,
    runnerArch: process.env.RUNNER_ARCH || null,
    // GitHub 托管 runner 大致规格
    runnerClass: classifyRunner(cpus.length, totalMB),
  };
  return env;
}

function classifyRunner(cores, memMB) {
  if (cores <= 2 && memMB <= 7168) return 'GitHub Hosted · 标准 (2C/7G)';
  if (cores >= 4 && memMB >= 14336) return 'GitHub Hosted · 大规格 (4C/16G)';
  if (cores >= 8) return 'GitHub Hosted · 超大 / 自建 runner';
  return `未知 (${cores}C/${(memMB / 1024).toFixed(0)}G)`;
}

/**
 * 按硬件推导合理的并发档位：
 *   · 每个 worker 峰值持有 1 个 partSize 缓冲（默认 20MB）
 *   · 内存安全上限：用它一半内存 / partSize，再留足余量
 *   · CPU：上传是「IO 等待型」，并发可远超核数；但 Node 的 fs.read 走
 *     libuv 线程池（默认 4），核数少时读盘会成为瓶颈，故给核数一个系数
 *   · GitHub 托管 runner 常见 2C/7G、4C/16G，且出口带宽共享、不稳定，
 *     不宜盲目拉高；自建/大规格可更激进
 */
function suggestConcurrency(env, partSizeMB = 20) {
  const memBudgetMB = env.memTotalMB * 0.45;          // 留一半给系统与其他步骤
  const byMem = Math.floor(memBudgetMB / partSizeMB);
  const byCpu = env.cpuCores * 8;                      // 等待型任务，经验系数
  // GitHub 托管 runner 出口带宽共享，过高并发反而触发限流/重传
  const hardCap = env.isGitHubActions
    ? (env.cpuCores <= 2 ? 64 : env.cpuCores <= 4 ? 128 : 256)
    : 512;
  const recommend = Math.max(8, Math.min(byMem, byCpu, hardCap));
  return {
    recommend,
    byMem, byCpu, hardCap,
    reason: `内存预算 ${memBudgetMB.toFixed(0)}MB / ${partSizeMB}MB = ${byMem}；` +
            `CPU ${env.cpuCores}×8 = ${byCpu}；` +
            `封顶 ${hardCap}${env.isGitHubActions ? '（托管 runner 共享带宽）' : ''}`,
  };
}

// ───────────────────────── RTT 探测 ─────────────────────────
const net = require('net');

/** TCP 握手 RTT —— 不含 TLS/HTTP，才是真实网络往返 */
function tcpRtt(host, port = 443, timeoutMs = 5000) {
  return new Promise((resolve) => {
    const t0 = Date.now();
    const sock = new net.Socket();
    let done = false;
    const finish = (v) => { if (!done) { done = true; sock.destroy(); resolve(v); } };
    sock.setTimeout(timeoutMs);
    sock.on('connect', () => finish(Date.now() - t0));
    sock.on('timeout', () => finish(-1));
    sock.on('error', () => finish(-1));
    try { sock.connect(port, host); } catch { finish(-1); }
  });
}

async function probeRtt(host, rounds = 6) {
  const samples = [];
  for (let i = 0; i < rounds; i++) {
    const ms = await tcpRtt(host);
    if (ms >= 0) samples.push(ms);
    await new Promise(r => setTimeout(r, 120));
  }
  const ok = samples.slice().sort((a, b) => a - b);
  if (!ok.length) return { host, ok: false };
  return {
    host, ok: true,
    min: ok[0], median: ok[Math.floor(ok.length / 2)], max: ok[ok.length - 1],
    samples: ok,
  };
}

// ───────────────────────── 测速 ─────────────────────────
function makeTestFile(dir, mb) {
  const size = mb * 1048576;
  // 剩余空间预检：留 300MB 余量给 /tmp 其他文件与 swap
  let freeBytes = null;
  try {
    if (typeof fs.statfsSync === 'function') {
      const st = fs.statfsSync(dir);
      freeBytes = st.bavail * st.bsize;
    }
  } catch {}
  if (freeBytes !== null && freeBytes < size + 300 * 1048576) {
    throw new Error(
      `磁盘空间不足：需要 ${mb}MB + 300MB 余量，当前仅 ${(freeBytes / 1048576).toFixed(0)}MB 可用（${dir}）`
    );
  }

  const p = path.join(dir, `_speedtest_${Date.now()}.bin`);
  const fd = fs.openSync(p, 'w');
  try {
    // 不用 crypto.randomBytes：容器里熵池可能未初始化，会阻塞数分钟。
    // 内容只要"唯一"即可避免秒传，伪随机足够。用 xorshift 快速填充。
    const CHUNK = Math.min(4 * 1048576, size);
    const buf = Buffer.allocUnsafe(CHUNK);
    let state = (Date.now() ^ (process.pid * 2654435761)) >>> 0 || 1;
    for (let i = 0; i < CHUNK; i += 4) {
      state ^= state << 13; state >>>= 0;
      state ^= state >>> 17;
      state ^= state << 5;  state >>>= 0;
      buf[i] = state & 0xff;
      if (i + 1 < CHUNK) buf[i + 1] = (state >>> 8) & 0xff;
      if (i + 2 < CHUNK) buf[i + 2] = (state >>> 16) & 0xff;
      if (i + 3 < CHUNK) buf[i + 3] = (state >>> 24) & 0xff;
    }
    let written = 0;
    for (; written < size; written += CHUNK) {
      const n = Math.min(CHUNK, size - written);
      fs.writeSync(fd, buf, 0, n);
    }
    // 只在最后 fsync 一次，保证数据真正落盘（不影响计速）
    try { fs.fsyncSync(fd); } catch {}
  } finally {
    fs.closeSync(fd);
  }
  return p;
}

function runUpload(file, conc) {
  return new Promise((resolve) => {
    const t0 = Date.now();
    const chunks = [];
    const p = spawn(process.execPath, [
      path.join(__dirname, 'caiyun_up.js'), file,
      '--concurrency', String(conc),
      '--name', `speedtest-c${conc}-${Date.now()}.bin`,
      '--no-resume',
    ], { cwd: __dirname, env: process.env });
    p.stdout.on('data', d => chunks.push(d.toString()));
    p.stderr.on('data', d => chunks.push(d.toString()));
    p.on('close', (code) => {
      const s = chunks.join('');
      const m = s.match(/上传完成:\s*([\d.]+)\s*MB\s*\/\s*([\d.]+)s\s*=\s*([\d.]+)\s*MB\/s\s*\(([\d.]+)\s*Mbps\)/);
      const scan = s.match(/扫描完成\s*([\d.]+)s/);
      resolve({
        conc, code,
        complete: /complete 成功/.test(s),
        scanSec: scan ? parseFloat(scan[1]) : null,
        mb: m ? parseFloat(m[1]) : null,
        sec: m ? parseFloat(m[2]) : null,
        mbps: m ? parseFloat(m[3]) : null,
        mbpsBits: m ? parseFloat(m[4]) : null,
        wall: (Date.now() - t0) / 1000,
        tail: m ? null : s.slice(-500),
      });
    });
  });
}

// ───────────────────────── 主流程 ─────────────────────────
(async () => {
  const env = inspectEnv();
  const partSizeMB = parseInt(arg('part-size-mb', '20'), 10);
  const sug = suggestConcurrency(env, partSizeMB);

  console.log('══════════ 云端环境 ══════════');
  console.log(`  平台      ${env.platform}/${env.arch}  ${env.release}`);
  console.log(`  Runner    ${env.runnerClass}`);
  if (env.runnerName) console.log(`  名称      ${env.runnerName} (${env.runnerOS}/${env.runnerArch})`);
  console.log(`  CPU       ${env.cpuCores} 核  ${env.cpuModel}`);
  console.log(`  内存      ${env.memTotalMB} MB 总 / ${env.memFreeMB} MB 空闲`);
  console.log(`  磁盘      ${env.diskFreeGB} GB 空闲 / ${env.diskTotalGB} GB`);
  console.log(`  Node      ${env.nodeVersion}`);
  console.log(`  GitHub    ${env.isGitHubActions ? '是' : '否'}`);
  console.log('');
  console.log('══════════ 并发自适配 ══════════');
  console.log(`  建议并发  ${sug.recommend}`);
  console.log(`  推导      ${sug.reason}`);

  // RTT
  console.log('');
  console.log('══════════ 网络探测 ══════════');
  const hosts = [
    'personal-kd-njs.yun.139.com',
    'hcyykj-eos-hhht5-01.eos.huhehaote-8.cmecloud.cn',
    'yun.139.com',
  ];
  const rtts = [];
  for (const h of hosts) {
    const r = await probeRtt(h);
    rtts.push(r);
    if (r.ok) console.log(`  ${h.padEnd(52)} RTT 中位 ${r.median}ms  (${r.min}~${r.max})`);
    else console.log(`  ${h.padEnd(52)} 不可达`);
  }

  const result = { env, suggestion: sug, rtt: rtts, bench: [] };

  // 测速
  if (hasArg('bench')) {
    const spec = arg('bench', 'auto');
    const sizeMB = parseInt(arg('size', '300'), 10);
    let levels;
    if (spec === 'auto') {
      const r = sug.recommend;
      levels = [...new Set([Math.max(16, Math.round(r / 4)), Math.round(r / 2), r].filter(x => x >= 8))];
    } else {
      levels = spec.split(',').map(s => parseInt(s.trim(), 10)).filter(Boolean);
    }
    console.log('');
    console.log(`══════════ 阶梯测速（每档 ${sizeMB}MB） ══════════`);
    const tmpdir = fs.mkdtempSync(path.join(os.tmpdir(), 'caiyun-bench-'));
    try {
      for (const conc of levels) {
        let f = null;
        try {
          f = makeTestFile(tmpdir, sizeMB);
        } catch (e) {
          console.log(`  ✖ 并发 ${String(conc).padStart(3)}: 跳过 —— ${e.message}`);
          result.bench.push({ conc, code: -1, error: e.message, mbps: null });
          continue;
        }
        process.stdout.write(`  ▶ 并发 ${String(conc).padStart(3)} … `);
        const r = await runUpload(f, conc);
        result.bench.push(r);
        try { fs.rmSync(f, { force: true }); } catch {}
        if (r.mbps) {
          process.stdout.write(`\r  ✔ 并发 ${String(conc).padStart(3)}: ${r.sec.toFixed(1)}s  ${r.mbps.toFixed(2)} MB/s (${r.mbpsBits.toFixed(0)} Mbps)  complete=${r.complete}   \n`);
        } else {
          // 失败时总是打印尾部，CI 里没开 CAIYUN_DEBUG 也能定位
          process.stdout.write(`\r  ✖ 并发 ${String(conc).padStart(3)}: 失败 exit=${r.code}\n`);
          if (r.tail) console.log('    ' + r.tail.split('\n').filter(Boolean).slice(-3).join('\n    '));
        }
        await new Promise(r => setTimeout(r, 3000));
      }
    } finally {
      try { fs.rmSync(tmpdir, { recursive: true, force: true }); } catch {}
    }

    const good = result.bench.filter(b => b.mbps);
    if (good.length) {
      const best = good.reduce((a, b) => (b.mbps > a.mbps ? b : a));
      result.best = { conc: best.conc, mbps: best.mbps, mbpsBits: best.mbpsBits };
      console.log('');
      console.log(`  ★ 最优并发 ${best.conc} → ${best.mbps.toFixed(2)} MB/s (${best.mbpsBits.toFixed(0)} Mbps)`);
      if (sug.recommend !== best.conc) {
        console.log(`  （自适配建议 ${sug.recommend}，实测最优 ${best.conc}，建议以实测为准）`);
      }
    }
  }

  // 输出 JSON 供 CI 后续步骤
  const outFile = arg('json', null);
  if (outFile) {
    fs.writeFileSync(outFile, JSON.stringify(result, null, 2));
    console.log(`\n  JSON 已写入 ${outFile}`);
  }
  if (process.env.GITHUB_STEP_SUMMARY && hasArg('bench')) {
    const lines = [
      '## 云端环境与测速', '',
      '| 项目 | 值 |', '| --- | --- |',
      `| Runner | ${env.runnerClass} |`,
      `| CPU | ${env.cpuCores} 核 |`,
      `| 内存 | ${env.memTotalMB} MB |`,
      `| 建议并发 | ${sug.recommend} |`,
      '',
      '| 并发 | 吞吐 (MB/s) | 带宽 (Mbps) | 校验 |', '| --- | --- | --- | --- |',
      ...result.bench.map(b => b.mbps
        ? `| ${b.conc} | ${b.mbps.toFixed(2)} | ${b.mbpsBits.toFixed(0)} | ${b.complete ? '✓' : '✗'} |`
        : `| ${b.conc} | — | — | ✗ |`),
      '',
      result.best ? `**最优：并发 ${result.best.conc} → ${result.best.mbps.toFixed(2)} MB/s (${result.best.mbpsBits.toFixed(0)} Mbps)**` : '',
      '',
    ];
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, lines.join('\n') + '\n');
  }
  if (process.env.GITHUB_OUTPUT && result.best) {
    fs.appendFileSync(process.env.GITHUB_OUTPUT, `best_concurrency=${result.best.conc}\n`);
    fs.appendFileSync(process.env.GITHUB_OUTPUT, `best_mbps=${result.best.mbps.toFixed(2)}\n`);
  }
  if (process.env.GITHUB_OUTPUT && sug.recommend) {
    fs.appendFileSync(process.env.GITHUB_OUTPUT, `suggested_concurrency=${sug.recommend}\n`);
  }
})().catch(e => { console.error('探测失败:', e.message); process.exit(1); });
