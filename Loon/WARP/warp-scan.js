/**
 * WARP 端点优选（Loon cron 脚本，也可在 Loon 的脚本列表里手动运行）
 *
 * 原理：Loon 脚本不能直接发 UDP，但 $httpClient 可以用 `node` 参数指定一个
 * "Loon 格式的节点描述"发请求。本脚本对每个候选端点临时拼一个 WireGuard 节点，
 * 经它请求 test_url（默认 https://1.1.1.1/cdn-cgi/trace），请求成功就说明
 * WireGuard 握手和数据都通了，用时 = 握手 + 一次 HTTPS 请求。
 *
 * 结果：把成功次数最多、耗时最短的前 keep 个端点（ip:port）以 JSON 数组写入
 * $persistentStore 的 warp_best_endpoints，Sub-Store 脚本 warp-endpoints.js 读取它生成节点。
 *
 * 重要：plugin 里填的私钥请用一个"单独的测速用 WARP 账号"，不要用正在使用的节点那把私钥。
 * WireGuard 服务端按公钥认人，同一把私钥从别的端点握手，可能把正在用的连接挤掉。
 *
 * 脚本不会把私钥写进日志、通知或本地存储。
 */

const STORE_KEY = 'warp_best_endpoints';
const META_KEY = 'warp_best_meta';
const FORMAT_KEY = 'warp_scan_node_format';
const DEFAULT_PUBLIC_KEY = 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=';

// Cloudflare WARP 常用 IPv4 端点网段（均为 /24）
const CIDR24 = [
  '162.159.192', '162.159.193', '162.159.195', '162.159.204',
  '188.114.96', '188.114.97', '188.114.98', '188.114.99',
];
// WARP 端点可用的 UDP 端口
const ALL_PORTS = [
  500, 854, 859, 864, 878, 880, 890, 891, 894, 903,
  908, 928, 934, 939, 942, 943, 945, 946, 955, 968,
  987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387,
  1701, 1843, 2371, 2408, 2506, 3138, 3476, 3581, 3854, 4177,
  4198, 4233, 4500, 5279, 5956, 7103, 7152, 7156, 7281, 7559,
  8319, 8742, 8854, 8886,
];

const ARG = parseArgs(typeof $argument !== 'undefined' ? $argument : null);
const CFG = {
  privateKey: str(ARG.private_key),
  ip: str(ARG.interface_ip) || '172.16.0.2',
  ipv6: str(ARG.interface_ipv6),
  reserved: parseReserved(str(ARG.reserved)),
  publicKey: str(ARG.public_key) || DEFAULT_PUBLIC_KEY,
  candidates: clampInt(ARG.candidates, 24, 4, 80),
  rounds: clampInt(ARG.rounds, 2, 1, 5),
  keep: clampInt(ARG.keep, 8, 1, 20),
  ports: parsePorts(str(ARG.ports)),
  exclude: str(ARG.exclude).split(/[\s,，]+/).filter(Boolean),
  timeout: clampInt(ARG.timeout, 3000, 1000, 10000),
  concurrency: clampInt(ARG.concurrency, 3, 1, 8),
  testUrl: str(ARG.test_url) || 'https://1.1.1.1/cdn-cgi/trace',
  notify: ARG.notify === undefined ? true : bool(ARG.notify),
};

main()
  .catch((e) => {
    log(`出错：${e && e.message ? e.message : e}`);
    notify('WARP 优选出错', '', String(e && e.message ? e.message : e));
  })
  .finally(() => $done());

async function main() {
  if (!/^[A-Za-z0-9+/]{42,43}=?$/.test(CFG.privateKey)) {
    notify('WARP 优选：还没设置', '', '请在插件参数里填写测速用 WARP 账号的私钥（private_key）。');
    return;
  }

  const previous = readJSON(STORE_KEY, []).map(epOf).filter(Boolean);
  const cands = buildCandidates(previous);
  log(`候选 ${cands.length} 个，轮数 ${CFG.rounds}，并发 ${CFG.concurrency}，超时 ${CFG.timeout}ms`);

  // 每个端点的统计
  const stats = {};
  cands.forEach((ep) => (stats[ep] = { ep, ok: 0, tries: 0, ms: [], colo: '', err: '' }));

  // 第 1 轮同时用来确认节点描述格式：先用上次成功的格式，全失败再换另一种
  const saved = $persistentStore.read(FORMAT_KEY);
  const order = saved === 'named' ? ['named', 'plain'] : ['plain', 'named'];
  let fmt = null;
  for (const f of order) {
    resetStats(stats);
    await runRound(cands, f, stats);
    if (Object.values(stats).some((s) => s.ok > 0)) { fmt = f; break; }
    log(`格式 ${f} 第 1 轮全部失败`);
  }
  if (!fmt) {
    const sample = Object.values(stats).map((s) => s.err).find(Boolean) || '无错误信息';
    notify(
      'WARP 优选：本次全部失败',
      `测试了 ${cands.length} 个端点，没有一个能通`,
      `保留上次结果不变。示例错误：${sample.slice(0, 120)}`
    );
    return;
  }
  $persistentStore.write(fmt, FORMAT_KEY);

  for (let r = 2; r <= CFG.rounds; r++) await runRound(cands, fmt, stats);

  const ranked = Object.values(stats)
    .filter((s) => s.ok > 0)
    .map((s) => Object.assign(s, { med: median(s.ms) }))
    .sort((a, b) => b.ok - a.ok || a.med - b.med);
  const best = ranked.slice(0, CFG.keep);

  $persistentStore.write(JSON.stringify(best.map((s) => s.ep)), STORE_KEY);
  $persistentStore.write(
    JSON.stringify({
      time: new Date().toISOString(),
      tested: cands.length,
      rounds: CFG.rounds,
      results: best.map((s) => ({ ep: s.ep, ok: s.ok, tries: s.tries, ms: s.med, colo: s.colo })),
    }),
    META_KEY
  );

  ranked.forEach((s) => log(`${pad(s.ep, 22)} ${s.ok}/${s.tries}  ${s.med}ms  ${s.colo}`));
  const top = best.slice(0, 3).map((s) => `${s.ep}  ${s.ok}/${s.tries}次  ${s.med}ms ${s.colo}`).join('\n');
  notify(
    `WARP 优选完成：${ranked.length}/${cands.length} 个可用`,
    `已保存前 ${best.length} 个，刷新 WARP 订阅后生效`,
    top
  );
}

// ---------- 测试 ----------

async function runRound(cands, fmt, stats) {
  const queue = cands.slice();
  const workers = [];
  for (let i = 0; i < CFG.concurrency; i++) {
    workers.push((async () => {
      while (queue.length) {
        const ep = queue.shift();
        const res = await testOne(ep, fmt);
        const s = stats[ep];
        s.tries++;
        if (res.ok) {
          s.ok++;
          s.ms.push(res.ms);
          if (res.colo) s.colo = res.colo;
        } else if (!s.err) {
          s.err = res.err;
        }
      }
    })());
  }
  await Promise.all(workers);
}

function testOne(ep, fmt) {
  return new Promise((resolve) => {
    const start = Date.now();
    let done = false;
    const finish = (v) => { if (!done) { done = true; resolve(v); } };
    // 兜底：防止回调一直不来
    if (typeof setTimeout === 'function') {
      setTimeout(() => finish({ ok: false, err: 'timeout(guard)' }), CFG.timeout + 2000);
    }
    try {
      $httpClient.get(
        {
          url: CFG.testUrl,
          timeout: CFG.timeout,
          node: nodeDesc(ep, fmt),
          headers: { 'User-Agent': 'curl/8.0' },
        },
        (err, resp, data) => {
          const ms = Date.now() - start;
          const status = resp ? Number(resp.status || resp.statusCode) : 0;
          if (err || !(status >= 200 && status < 400)) {
            return finish({ ok: false, err: String(err || `HTTP ${status}`) });
          }
          const body = typeof data === 'string' ? data : '';
          const warp = (/warp=(\w+)/.exec(body) || [])[1];
          if (warp === 'off') {
            // 请求没有经过 WARP（比如 Loon 没认这个节点描述、走了直连），不算成功
            return finish({ ok: false, err: 'warp=off：请求没有走 WARP' });
          }
          const colo = (/colo=([A-Z]+)/.exec(body) || [])[1] || '';
          finish({ ok: true, ms, colo });
        }
      );
    } catch (e) {
      finish({ ok: false, err: String(e && e.message ? e.message : e) });
    }
  });
}

// 临时 WireGuard 节点描述。plain：不带名字（官方手册的写法）；named：带名字的完整节点行
function nodeDesc(ep, fmt) {
  const peer = [
    `public-key="${CFG.publicKey}"`,
    'allowed-ips="0.0.0.0/0,::/0"',
    `endpoint=${ep}`,
  ];
  if (CFG.reserved) peer.push(`reserved=[${CFG.reserved.join(',')}]`);
  const parts = ['wireguard', `interface-ip=${CFG.ip}`];
  if (CFG.ipv6) parts.push(`interface-ipv6=${CFG.ipv6}`);
  parts.push(
    `private-key="${CFG.privateKey}"`,
    'mtu=1280',
    'dns=1.1.1.1',
    'keepalive=0', // 测完不保活，避免临时会话长时间占着这个端点
    `peers=[{${peer.join(',')}}]`
  );
  const body = parts.join(',');
  return fmt === 'named' ? `WARP-SCAN-${ep.replace(/[^\w]/g, '_')} = ${body}` : body;
}

// ---------- 候选 ----------

function buildCandidates(previous) {
  const ex = new Set(CFG.exclude);
  const isExcluded = (ep) => ex.has(ep) || ex.has(hostOf(ep));
  const out = [];
  const seen = new Set();
  const add = (ep) => {
    if (!ep || seen.has(ep) || isExcluded(ep)) return;
    seen.add(ep);
    out.push(ep);
  };
  // 上次的优选结果每次都复测，保证结果稳定
  previous.forEach(add);
  let guard = 0;
  while (out.length < CFG.candidates && guard++ < 5000) {
    const net = CIDR24[rand(CIDR24.length)];
    const host = 1 + rand(254);
    const port = CFG.ports[rand(CFG.ports.length)];
    add(`${net}.${host}:${port}`);
  }
  return out.slice(0, Math.max(CFG.candidates, previous.length));
}

// ---------- 工具 ----------

function parseArgs(a) {
  if (!a) return {};
  if (typeof a === 'object') return a;
  const s = String(a).trim();
  if (s.startsWith('{')) { try { return JSON.parse(s); } catch (e) {} }
  const o = {};
  s.split('&').forEach((kv) => {
    const i = kv.indexOf('=');
    if (i > 0) o[kv.slice(0, i).trim()] = decodeURIComponent(kv.slice(i + 1).trim());
  });
  return o;
}
function str(v) { return v === undefined || v === null ? '' : String(v).trim().replace(/^"|"$/g, ''); }
function bool(v) { return !['false', '0', 'no', 'off', ''].includes(String(v).trim().toLowerCase()); }
function clampInt(v, def, min, max) {
  const n = parseInt(v, 10);
  return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : def;
}
// 支持 "1,2,3"、"[1,2,3]"、base64（如 "PL2v"）三种写法
function parseReserved(s) {
  if (!s) return null;
  const nums = s.replace(/[\[\]\s]/g, '').split(',').filter(Boolean);
  if (nums.length === 3 && nums.every((n) => /^\d{1,3}$/.test(n))) return nums.map(Number);
  if (/^[A-Za-z0-9+/]{4}$/.test(s)) {
    const bytes = b64bytes(s);
    if (bytes.length >= 3) return bytes.slice(0, 3);
  }
  log('reserved 格式无法识别，已忽略');
  return null;
}
function b64bytes(s) {
  const tbl = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  let bits = 0, val = 0;
  const out = [];
  for (const c of s.replace(/=+$/, '')) {
    val = (val << 6) | tbl.indexOf(c);
    bits += 6;
    if (bits >= 8) { bits -= 8; out.push((val >> bits) & 0xff); }
  }
  return out;
}
function parsePorts(s) {
  if (!s || s.toLowerCase() === 'all') return ALL_PORTS.slice();
  const ps = s.split(/[\s,，]+/).map((p) => parseInt(p, 10)).filter((p) => p > 0 && p < 65536);
  return ps.length ? ps : ALL_PORTS.slice();
}
function epOf(x) { return typeof x === 'string' ? x : x && x.ep; }
function hostOf(ep) { const i = ep.lastIndexOf(':'); return i > 0 ? ep.slice(0, i) : ep; }
function resetStats(stats) {
  Object.values(stats).forEach((s) => { s.ok = 0; s.tries = 0; s.ms = []; s.colo = ''; s.err = ''; });
}
function readJSON(key, def) {
  try { const v = $persistentStore.read(key); return v ? JSON.parse(v) : def; } catch (e) { return def; }
}
function median(a) {
  if (!a.length) return 99999;
  const s = a.slice().sort((x, y) => x - y);
  return s[Math.floor((s.length - 1) / 2)];
}
function rand(n) { return Math.floor(Math.random() * n); }
function pad(s, n) { s = String(s); return s.length >= n ? s : s + ' '.repeat(n - s.length); }
function log(m) { console.log(`[WARP优选] ${m}`); }
function notify(t, s, b) { if (CFG.notify) $notification.post(t, s, b); log(`${t} | ${s} | ${b}`); }
