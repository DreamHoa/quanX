/**
 * WARP 端点优选 for Loon —— 一个脚本两种用途
 *
 * 1) 定时 / 手动运行（cron）：
 *    随机抽一批 WARP 端点 IP:端口（加上次的优选结果），对每个端点临时拼一个 WireGuard 节点，
 *    经它请求 https://1.1.1.1/cdn-cgi/trace。返回 warp=on 才算成功（握手 + 数据都通）。
 *    按成功次数、用时排序，前 8 名存到 Loon 本地（$persistentStore 的 warp_best_endpoints）。
 *
 * 2) 节点订阅（http-request）：
 *    Loon 更新订阅 http://<用户名>.github.io/warp-loon/nodes 时，本脚本在手机本地直接返回节点列表：
 *    WARP-01 … WARP-08（优选端点）+ WARP-engage（官方域名，兜底）。请求不会发到网上。
 *    还没有优选结果时，先随机给 8 个端点。
 *
 * 隐私：私钥只来自插件设置（存在你手机的 Loon 里），只用于拼本机的节点描述和本机返回的订阅内容。
 *      脚本不把私钥写进日志、通知或本地存储；除了经测试节点访问 test_url，不访问任何网址。
 */

const VERSION = '1.0.0';
const STORE_KEY = 'warp_best_endpoints';
const FORMAT_KEY = 'warp_scan_node_format';

const WARP_PUBLIC_KEY = 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=';
const INTERFACE_IP = '172.16.0.2';
const TEST_URL = 'https://1.1.1.1/cdn-cgi/trace';
const CANDIDATES = 24; // 每次测几个端点（含上次的优选结果）
const ROUNDS = 2; // 每个端点测几轮
const KEEP = 8; // 保留前几名 = 订阅里生成几个节点
const TIMEOUT = 3000; // 单次超时，毫秒
const CONCURRENCY = 3; // 同时测几个

const CIDR24 = [
  '162.159.192', '162.159.193', '162.159.195', '162.159.204',
  '188.114.96', '188.114.97', '188.114.98', '188.114.99',
];
const ALL_PORTS = [
  500, 854, 859, 864, 878, 880, 890, 891, 894, 903,
  908, 928, 934, 939, 942, 943, 945, 946, 955, 968,
  987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387,
  1701, 1843, 2371, 2408, 2506, 3138, 3476, 3581, 3854, 4177,
  4198, 4233, 4500, 5279, 5956, 7103, 7152, 7156, 7281, 7559,
  8319, 8742, 8854, 8886,
];
const COMMON_PORTS = [2408, 500, 1701, 4500];

const ARG = parseArgs(typeof $argument !== 'undefined' ? $argument : null);
const CFG = {
  privateKey: str(ARG.private_key),
  ipv6: str(ARG.interface_ipv6),
  reserved: parseReserved(str(ARG.reserved)),
  exclude: str(ARG.exclude).split(/[\s,，]+/).filter(Boolean),
  notifyEvery: ARG.notify === undefined ? true : bool(ARG.notify),
};
const KEY_OK = /^[A-Za-z0-9+/]{42,43}=?$/.test(CFG.privateKey);

if (typeof $request !== 'undefined' && $request) {
  serveSubscription();
} else {
  scan()
    .catch((e) => notify('WARP 优选出错', '', errText(e), true))
    .finally(() => $done());
}

// ================= 节点订阅 =================

function serveSubscription() {
  let body;
  if (!KEY_OK) {
    notify('WARP 优选：还没填私钥', '', '请在插件设置里填写 WARP 私钥后再更新订阅。', true);
    body = '';
  } else {
    let eps = readJSON(STORE_KEY, []).filter(isEndpoint);
    if (!eps.length) eps = randomEndpoints(KEEP, COMMON_PORTS);
    const lines = eps.slice(0, KEEP).map((ep, i) => {
      const [ip, port] = ep.split(':');
      return nodeLine(`WARP-${String(i + 1).padStart(2, '0')} ${ip}-${port}`, ep, 45);
    });
    lines.push(nodeLine('WARP-engage', 'engage.cloudflareclient.com:2408', 45));
    body = lines.join('\n') + '\n';
  }
  $done({
    response: {
      status: 200,
      headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' },
      body,
    },
  });
}

// ================= 测速 =================

async function scan() {
  if (!KEY_OK) {
    notify('WARP 优选：还没填私钥', '', '请在插件设置里填写 WARP 私钥。', true);
    return;
  }
  const previous = readJSON(STORE_KEY, []).filter(isEndpoint);
  const cands = buildCandidates(previous);
  log(`v${VERSION} 候选 ${cands.length} 个，${ROUNDS} 轮，并发 ${CONCURRENCY}`);

  const stats = {};
  cands.forEach((ep) => (stats[ep] = { ep, ok: 0, tries: 0, ms: [], colo: '', err: '' }));

  // 第 1 轮顺便确认节点描述写法：先用上次可用的写法，全失败再换另一种
  const order = $persistentStore.read(FORMAT_KEY) === 'named' ? ['named', 'plain'] : ['plain', 'named'];
  let fmt = null;
  for (const f of order) {
    Object.values(stats).forEach((s) => Object.assign(s, { ok: 0, tries: 0, ms: [], colo: '', err: '' }));
    await runRound(cands, f, stats);
    if (Object.values(stats).some((s) => s.ok > 0)) { fmt = f; break; }
  }
  if (!fmt) {
    const sample = Object.values(stats).map((s) => s.err).find(Boolean) || '无错误信息';
    notify('WARP 优选：本次全部失败', `测试了 ${cands.length} 个端点`, `保留上次结果。示例错误：${sample.slice(0, 120)}`, true);
    return;
  }
  $persistentStore.write(fmt, FORMAT_KEY);
  for (let r = 2; r <= ROUNDS; r++) await runRound(cands, fmt, stats);

  const ranked = Object.values(stats)
    .filter((s) => s.ok > 0)
    .map((s) => Object.assign(s, { med: median(s.ms) }))
    .sort((a, b) => b.ok - a.ok || a.med - b.med);
  const best = ranked.slice(0, KEEP);
  $persistentStore.write(JSON.stringify(best.map((s) => s.ep)), STORE_KEY);

  ranked.forEach((s) => log(`${s.ep}  ${s.ok}/${s.tries}  ${s.med}ms  ${s.colo}`));
  notify(
    `WARP 优选完成：${ranked.length}/${cands.length} 个可用`,
    '点这条通知更新订阅，新节点就会生效',
    best.slice(0, 3).map((s) => `${s.ep}  ${s.ok}/${s.tries}次  ${s.med}ms ${s.colo}`).join('\n'),
    CFG.notifyEvery,
    'loon://update?sub=all'
  );
}

async function runRound(cands, fmt, stats) {
  const queue = cands.slice();
  const workers = [];
  for (let i = 0; i < CONCURRENCY; i++) {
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
    if (typeof setTimeout === 'function') setTimeout(() => finish({ ok: false, err: 'timeout' }), TIMEOUT + 2000);
    // 测试节点不保活（keepalive=0），测完不再占着这个端点
    const desc = nodeLine(fmt === 'named' ? `WARP-SCAN-${ep.replace(/\W/g, '_')}` : '', ep, 0);
    try {
      $httpClient.get({ url: TEST_URL, timeout: TIMEOUT, node: desc }, (err, resp, data) => {
        const ms = Date.now() - start;
        const status = resp ? Number(resp.status || resp.statusCode) : 0;
        if (err || !(status >= 200 && status < 400)) return finish({ ok: false, err: String(err || `HTTP ${status}`) });
        const body = typeof data === 'string' ? data : '';
        // warp=off 说明请求没走 WARP（比如 Loon 没认这个节点、走了直连），不算成功
        if ((/warp=(\w+)/.exec(body) || [])[1] === 'off') return finish({ ok: false, err: 'warp=off：请求没有走 WARP' });
        finish({ ok: true, ms, colo: (/colo=([A-Z]+)/.exec(body) || [])[1] || '' });
      });
    } catch (e) {
      finish({ ok: false, err: errText(e) });
    }
  });
}

// ================= 节点与候选 =================

// name 为空时返回不带名字的节点描述
function nodeLine(name, endpoint, keepalive) {
  const peer = [`public-key="${WARP_PUBLIC_KEY}"`, 'allowed-ips="0.0.0.0/0,::/0"', `endpoint=${endpoint}`];
  if (CFG.reserved) peer.push(`reserved=[${CFG.reserved.join(',')}]`);
  const parts = ['wireguard', `interface-ip=${INTERFACE_IP}`];
  if (CFG.ipv6) parts.push(`interface-ipv6=${CFG.ipv6}`);
  parts.push(`private-key="${CFG.privateKey}"`, 'mtu=1280', 'dns=1.1.1.1');
  if (CFG.ipv6) parts.push('dnsv6=2606:4700:4700::1111');
  parts.push(`keepalive=${keepalive}`, `peers=[{${peer.join(',')}}]`, 'udp=true');
  const body = parts.join(',');
  return name ? `${name} = ${body}` : body;
}

function buildCandidates(previous) {
  const out = [];
  const add = (ep) => { if (ep && !out.includes(ep) && !excluded(ep)) out.push(ep); };
  previous.forEach(add); // 上次的结果每次都复测
  for (let g = 0; out.length < CANDIDATES && g < 5000; g++) {
    add(`${CIDR24[rand(CIDR24.length)]}.${1 + rand(254)}:${ALL_PORTS[rand(ALL_PORTS.length)]}`);
  }
  return out;
}

function randomEndpoints(n, ports) {
  const out = [];
  for (let g = 0; out.length < n && g < 1000; g++) {
    const ep = `${CIDR24[rand(CIDR24.length)]}.${1 + rand(254)}:${ports[rand(ports.length)]}`;
    if (!out.includes(ep) && !excluded(ep)) out.push(ep);
  }
  return out;
}

function excluded(ep) {
  return CFG.exclude.includes(ep) || CFG.exclude.includes(ep.split(':')[0]);
}

// ================= 工具 =================

function parseArgs(a) {
  if (!a) return {};
  if (typeof a === 'object') return a;
  const o = {};
  String(a).split('&').forEach((kv) => {
    const i = kv.indexOf('=');
    if (i > 0) o[kv.slice(0, i).trim()] = decodeURIComponent(kv.slice(i + 1).trim());
  });
  return o;
}
function str(v) { return v === undefined || v === null ? '' : String(v).trim().replace(/^"|"$/g, ''); }
function bool(v) { return !['false', '0', 'no', 'off', ''].includes(String(v).trim().toLowerCase()); }
// reserved 支持 "1,2,3"、"[1,2,3]"、base64（如 "PL2v"）
function parseReserved(s) {
  if (!s) return null;
  const nums = s.replace(/[\[\]\s]/g, '').split(',').filter(Boolean);
  if (nums.length === 3 && nums.every((n) => /^\d{1,3}$/.test(n) && +n < 256)) return nums.map(Number);
  if (/^[A-Za-z0-9+/]{4}$/.test(s)) {
    const t = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    const v = s.split('').reduce((acc, c) => (acc << 6) | t.indexOf(c), 0);
    return [(v >> 16) & 255, (v >> 8) & 255, v & 255];
  }
  log('reserved 格式无法识别，已忽略');
  return null;
}
function isEndpoint(x) { return typeof x === 'string' && /^\d{1,3}(\.\d{1,3}){3}:\d{1,5}$/.test(x); }
function readJSON(key, def) {
  try { const v = $persistentStore.read(key); return v ? JSON.parse(v) : def; } catch (e) { return def; }
}
function median(a) { const s = a.slice().sort((x, y) => x - y); return s.length ? s[Math.floor((s.length - 1) / 2)] : 99999; }
function rand(n) { return Math.floor(Math.random() * n); }
function errText(e) { return String(e && e.message ? e.message : e); }
function log(m) { console.log(`[WARP优选] ${m}`); }
function notify(title, sub, body, show, openUrl) {
  log(`${title} | ${sub} | ${body}`);
  if (show) openUrl ? $notification.post(title, sub, body, openUrl) : $notification.post(title, sub, body);
}
