/*
 * WARP 端点优选 for Loon
 *
 * cron 运行：随机抽取 WARP 端点，逐个用临时 WireGuard 节点请求测试地址，
 *           按成功次数和延迟排序，结果保存在本机。
 * http-request 运行：拦截 http://loon.warp/nodes，返回节点列表，供 Loon 订阅使用。
 *
 * 私钥只用于在本机生成节点，不写入日志、通知和本地存储。
 */

const VERSION = '1.2.1';
const STORE_KEY = 'warp_best_endpoints';
const FORMAT_KEY = 'warp_scan_node_format';

const DEFAULT_PUBLIC_KEY = 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=';
const INTERFACE_IP = '172.16.0.2';
const ENGAGE = 'engage.cloudflareclient.com:2408';
const TEST_URL = 'https://1.1.1.1/cdn-cgi/trace';
// 插件 [Rule] 把这个域名交给插件策略（PROXY），每次测速顺带测一次作对比
const POLICY_TEST_URL = 'https://one.one.one.one/cdn-cgi/trace';
const PREFIX = 'WARP';
const MTU = 1280;
const KEEPALIVE = 25;

const RANGE_PRESETS = {
  '162.159': ['162.159.192.0/24', '162.159.193.0/24', '162.159.195.0/24', '162.159.204.0/24'],
  '188.114': ['188.114.96.0/24', '188.114.97.0/24', '188.114.98.0/24', '188.114.99.0/24'],
};
const DEFAULT_RANGES = RANGE_PRESETS['162.159'].concat(RANGE_PRESETS['188.114']);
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
  publicKey: isKey(str(ARG.public_key)) ? str(ARG.public_key) : DEFAULT_PUBLIC_KEY,
  reserved: parseReserved(str(ARG.reserved)),
  ipv6: str(ARG.ipv6),
  ports: parsePorts(ARG.ports),
  ranges: parseRanges(ARG.ranges),
  exclude: list(ARG.exclude),
  count: int(ARG.count, 24, 1, 200),
  rounds: int(ARG.rounds, 2, 1, 5),
  keep: int(ARG.keep, 8, 1, 50),
  timeout: int(ARG.timeout_ms, 3000, 500, 15000),
  concurrency: int(ARG.concurrency, 3, 1, 10),
  notify: boolArg(ARG.notify, true),
  tap: str(ARG.tap) || '更新全部订阅',
};
const KEY_OK = isKey(CFG.privateKey);

if (typeof $request !== 'undefined' && $request) {
  serve();
} else {
  scan()
    .catch((e) => notify('WARP 优选出错', '', errText(e), true))
    .finally(() => $done());
}

// 订阅

function serve() {
  let body = '';
  if (!KEY_OK) {
    notify('WARP 优选', '私钥未填写或格式不对', '在插件设置里填好私钥后再更新订阅', true);
  } else {
    let saved = readSaved().filter((x) => !excluded(x.ep));
    if (!saved.length) saved = randomEndpoints(CFG.keep).map((ep) => ({ ep, colo: '' }));
    const lines = saved.slice(0, CFG.keep).map((x, i) => nodeLine(nodeName(i, x.colo), x.ep, KEEPALIVE));
    lines.push(nodeLine(`${PREFIX}-engage`, ENGAGE, KEEPALIVE));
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

// WARP-01 HKG，地区取自测速时 trace 返回的 colo
function nodeName(i, colo) {
  const n = `${PREFIX}-${String(i + 1).padStart(2, '0')}`;
  return colo ? `${n} ${colo}` : n;
}

// 兼容旧版只存 "IP:端口" 字符串的结果
function readSaved() {
  return readJSON(STORE_KEY, [])
    .map((x) => (typeof x === 'string' ? { ep: x, colo: '' } : x))
    .filter((x) => x && isEndpoint(x.ep));
}

// 测速

async function scan() {
  if (!KEY_OK) {
    notify('WARP 优选', '私钥未填写或格式不对', '在插件设置里填好私钥后再运行', true);
    return;
  }
  const previous = readSaved().map((x) => x.ep);
  const cands = buildCandidates(previous);
  log(`v${VERSION} 候选 ${cands.length}，轮数 ${CFG.rounds}，并发 ${CFG.concurrency}，超时 ${CFG.timeout}ms`);
  log(`端口 ${CFG.ports === ALL_PORTS ? '全部' : CFG.ports.join(',')}，网段 ${CFG.ranges.length} 个`);

  const stats = {};
  const reset = () => cands.forEach((ep) => (stats[ep] = { ep, ok: 0, tries: 0, ms: [], colo: '', err: '' }));

  // 节点描述有两种写法，先用上次成功的，第一轮全失败再换另一种
  const order = $persistentStore.read(FORMAT_KEY) === 'named' ? ['named', 'plain'] : ['plain', 'named'];
  let fmt = null;
  for (const f of order) {
    reset();
    await runRound(cands, f, stats);
    if (Object.values(stats).some((s) => s.ok > 0)) { fmt = f; break; }
  }
  if (!fmt) {
    const sample = Object.values(stats).map((s) => s.err).find(Boolean) || '无';
    notify('WARP 优选失败', `${cands.length} 个端点全部不通，保留上次结果`, `错误示例：${sample.slice(0, 120)}`, true);
    return;
  }
  $persistentStore.write(fmt, FORMAT_KEY);
  for (let r = 2; r <= CFG.rounds; r++) await runRound(cands, fmt, stats);

  const ranked = Object.values(stats)
    .filter((s) => s.ok > 0)
    .map((s) => Object.assign(s, { med: median(s.ms) }))
    .sort((a, b) => b.ok - a.ok || a.med - b.med);
  const best = ranked.slice(0, CFG.keep);
  $persistentStore.write(JSON.stringify(best.map((s) => ({ ep: s.ep, colo: s.colo }))), STORE_KEY);
  ranked.forEach((s) => log(`${s.ep}  ${s.ok}/${s.tries}  ${s.med}ms  ${s.colo}`));

  const lines = best.slice(0, 3).map((s) => `${s.ep}  ${s.ok}/${s.tries}  ${s.med}ms  ${s.colo}`);
  lines.push(await testPolicy());

  notify(
    'WARP 优选完成',
    `可用 ${ranked.length}/${cands.length}，已保存 ${best.length} 个`,
    lines.join('\n'),
    CFG.notify,
    CFG.tap === '不跳转' ? '' : 'loon://update?sub=all'
  );
}

async function runRound(cands, fmt, stats) {
  const queue = cands.slice();
  const workers = [];
  for (let i = 0; i < CFG.concurrency; i++) {
    workers.push((async () => {
      while (queue.length) {
        const ep = queue.shift();
        const res = await request(nodeLine(fmt === 'named' ? `scan-${ep.replace(/\W/g, '-')}` : '', ep, 0));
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

// 不指定节点，按规则走插件策略，结果放进通知做对比
async function testPolicy() {
  const ms = [];
  let err = '';
  let info = '';
  for (let i = 0; i < CFG.rounds; i++) {
    const res = await request(null, POLICY_TEST_URL, false);
    if (res.ok) { ms.push(res.ms); info = `warp=${res.warp || '?'} ${res.colo}`; }
    else err = err || res.err;
  }
  const text = ms.length
    ? `插件策略  ${ms.length}/${CFG.rounds}  ${median(ms)}ms  ${info}`
    : `插件策略  不通（${err.slice(0, 40)}）`;
  log(text);
  return text;
}

function request(node, url, needWarp) {
  url = url || TEST_URL;
  return new Promise((resolve) => {
    const start = Date.now();
    let done = false;
    const finish = (v) => { if (!done) { done = true; resolve(v); } };
    if (typeof setTimeout === 'function') setTimeout(() => finish({ ok: false, err: 'timeout' }), CFG.timeout + 2000);
    try {
      const opts = { url, timeout: CFG.timeout };
      if (node) opts.node = node;
      $httpClient.get(opts, (err, resp, data) => {
        const ms = Date.now() - start;
        const status = resp ? Number(resp.status || resp.statusCode) : 0;
        if (err || !(status >= 200 && status < 400)) return finish({ ok: false, err: String(err || `HTTP ${status}`) });
        const body = typeof data === 'string' ? data : '';
        const warp = (/warp=(\w+)/.exec(body) || [])[1] || '';
        // trace 页面返回 warp=off 表示没有经过 WARP
        if (needWarp !== false && warp === 'off') return finish({ ok: false, err: 'warp=off' });
        finish({ ok: true, ms, warp, colo: (/colo=([A-Z]+)/.exec(body) || [])[1] || '' });
      });
    } catch (e) {
      finish({ ok: false, err: errText(e) });
    }
  });
}

// 节点与候选

function nodeLine(name, endpoint, keepalive) {
  const peer = [`public-key="${CFG.publicKey}"`, 'allowed-ips="0.0.0.0/0,::/0"', `endpoint=${endpoint}`];
  if (CFG.reserved) peer.push(`reserved=[${CFG.reserved.join(',')}]`);
  const parts = ['wireguard', `interface-ip=${INTERFACE_IP}`];
  if (CFG.ipv6) parts.push(`interface-ipv6=${CFG.ipv6}`);
  parts.push(`private-key="${CFG.privateKey}"`, `mtu=${MTU}`, 'dns=1.1.1.1');
  if (CFG.ipv6) parts.push('dnsv6=2606:4700:4700::1111');
  parts.push(`keepalive=${keepalive}`, `peers=[{${peer.join(',')}}]`, 'udp=true');
  const body = parts.join(',');
  return name ? `${name} = ${body}` : body;
}

function buildCandidates(previous) {
  const out = [];
  const add = (ep) => { if (ep && !out.includes(ep) && !excluded(ep)) out.push(ep); };
  previous.forEach(add);
  for (let g = 0; out.length < CFG.count && g < 20000; g++) add(randomEndpoint());
  return out;
}

function randomEndpoints(n) {
  const out = [];
  for (let g = 0; out.length < n && g < 5000; g++) {
    const ep = randomEndpoint();
    if (!out.includes(ep) && !excluded(ep)) out.push(ep);
  }
  return out;
}

function randomEndpoint() {
  const r = CFG.ranges[rand(CFG.ranges.length)];
  const ip = r.size === 1 ? r.base : r.base + 1 + rand(r.size - 2);
  return `${intToIp(ip)}:${CFG.ports[rand(CFG.ports.length)]}`;
}

function excluded(ep) {
  return CFG.exclude.includes(ep) || CFG.exclude.includes(ep.split(':')[0]);
}

// 参数解析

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

function parsePorts(v) {
  const key = str(v);
  if (!key || key === '全部') return ALL_PORTS;
  if (key === '常用') return [2408, 500, 1701, 4500];
  const ports = list(v).map(Number).filter((p) => Number.isInteger(p) && p > 0 && p < 65536);
  return ports.length ? Array.from(new Set(ports)) : ALL_PORTS;
}

// 支持 162.159.192.0/24、162.159.192（视为 /24）、单个 IP
function parseRanges(v) {
  const key = str(v);
  if (RANGE_PRESETS[key]) return parseRanges(RANGE_PRESETS[key].join(','));
  const items = key === '全部' ? [] : list(v);
  const out = [];
  (items.length ? items : DEFAULT_RANGES).forEach((item) => {
    let [ip, bits] = item.split('/');
    if (/^\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(ip)) { ip += '.0'; bits = bits || '24'; }
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip) || ip.split('.').some((x) => +x > 255)) return log(`忽略无效网段 ${item}`);
    const b = bits === undefined ? 32 : Number(bits);
    if (!(b >= 16 && b <= 32)) return log(`忽略网段 ${item}，前缀需在 16 到 32 之间`);
    const size = Math.pow(2, 32 - b);
    const base = b >= 31 ? ipToInt(ip) : Math.floor(ipToInt(ip) / size) * size;
    out.push({ base, size: b >= 31 ? 1 : size });
  });
  return out.length ? out : parseRanges('');
}

// reserved 支持 1,2,3、[1,2,3] 和 base64（如 PL2v）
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

// 工具

function str(v) { return v === undefined || v === null ? '' : String(v).trim().replace(/^"|"$/g, ''); }
function list(v) { return str(v).split(/[\s,，;；]+/).filter(Boolean); }
function int(v, def, min, max) {
  const n = parseInt(str(v), 10);
  return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : def;
}
function boolArg(v, def) {
  if (v === undefined || v === null || str(v) === '') return def;
  return !['false', '0', 'no', 'off'].includes(str(v).toLowerCase());
}
function ipToInt(ip) { return ip.split('.').reduce((a, x) => a * 256 + Number(x), 0); }
function intToIp(n) { return [24, 16, 8, 0].map((s) => Math.floor(n / Math.pow(2, s)) % 256).join('.'); }
function isKey(k) { return /^[A-Za-z0-9+/]{42,43}=?$/.test(k); }
function isEndpoint(x) { return typeof x === 'string' && /^\d{1,3}(\.\d{1,3}){3}:\d{1,5}$/.test(x); }
function readJSON(key, def) {
  try { const v = $persistentStore.read(key); return v ? JSON.parse(v) : def; } catch (e) { return def; }
}
function median(a) { const s = a.slice().sort((x, y) => x - y); return s.length ? s[Math.floor((s.length - 1) / 2)] : 99999; }
function rand(n) { return Math.floor(Math.random() * n); }
function errText(e) { return String(e && e.message ? e.message : e); }
function log(m) { console.log(`[WARP] ${m}`); }
function notify(title, sub, body, show, openUrl) {
  log(`${title} | ${sub} | ${body}`);
  if (!show) return;
  if (openUrl) $notification.post(title, sub, body, openUrl);
  else $notification.post(title, sub, body);
}
