/**
 * Sub-Store 脚本操作：用优选端点把 WARP 节点"展开"成多个节点
 *
 * 输入：订阅里你自己的 WARP WireGuard 节点（模板，私钥只在你手机的 Sub-Store 里）
 * 输出：WARP-01 ip:port、WARP-02 ip:port …（其它参数和模板完全相同，只换 endpoint）
 *
 * 端点来源，按优先级：
 *   1. 参数 endpoints=ip:port,ip:port       手动指定
 *   2. 参数 url=https://…/endpoints.txt     远程列表（每行一个 IPv4 ip:port，# 开头为注释），以后可接路由器/服务器的扫描结果
 *   3. Loon 本地存储 warp_best_endpoints     warp-scan.js 写入的优选结果（在 Loon 里运行 Sub-Store 时可用）
 *   4. 都没有时，随机抽 count 个端点（fallback=none 可关闭，改为原样返回）
 *
 * 其它参数（写在脚本链接后面：…/warp-endpoints.js#count=8&keep=true，或在 Sub-Store 界面的参数框里）：
 *   count=8        最多生成几个节点
 *   prefix=WARP-   新节点名前缀（Loon 里用 ^WARP- 筛选）
 *   keep=true      保留原节点，改名为 前缀+engage，作为兜底
 *   name=关键字     只展开名字含此关键字的 WireGuard 节点（默认展开全部 WireGuard 节点）
 *   ports=2408,500,1701,4500   随机抽取时用的端口（默认这 4 个常用端口）
 *   exclude=188.114.99.149     随机抽取时排除的 IP（默认排除路由器 warp_wan 正在用的地址）
 */
async function operator(proxies = [], targetPlatform, context) {
  const args = typeof $arguments === 'object' && $arguments ? $arguments : {};
  const count = Math.max(1, Math.min(30, parseInt(args.count, 10) || 8));
  const prefix = args.prefix !== undefined ? String(args.prefix) : 'WARP-';
  const keep = !['false', '0', 'no', 'off'].includes(String(args.keep ?? 'true').toLowerCase());
  const nameKey = args.name ? String(args.name) : '';

  let eps = [];
  let source = '';
  if (args.endpoints) {
    eps = parseList(safeDecode(args.endpoints));
    source = 'endpoints 参数';
  }
  if (!eps.length && args.url) {
    try {
      const resp = await $substore.http.get({ url: safeDecode(args.url), timeout: 8000 });
      eps = parseList(String(resp.body || ''));
      source = 'url 参数';
    } catch (e) {
      log(`读取远程列表失败：${e && e.message ? e.message : e}`);
    }
  }
  if (!eps.length && typeof $persistentStore !== 'undefined') {
    try {
      const raw = $persistentStore.read('warp_best_endpoints');
      const arr = raw ? JSON.parse(raw) : [];
      eps = parseList(arr.map((x) => (typeof x === 'string' ? x : x && x.ep)).join('\n'));
      source = 'Loon 本地优选结果';
    } catch (e) {
      log(`读取本地优选结果失败：${e && e.message ? e.message : e}`);
    }
  }
  // 都没有时：fallback=random（默认）随机抽端点，交给 Loon 的 url-test 去挑；fallback=none 则原样返回
  if (!eps.length && String(args.fallback || 'random') === 'random') {
    eps = randomEndpoints(count, args.ports, args.exclude);
    source = '随机抽取（还没有优选结果）';
  }
  if (!eps.length) {
    log('没有可用的端点列表，节点保持不变');
    return proxies;
  }
  eps = eps.slice(0, count);
  log(`端点来源：${source}，共 ${eps.length} 个`);

  const out = [];
  for (const p of proxies) {
    const isTemplate = p && p.type === 'wireguard' && (!nameKey || String(p.name).includes(nameKey));
    if (!isTemplate) {
      out.push(p);
      continue;
    }
    if (keep) {
      const orig = clone(p);
      orig.name = `${prefix}engage`;
      out.push(orig);
    }
    eps.forEach((ep, i) => {
      const c = clone(p);
      c.name = `${prefix}${String(i + 1).padStart(2, '0')} ${ep.raw}`;
      c.server = ep.host;
      c.port = ep.port;
      if (Array.isArray(c.peers) && c.peers.length) {
        // Loon 输出时以 peers[0] 的 server/port 为准，两处都要改
        c.peers[0].server = ep.host;
        c.peers[0].port = ep.port;
      }
      out.push(c);
    });
  }
  return out;
}

function randomEndpoints(n, portsArg, excludeArg) {
  const nets = ['162.159.192', '162.159.193', '162.159.195', '162.159.204', '188.114.96', '188.114.97', '188.114.98', '188.114.99'];
  const ports = String(portsArg || '2408,500,1701,4500')
    .split(/[\s,，]+/)
    .map((x) => parseInt(x, 10))
    .filter((x) => x > 0 && x < 65536);
  const ex = new Set(String(excludeArg === undefined ? '188.114.99.149' : excludeArg).split(/[\s,，]+/).filter(Boolean));
  const lines = [];
  for (let guard = 0; lines.length < n && guard < 1000; guard++) {
    const ip = `${nets[Math.floor(Math.random() * nets.length)]}.${1 + Math.floor(Math.random() * 254)}`;
    const ep = `${ip}:${ports[Math.floor(Math.random() * ports.length)]}`;
    if (!ex.has(ip) && !ex.has(ep) && !lines.includes(ep)) lines.push(ep);
  }
  return parseList(lines.join('\n'));
}

function parseList(text) {
  const seen = new Set();
  const res = [];
  String(text)
    .split(/[\r\n,，\s]+/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'))
    .forEach((l) => {
      // 只接受 IPv4 端点（Sub-Store 输出 Loon 时 IPv6 端点不会加方括号）
      const m = /^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/.exec(l);
      if (!m) return;
      const port = parseInt(m[2], 10);
      if (port < 1 || port > 65535) return;
      const raw = `${m[1]}:${port}`;
      if (seen.has(raw)) return;
      seen.add(raw);
      res.push({ raw, host: m[1], port });
    });
  return res;
}

function safeDecode(v) {
  try {
    return decodeURIComponent(String(v));
  } catch (e) {
    return String(v);
  }
}

function clone(o) {
  return JSON.parse(JSON.stringify(o));
}

function log(m) {
  try {
    if (typeof $substore !== 'undefined' && $substore.info) $substore.info(`[WARP端点] ${m}`);
    else console.log(`[WARP端点] ${m}`);
  } catch (e) {
    console.log(`[WARP端点] ${m}`);
  }
}
