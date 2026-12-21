const STUN_SERVERS = [
  { urls: 'stun:stun.l.google.com:19302' },
  { urls: 'stun:stun1.l.google.com:19302' },
  { urls: 'stun:stun2.l.google.com:19302' },
  { urls: 'stun:stun.cloudflare.com:3478' },
  { urls: 'stun:global.stun.twilio.com:3478' },
];

const KNOWN_PUBLIC_RESOLVER_HINTS = [
  { name: 'Cloudflare DNS', re: /cloudflare/i },
  { name: 'Google Public DNS', re: /\bgoogle\b/i },
  { name: 'Quad9 DNS', re: /quad9/i },
  { name: 'Cisco OpenDNS', re: /opendns|cisco/i },
  { name: 'AliDNS (Alibaba)', re: /alibaba|aliyun|alidns/i },
  { name: 'DNSPod (Tencent)', re: /tencent|dnspod/i },
  { name: 'NextDNS', re: /nextdns/i },
  { name: 'AdGuard DNS', re: /adguard/i },
];

function detectResolverBrand(isp, org, asStr) {
  const blob = `${isp || ''} ${org || ''} ${asStr || ''}`;
  for (const item of KNOWN_PUBLIC_RESOLVER_HINTS) {
    if (item.re.test(blob)) return item.name;
  }
  return null;
}

function parseIceCandidateLine(cand) {
  if (!cand || typeof cand !== 'string') return null;
  // Standard SDP candidate format: candidate:<foundation> <component> <protocol> <priority> <address> <port> typ <type> ...
  const m = cand.match(/candidate:\S+\s+\d+\s+(udp|tcp)\s+\d+\s+(\S+)\s+(\d+)\s+typ\s+(host|srflx|prflx|relay)/i);
  if (!m) return null;
  const protocol = m[1].toUpperCase();
  const address = m[2];
  const port = Number(m[3]) || null;
  const type = m[4].toLowerCase();
  if (address === '0.0.0.0' || address === '::') return null;
  const isMdns = /\.local$/i.test(address);
  const isV6 = !isMdns && address.includes(':');
  const isPriv = !isMdns && isPrivateIp(address);
  return {
    protocol,
    address,
    port,
    type,
    version: isMdns ? 'mDNS' : isV6 ? 'IPv6' : 'IPv4',
    scope: isMdns ? 'mdns' : isPriv ? 'local' : 'public',
  };
}

const IPV4_REGEX = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
const IPV6_REGEX = /\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}\b/g;

const LEAK_COPY = {
  'zh-CN': {
    rtcDisabled: '浏览器已禁用 WebRTC（无泄露风险）',
    rtcSafe: '未检测到 WebRTC 真实 IP 泄露',
    rtcMatch: 'WebRTC 反射公网 IP 与当前 HTTP 出口 IP 完全一致',
    rtcMdns: 'WebRTC 已受 mDNS 隐私保护（未暴露明文公网或局域网 IP）',
    rtcLan: '暴露了局域网私有 IP（{ips}），但未暴露额外公网 IP',
    rtcLanFix: '提示：开启浏览器的 mDNS 隐私保护即可隐藏内网私有 IP。',
    rtcLeak: '检测到 WebRTC 公网 IP 泄露：{desc}',
    rtcLeakV6Fix: '修复建议：浏览器通过 UDP STUN 绕过代理暴露了本机真实 IPv6。建议在代理客户端开启 UDP 转发/禁 IPv6 泄漏，或在浏览器设置 WebRTC 为「Disable non-proxied UDP」。',
    rtcLeakV4Fix: '修复建议：WebRTC UDP 未走代理隧道。请设置浏览器 WebRTC 为「Disable non-proxied UDP」或开启全局 TUN 模式。',
    dnsSafe: '已完成 {ok}/{total} 次随机子域探针，DNS 解析出口与当前出口地区一致',
    dnsWarn: '未能捕获 EDNS 解析器（可能被 HTTPS 混合内容或扩展拦截）',
    dnsLeak: '检测到跨境 DNS 泄露！{n} 个递归 DNS 位于 {list}，与出口国家 {cc} 不一致',
    dnsFix: '修复建议：启用代理客户端的 Fake-IP / 远程 DNS (DoH/DoT)，并避免浏览器安全 DNS 回退到本地运营商。',
    dualBothSafe: 'IPv4 与 IPv6 双栈均已连通，且地区归属一致',
    dualV4Only: '当前仅通过 IPv4 出口连接（不存在 IPv6 绕过代理泄露）',
    dualLeak: '检测到 IPv6 双栈分流泄露！IPv4 位于 {v4}，而 IPv6 位于 {v6}',
    dualFix: '修复建议：代理仅接管了 IPv4 而 IPv6 直连暴露真实位置。请在代理客户端开启 IPv6 隧道或关闭网卡 IPv6。',
    dualSplit: '不同节点观测到不同 IPv4（ipify: {a} vs Cloudflare: {b}），存在分流规则',
    dualSplitFix: '提示：当前网络启用了按域名分流策略，不同网站看到的出口 IP 可能不同。',
    tzSafe: '浏览器时区、UTC 偏移与出口 IP 地理位置完全匹配',
    tzLeak: '时区泄露告警：系统时区 ({btz} / {boff}) 与 IP 归属时区 ({itz} / {ioff}) 不一致',
    tzFix: '修复建议：跨境高敏业务建议将浏览器或隔离环境时区同步为 {itz}。',
    tzNameDiff: '时区名称略有差异（系统: {btz} vs IP: {itz}），但 UTC 偏移量一致',
    tzLocale: '浏览器首选语言地区 ({lang}) 与出口 IP 国家 ({cc}) 不一致',
    fpSafe: '浏览器运行环境正常，未检测到自动化或明显伪造冲突',
    fpWebdriver: '检测到 navigator.webdriver = true（自动化/受控浏览器特征）',
    fpWebdriverFix: '提示：风控系统会标记自动化驱动浏览器，正常访问请使用标准桌面浏览器。',
    fpUaMismatch: 'User-Agent 与系统平台 ({plat}) 存在不一致',
    fpUaFix: '提示：修改 User-Agent 时请同步保持 navigator.platform 一致。',
    radarBaidu: '国内直连参照 (Baidu)',
    regGlobal: '全球节点',
    regIntl: '国际节点',
    regAi: 'AI 服务',
    regStream: '国际流媒体',
    regCn: '中国大陆',
  },
  en: {
    rtcDisabled: 'WebRTC disabled in browser (no leak risk)',
    rtcSafe: 'No WebRTC real-IP leak detected',
    rtcMatch: 'WebRTC reflexive public IP matches your HTTP exit IP',
    rtcMdns: 'WebRTC protected by mDNS obfuscation (no plaintext IPs exposed)',
    rtcLan: 'Local LAN IP exposed ({ips}), no extra public IP leaked',
    rtcLanFix: 'Tip: Enable browser mDNS obfuscation to mask local LAN addresses.',
    rtcLeak: 'WebRTC public IP leak detected: {desc}',
    rtcLeakV6Fix: 'Fix: UDP STUN bypassed your proxy and exposed your native IPv6. Enable IPv6 proxy routing or set WebRTC policy to "Disable non-proxied UDP".',
    rtcLeakV4Fix: 'Fix: WebRTC UDP traffic bypassed your tunnel. Set WebRTC to "Disable non-proxied UDP" or enable full TUN mode.',
    dnsSafe: 'Completed {ok}/{total} randomized DNS probes; resolvers match your exit region',
    dnsWarn: 'No EDNS callback captured (may be blocked by HTTPS mixed-content or extensions)',
    dnsLeak: 'Cross-border DNS leak detected! {n} resolver(s) in {list} differ from exit country {cc}',
    dnsFix: 'Fix: Route DNS through your proxy (Fake-IP / remote DoH/DoT) and disable local ISP DNS fallback.',
    dualBothSafe: 'IPv4 & IPv6 dual-stack active and geographically consistent',
    dualV4Only: 'Connected via IPv4 only (no IPv6 proxy-bypass leak)',
    dualLeak: 'IPv6 dual-stack leak detected! IPv4 is in {v4}, while IPv6 is in {v6}',
    dualFix: 'Fix: Your proxy tunnels IPv4 only while IPv6 connects directly. Tunnel IPv6 or disable IPv6 on the interface.',
    dualSplit: 'Different IPv4 exits observed (ipify: {a} vs Cloudflare: {b}) — split-tunneling active',
    dualSplitFix: 'Note: Rule-based split-tunneling routes different domains through different exit IPs.',
    tzSafe: 'Browser timezone, UTC offset & IP geolocation match cleanly',
    tzLeak: 'Timezone leak: System ({btz} / {boff}) disagrees with IP timezone ({itz} / {ioff})',
    tzFix: 'Fix: Sync your browser or isolated profile timezone to {itz} to prevent anti-fraud flags.',
    tzNameDiff: 'Timezone name differs ({btz} vs {itz}), though UTC offset matches',
    tzLocale: 'Primary browser locale ({lang}) differs from exit IP country ({cc})',
    fpSafe: 'Normal browser environment with no automation or platform spoofing conflicts',
    fpWebdriver: 'navigator.webdriver = true detected (automated/controlled browser)',
    fpWebdriverFix: 'Note: Anti-bot engines flag webdriver environments; use a standard desktop browser for sensitive sessions.',
    fpUaMismatch: 'User-Agent conflicts with navigator.platform ({plat})',
    fpUaFix: 'Note: Keep navigator.platform aligned whenever overriding User-Agent.',
    radarBaidu: 'China Direct Ref (Baidu)',
    regGlobal: 'Global Edge',
    regIntl: 'International',
    regAi: 'AI Service',
    regStream: 'Streaming',
    regCn: 'Mainland China',
  },
  'zh-TW': {
    rtcDisabled: '瀏覽器已停用 WebRTC（無洩漏風險）',
    rtcSafe: '未偵測到 WebRTC 真實 IP 洩漏',
    rtcMatch: 'WebRTC 反射公網 IP 與目前 HTTP 出口 IP 完全一致',
    rtcMdns: 'WebRTC 已受 mDNS 隱私保護（未暴露明文公網或區域網路 IP）',
    rtcLan: '暴露了區域網路私有 IP（{ips}），但未暴露額外公網 IP',
    rtcLanFix: '提示：開啟瀏覽器的 mDNS 隱私保護即可隱藏內網私有 IP。',
    rtcLeak: '偵測到 WebRTC 公網 IP 洩漏：{desc}',
    rtcLeakV6Fix: '修復建議：瀏覽器透過 UDP STUN 繞過代理暴露了本機真實 IPv6。建議開啟代理 UDP 轉發/禁 IPv6 洩漏，或將 WebRTC 設為「Disable non-proxied UDP」。',
    rtcLeakV4Fix: '修復建議：WebRTC UDP 未走代理隧道。請將 WebRTC 設為「Disable non-proxied UDP」或啟用全域 TUN 模式。',
    dnsSafe: '已完成 {ok}/{total} 次隨機子域探針，DNS 解析出口與出口地區一致',
    dnsWarn: '未能擷取 EDNS 解析器（可能被 HTTPS 混合內容或擴充套件攔截）',
    dnsLeak: '偵測到跨境 DNS 洩漏！{n} 個遞迴 DNS 位於 {list}，與出口國家 {cc} 不一致',
    dnsFix: '修復建議：啟用代理用戶端的 Fake-IP / 遠端 DNS (DoH/DoT)，避免瀏覽器回退至本地營運商 DNS。',
    dualBothSafe: 'IPv4 與 IPv6 雙棧均已連通且地區歸屬一致',
    dualV4Only: '目前僅透過 IPv4 出口連線（不存在 IPv6 繞過代理洩漏）',
    dualLeak: '偵測到 IPv6 雙棧分流洩漏！IPv4 位於 {v4}，而 IPv6 位於 {v6}',
    dualFix: '修復建議：代理僅接管 IPv4 而 IPv6 直連暴露真實位置。請開啟 IPv6 隧道或停用網卡 IPv6。',
    dualSplit: '不同節點觀測到不同 IPv4（ipify: {a} vs Cloudflare: {b}），存在分流規則',
    dualSplitFix: '提示：目前網路啟用了規則分流策略，不同網站看到的出口 IP 可能不同。',
    tzSafe: '瀏覽器時區、UTC 偏移與出口 IP 地理位置完全相符',
    tzLeak: '時區洩漏告警：系統時區 ({btz} / {boff}) 與 IP 歸屬時區 ({itz} / {ioff}) 不一致',
    tzFix: '修復建議：跨境高敏業務建議將瀏覽器或隔離環境時區同步為 {itz}。',
    tzNameDiff: '時區名稱略有差異（系統: {btz} vs IP: {itz}），但 UTC 偏移一致',
    tzLocale: '瀏覽器首選語言地區 ({lang}) 與出口 IP 國家 ({cc}) 不一致',
    fpSafe: '瀏覽器執行環境正常，未偵測到自動化或明顯偽造衝突',
    fpWebdriver: '偵測到 navigator.webdriver = true（自動化/受控瀏覽器特徵）',
    fpWebdriverFix: '提示：風控系統會標記自動化瀏覽器，一般存取請使用標準桌面瀏覽器。',
    fpUaMismatch: 'User-Agent 與系統平台 ({plat}) 不一致',
    fpUaFix: '提示：修改 User-Agent 時請同步維持 navigator.platform 一致。',
    radarBaidu: '中國大陸直連參照 (Baidu)',
    regGlobal: '全球節點',
    regIntl: '國際節點',
    regAi: 'AI 服務',
    regStream: '國際串流',
    regCn: '中國大陸',
  },
  ja: {
    rtcDisabled: 'ブラウザで WebRTC が無効化されています（リークなし）',
    rtcSafe: 'WebRTC 実 IP リークは検出されませんでした',
    rtcMatch: 'WebRTC 反射パブリック IP が HTTP 出口 IP と完全一致',
    rtcMdns: 'WebRTC は mDNS 難読化で保護されています',
    rtcLan: 'ローカル LAN IP ({ips}) のみ露出（追加パブリック IP なし）',
    rtcLanFix: 'ヒント：ブラウザの mDNS 保護を有効にするとローカル IP を隠蔽できます。',
    rtcLeak: 'WebRTC パブリック IP リーク検出：{desc}',
    rtcLeakV6Fix: '対策：UDP STUN がプロキシをバイパスし実 IPv6 が露出しました。IPv6 転送または WebRTC「Disable non-proxied UDP」を設定してください。',
    rtcLeakV4Fix: '対策：WebRTC UDP がトンネル外に漏れています。「Disable non-proxied UDP」または TUN モードを有効にしてください。',
    dnsSafe: '{ok}/{total} 回のランダムサブドメイン検査完了。DNS 出口は一致しています',
    dnsWarn: 'EDNS リゾルバ応答を取得できませんでした（HTTPS 混在制限または拡張機能の影響）',
    dnsLeak: 'クロスボーダー DNS リーク検出！{n} 件のリゾルバ ({list}) が出口国 {cc} と不一致',
    dnsFix: '対策：プロキシ側のリモート DNS (DoH/DoT / Fake-IP) を有効にし、ローカル ISP DNS へのフォールバックを防いでください。',
    dualBothSafe: 'IPv4・IPv6 デュアルスタックともに地域一致',
    dualV4Only: 'IPv4 のみで接続中（IPv6 バイパスリークなし）',
    dualLeak: 'IPv6 バイパスリーク検出！IPv4 は {v4}、IPv6 は {v6} です',
    dualFix: '対策：IPv4 のみプロキシ経由で IPv6 が直結しています。IPv6 トンネルを有効化するか OS 側で IPv6 を無効化してください。',
    dualSplit: '観測ノード間で異なる IPv4（ipify: {a} vs Cloudflare: {b}）— ルール分岐あり',
    dualSplitFix: '注記：ドメイン別スプリットトンネルによりサイトごとに出口 IP が異なります。',
    tzSafe: 'タイムゾーン・UTC オフセット・IP 所在地が完全一致しています',
    tzLeak: 'タイムゾーン不一致：システム ({btz} / {boff}) と IP ({itz} / {ioff}) が異なります',
    tzFix: '対策：不正検知を回避するため、ブラウザまたはプロファイルのタイムゾーンを {itz} に合わせてください。',
    tzNameDiff: 'タイムゾーン名は異なります（{btz} vs {itz}）が UTC オフセットは一致',
    tzLocale: 'ブラウザ言語地域 ({lang}) が IP 国コード ({cc}) と異なります',
    fpSafe: 'ブラウザ環境は正常です（自動化・偽装競合なし）',
    fpWebdriver: 'navigator.webdriver = true を検出（自動化ブラウザ特徴）',
    fpWebdriverFix: '注記：ボット対策は webdriver 環境を警戒します。重要操作は標準ブラウザをご利用ください。',
    fpUaMismatch: 'User-Agent と OS プラットフォーム ({plat}) が競合しています',
    fpUaFix: '注記：User-Agent を変更する場合は navigator.platform も整合させてください。',
    radarBaidu: '中国直結リファレンス (Baidu)',
    regGlobal: 'グローバル',
    regIntl: '国際ノード',
    regAi: 'AI サービス',
    regStream: '動画配信',
    regCn: '中国本土',
  },
};

function lt(lang, key, params = null) {
  let str = LEAK_COPY[lang]?.[key] ?? LEAK_COPY.en[key] ?? LEAK_COPY['zh-CN'][key] ?? key;
  if (params) {
    for (const [k, v] of Object.entries(params)) {
      str = str.replaceAll(`{${k}}`, String(v ?? ''));
    }
  }
  return str;
}

function randomHex(len = 32) {
  const chars = 'abcdef0123456789';
  let out = '';
  for (let i = 0; i < len; i += 1) {
    out += chars[Math.floor(Math.random() * chars.length)];
  }
  return out;
}

function isPrivateIp(ip) {
  if (!ip) return false;
  if (ip.includes(':')) {
    const low = ip.toLowerCase();
    return low === '::1' || low.startsWith('fe80:') || low.startsWith('fc') || low.startsWith('fd');
  }
  const [a, b] = ip.split('.').map(Number);
  return (
    a === 10 ||
    a === 127 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 169 && b === 254) ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 198 && (b === 18 || b === 19))
  );
}

async function enrichIpQuick(ip, lang = 'zh-CN') {
  try {
    const r = await fetch(`/api/dns-lookup?ip=${encodeURIComponent(ip)}&lang=${encodeURIComponent(lang)}`, {
      signal: AbortSignal.timeout(4000),
    }).then((x) => x.json());
    return r.ok ? r : null;
  } catch {
    return null;
  }
}

export async function runWebRtcLeakTest(expectedPublicIp, lang = 'zh-CN') {
  if (typeof window === 'undefined' || !window.RTCPeerConnection) {
    return {
      supported: false,
      status: 'safe',
      label: lt(lang, 'rtcDisabled'),
      expectedPublicIp: expectedPublicIp || null,
      stunServers: STUN_SERVERS.map((s) => s.urls),
      publicIps: [],
      publicDetails: [],
      localIps: [],
      mdnsHosts: [],
      candidates: [],
      leakedPublicIps: [],
      remediation: null,
      rawCount: 0,
      testedAt: new Date().toISOString(),
    };
  }

  const rawResult = await new Promise((resolve) => {
    const publicIps = new Set();
    const localIps = new Set();
    const mdnsHosts = new Set();
    const candidateMap = new Map();
    let rawCount = 0;
    let settled = false;

    let pc;
    try {
      pc = new RTCPeerConnection({ iceServers: STUN_SERVERS });
    } catch (err) {
      resolve({ supported: false, error: err.message, publicIps: [], localIps: [], mdnsHosts: [], candidates: [], rawCount: 0 });
      return;
    }

    const finish = () => {
      if (settled) return;
      settled = true;
      try {
        pc.onicecandidate = null;
        pc.close();
      } catch {
        // ignore
      }
      resolve({
        supported: true,
        publicIps: [...publicIps],
        localIps: [...localIps],
        mdnsHosts: [...mdnsHosts],
        candidates: [...candidateMap.values()],
        rawCount,
      });
    };

    const timer = setTimeout(finish, 3600);

    pc.onicecandidate = (event) => {
      if (!event.candidate) {
        clearTimeout(timer);
        finish();
        return;
      }
      rawCount += 1;
      const cand = event.candidate.candidate || '';
      const parsed = parseIceCandidateLine(cand);
      if (parsed) {
        const key = `${parsed.protocol}|${parsed.type}|${parsed.address}|${parsed.port}`;
        if (!candidateMap.has(key)) candidateMap.set(key, parsed);
      }

      const mdnsMatch = cand.match(/([a-f0-9-]+\.local)\b/i);
      if (mdnsMatch) mdnsHosts.add(mdnsMatch[1]);

      const v4Matches = cand.match(IPV4_REGEX) || [];
      for (const ip of v4Matches) {
        if (ip === '0.0.0.0') continue;
        if (isPrivateIp(ip)) localIps.add(ip);
        else publicIps.add(ip);
      }

      const v6Matches = cand.match(IPV6_REGEX) || [];
      for (const ip of v6Matches) {
        if (ip.length < 4 || ip === '::') continue;
        if (isPrivateIp(ip)) localIps.add(ip);
        else publicIps.add(ip);
      }
    };

    try {
      pc.createDataChannel('ip-sentinel-probe');
      pc.createOffer()
        .then((offer) => pc.setLocalDescription(offer))
        .catch(() => {
          clearTimeout(timer);
          finish();
        });
    } catch {
      clearTimeout(timer);
      finish();
    }
  });

  if (!rawResult.supported) {
    return {
      supported: false,
      status: 'safe',
      label: lt(lang, 'rtcDisabled'),
      expectedPublicIp: expectedPublicIp || null,
      stunServers: STUN_SERVERS.map((s) => s.urls),
      publicIps: [],
      publicDetails: [],
      localIps: [],
      mdnsHosts: [],
      candidates: [],
      leakedPublicIps: [],
      remediation: null,
      rawCount: 0,
      testedAt: new Date().toISOString(),
    };
  }

  const publicDetails = await Promise.all(
    rawResult.publicIps.map(async (ip) => {
      const geo = await enrichIpQuick(ip, lang);
      const isLeaked = Boolean(expectedPublicIp && ip.toLowerCase() !== expectedPublicIp.toLowerCase());
      return {
        ip,
        version: ip.includes(':') ? 'IPv6' : 'IPv4',
        isLeaked,
        country: geo?.country || null,
        countryCode: geo?.countryCode || null,
        city: geo?.city || null,
        isp: geo?.isp || null,
        as: geo?.as || null,
      };
    })
  );

  const candidates = (rawResult.candidates || []).map((c) => ({
    ...c,
    isLeaked: Boolean(
      c.scope === 'public' && expectedPublicIp && c.address.toLowerCase() !== expectedPublicIp.toLowerCase()
    ),
  }));

  const leakedDetails = publicDetails.filter((d) => d.isLeaked);
  const leakedPublicIps = leakedDetails.map((d) => d.ip);
  const hasLeakedIpv6 = leakedDetails.some((d) => d.version === 'IPv6');

  let status = 'safe';
  let label = lt(lang, 'rtcSafe');
  let remediation = null;

  if (leakedDetails.length > 0) {
    status = 'leak';
    const desc = leakedDetails
      .map((d) => `${d.ip}${d.country ? ` (${d.country} · ${d.isp || d.countryCode})` : ''}`)
      .join('; ');
    label = lt(lang, 'rtcLeak', { desc });
    remediation = hasLeakedIpv6 ? lt(lang, 'rtcLeakV6Fix') : lt(lang, 'rtcLeakV4Fix');
  } else if (rawResult.localIps.length > 0 && rawResult.mdnsHosts.length === 0) {
    status = 'warn';
    label = lt(lang, 'rtcLan', { ips: rawResult.localIps.join(', ') });
    remediation = lt(lang, 'rtcLanFix');
  } else if (rawResult.publicIps.length === 0 && rawResult.mdnsHosts.length > 0) {
    status = 'safe';
    label = lt(lang, 'rtcMdns');
  } else if (rawResult.publicIps.length > 0) {
    status = 'safe';
    label = lt(lang, 'rtcMatch');
  }

  return {
    supported: true,
    status,
    label,
    expectedPublicIp: expectedPublicIp || null,
    stunServers: STUN_SERVERS.map((s) => s.urls),
    publicIps: rawResult.publicIps,
    publicDetails,
    localIps: rawResult.localIps,
    mdnsHosts: rawResult.mdnsHosts,
    candidates,
    leakedPublicIps,
    remediation,
    rawCount: rawResult.rawCount,
    testedAt: new Date().toISOString(),
  };
}

export async function runDnsLeakTest(expectedCountryCode, expectedIp, lang = 'zh-CN', probeCount = 6) {
  const resolvers = new Map();
  const ecsMap = new Map();
  const errors = [];
  const totalProbes = Math.max(3, Math.min(16, Number(probeCount) || 6));

  // 32-hex randomized subdomains work over HTTPS with CORS: * (no mixed-content blocks on HTTPS domains)
  const urls = Array.from({ length: totalProbes }, () => `https://${randomHex(32)}.edns.ip-api.com/json`);

  let succeededProbes = 0;

  await Promise.allSettled(
    urls.map(async (url) => {
      try {
        const res = await fetch(url, { signal: AbortSignal.timeout(5000) });
        if (!res.ok) return;
        const data = await res.json();
        if (data?.dns?.ip) {
          succeededProbes += 1;
          const prev = resolvers.get(data.dns.ip);
          resolvers.set(data.dns.ip, {
            ip: data.dns.ip,
            rawGeo: data.dns.geo || '',
            hits: (prev?.hits || 0) + 1,
          });
        }
        if (data?.edns?.ip) {
          const prevEcs = ecsMap.get(data.edns.ip);
          ecsMap.set(data.edns.ip, {
            ip: data.edns.ip,
            geo: data.edns.geo || '',
            hits: (prevEcs?.hits || 0) + 1,
          });
        }
      } catch (err) {
        errors.push(err.message);
      }
    })
  );

  const enriched = await Promise.all(
    [...resolvers.values()].map(async (item) => {
      const geo = await enrichIpQuick(item.ip, lang);
      const brand = detectResolverBrand(geo?.isp, geo?.org, geo?.as);
      return geo
        ? { ...item, country: geo.country, countryCode: geo.countryCode, city: geo.city, isp: geo.isp, org: geo.org, as: geo.as, brand }
        : { ...item, brand: null };
    })
  );

  const ecsEntries = [...ecsMap.values()];
  const hasEcsLeak = Boolean(
    ecsEntries.length > 0 &&
      expectedIp &&
      ecsEntries.some((e) => !e.ip.startsWith(expectedIp.split('.').slice(0, 2).join('.')))
  );

  let status = 'safe';
  let label = lt(lang, 'dnsSafe', { ok: succeededProbes, total: urls.length });
  let remediation = null;
  const mismatched = [];

  if (enriched.length === 0) {
    status = 'warn';
    label = lt(lang, 'dnsWarn');
  } else if (expectedCountryCode) {
    for (const r of enriched) {
      if (r.countryCode && r.countryCode.toUpperCase() !== expectedCountryCode.toUpperCase()) {
        mismatched.push(r);
      }
    }
    if (mismatched.length > 0) {
      status = 'leak';
      label = lt(lang, 'dnsLeak', {
        n: mismatched.length,
        list: mismatched.map((m) => `${m.country || m.countryCode}(${m.isp || m.ip})`).join(', '),
        cc: expectedCountryCode,
      });
      remediation = lt(lang, 'dnsFix');
    }
  }

  return {
    status,
    label,
    remediation,
    probeCount: urls.length,
    succeededProbes,
    resolvers: enriched,
    ecsEntries,
    hasEcsLeak,
    mismatchedCount: mismatched.length,
    expectedCountryCode,
    expectedIp,
    errors,
    testedAt: new Date().toISOString(),
  };
}

export async function runDualStackLeakTest(lang = 'zh-CN') {
  const fetchSafe = async (url, asText = false, timeoutMs = 4000) => {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(timeoutMs) });
      if (!res.ok) return null;
      return asText ? await res.text() : await res.json();
    } catch {
      return null;
    }
  };

  const [v4Data, v6Data, cfTraceText] = await Promise.all([
    fetchSafe('https://api4.ipify.org?format=json', false, 4000),
    fetchSafe('https://api6.ipify.org?format=json', false, 3500),
    fetchSafe('https://1.1.1.1/cdn-cgi/trace', true, 4000),
  ]);

  const ipv4 = v4Data?.ip || null;
  const ipv6 = v6Data?.ip && v6Data.ip.includes(':') ? v6Data.ip : null;

  let cfTrace = null;
  if (cfTraceText) {
    cfTrace = {};
    for (const line of cfTraceText.split('\n')) {
      const idx = line.indexOf('=');
      if (idx > 0) cfTrace[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
    }
  }

  const [v4Geo, v6Geo] = await Promise.all([
    ipv4 ? enrichIpQuick(ipv4, lang) : Promise.resolve(null),
    ipv6 ? enrichIpQuick(ipv6, lang) : Promise.resolve(null),
  ]);

  let status = 'safe';
  let label = ipv6 ? lt(lang, 'dualBothSafe') : lt(lang, 'dualV4Only');
  let remediation = null;

  if (ipv4 && ipv6 && v4Geo?.countryCode && v6Geo?.countryCode) {
    if (v4Geo.countryCode !== v6Geo.countryCode) {
      status = 'leak';
      label = lt(lang, 'dualLeak', {
        v4: `${v4Geo.country} (${v4Geo.countryCode})`,
        v6: `${v6Geo.country} (${v6Geo.countryCode})`,
      });
      remediation = lt(lang, 'dualFix');
    }
  } else if (ipv4 && cfTrace?.ip && cfTrace.ip !== ipv4 && !cfTrace.ip.includes(':')) {
    status = 'warn';
    label = lt(lang, 'dualSplit', { a: ipv4, b: cfTrace.ip });
    remediation = lt(lang, 'dualSplitFix');
  }

  return { status, label, remediation, ipv4, ipv6, v4Geo, v6Geo, cfTrace };
}

export function runTimezoneLocaleTest(ipGeo, clockSkewMs = null, lang = 'zh-CN') {
  const browserTimezone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'Unknown';
  const offsetMin = -new Date().getTimezoneOffset();
  const sign = offsetMin >= 0 ? '+' : '-';
  const absMin = Math.abs(offsetMin);
  const browserUtcOffset = `UTC${sign}${String(Math.floor(absMin / 60)).padStart(2, '0')}:${String(absMin % 60).padStart(2, '0')}`;
  const languages = Array.isArray(navigator.languages) ? [...navigator.languages] : [navigator.language];

  const ipTimezone = ipGeo?.timezone || null;
  const rawIpOffset = ipGeo?.utcOffset || null;
  const ipUtcOffset = rawIpOffset ? (rawIpOffset.startsWith('UTC') ? rawIpOffset : `UTC${rawIpOffset}`) : null;
  const ipCountryCode = ipGeo?.countryCode || null;

  const timezoneMismatch = Boolean(ipTimezone && browserTimezone && ipTimezone !== browserTimezone);
  const offsetMismatch = Boolean(ipUtcOffset && ipUtcOffset !== browserUtcOffset);
  const primaryLangRegion = (languages[0] || '').split('-')[1]?.toUpperCase() || null;
  const localeMismatch = Boolean(ipCountryCode && primaryLangRegion && primaryLangRegion !== ipCountryCode.toUpperCase());

  let status = 'safe';
  let label = lt(lang, 'tzSafe');
  let remediation = null;

  if (timezoneMismatch && offsetMismatch) {
    status = 'leak';
    label = lt(lang, 'tzLeak', { btz: browserTimezone, boff: browserUtcOffset, itz: ipTimezone, ioff: ipUtcOffset });
    remediation = lt(lang, 'tzFix', { itz: ipTimezone });
  } else if (timezoneMismatch) {
    status = 'warn';
    label = lt(lang, 'tzNameDiff', { btz: browserTimezone, itz: ipTimezone });
  } else if (localeMismatch) {
    status = 'warn';
    label = lt(lang, 'tzLocale', { lang: languages[0], cc: ipCountryCode });
  }

  return {
    status,
    label,
    remediation,
    browserTimezone,
    browserUtcOffset,
    ipTimezone,
    ipUtcOffset,
    languages,
    ipCountryCode,
    clockSkewMs,
    timezoneMismatch,
    offsetMismatch,
    localeMismatch,
  };
}

export function runFingerprintCheck(lang = 'zh-CN') {
  let webglVendor = 'N/A';
  let webglRenderer = 'N/A';
  let canvasHash = 'N/A';

  try {
    const canvas = document.createElement('canvas');
    const gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
    if (gl) {
      const dbg = gl.getExtension('WEBGL_debug_renderer_info');
      if (dbg) {
        webglVendor = gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) || 'Masked';
        webglRenderer = gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) || 'Masked';
      } else {
        webglVendor = gl.getParameter(gl.VENDOR) || 'Standard';
        webglRenderer = gl.getParameter(gl.RENDERER) || 'Standard';
      }
    }
  } catch {
    // ignore
  }

  try {
    const c = document.createElement('canvas');
    c.width = 220;
    c.height = 40;
    const ctx = c.getContext('2d');
    if (ctx) {
      ctx.textBaseline = 'top';
      ctx.font = '14px Arial';
      ctx.fillStyle = '#0ea5e9';
      ctx.fillRect(8, 4, 90, 20);
      ctx.fillStyle = '#f8fafc';
      ctx.fillText('IP-Sentinel-FP-2026', 12, 8);
      const dataUrl = c.toDataURL();
      let hash = 2166136261;
      for (let i = 0; i < dataUrl.length; i += 1) {
        hash ^= dataUrl.charCodeAt(i);
        hash = Math.imul(hash, 16777619);
      }
      canvasHash = (hash >>> 0).toString(16).padStart(8, '0').toUpperCase();
    }
  } catch {
    // ignore
  }

  const webdriver = Boolean(navigator.webdriver);
  const platform = navigator.platform || 'Unknown';
  const ua = navigator.userAgent || '';
  const uaPlatformMismatch =
    (/Windows/i.test(ua) && /Mac|Linux|iPhone|Android/i.test(platform)) ||
    (/Mac OS X/i.test(ua) && /Win|Linux/i.test(platform));

  let status = 'safe';
  let label = lt(lang, 'fpSafe');
  let remediation = null;
  if (webdriver) {
    status = 'warn';
    label = lt(lang, 'fpWebdriver');
    remediation = lt(lang, 'fpWebdriverFix');
  } else if (uaPlatformMismatch) {
    status = 'warn';
    label = lt(lang, 'fpUaMismatch', { plat: platform });
    remediation = lt(lang, 'fpUaFix');
  }

  return {
    status,
    label,
    remediation,
    webdriver,
    platform,
    hardwareConcurrency: navigator.hardwareConcurrency || null,
    deviceMemory: navigator.deviceMemory || null,
    screen: `${window.screen?.width || 0} × ${window.screen?.height || 0} (DPR ${window.devicePixelRatio || 1})`,
    doNotTrack: navigator.doNotTrack || 'Off',
    cookiesEnabled: Boolean(navigator.cookieEnabled),
    webglVendor,
    webglRenderer,
    canvasHash,
    uaPlatformMismatch,
  };
}

export function computeStealthScore(leakState) {
  let score = 100;
  if (leakState.webrtc?.status === 'leak') score -= 32;
  else if (leakState.webrtc?.status === 'warn') score -= 8;
  if (leakState.dns?.status === 'leak') score -= 26;
  else if (leakState.dns?.status === 'warn') score -= 6;
  if (leakState.dualStack?.status === 'leak') score -= 24;
  else if (leakState.dualStack?.status === 'warn') score -= 8;
  if (leakState.timezone?.status === 'leak') score -= 14;
  else if (leakState.timezone?.status === 'warn') score -= 5;
  if (leakState.headers?.anonymityLevel === 'transparent') score -= 20;
  else if (leakState.headers?.anonymityLevel === 'anonymous') score -= 8;
  if (leakState.fingerprint?.status === 'warn') score -= 10;
  return Math.max(0, Math.min(100, score));
}

export async function runLatencyRadar(lang = 'zh-CN') {
  const targets = [
    { id: 'cloudflare', name: 'Cloudflare', region: lt(lang, 'regGlobal'), url: 'https://1.1.1.1/cdn-cgi/trace' },
    { id: 'google', name: 'Google', region: lt(lang, 'regIntl'), url: 'https://www.google.com/generate_204' },
    { id: 'github', name: 'GitHub', region: lt(lang, 'regIntl'), url: 'https://github.com/favicon.ico' },
    { id: 'openai', name: 'OpenAI / ChatGPT', region: lt(lang, 'regAi'), url: 'https://chatgpt.com/favicon.ico' },
    { id: 'anthropic', name: 'Claude', region: lt(lang, 'regAi'), url: 'https://claude.ai/favicon.ico' },
    { id: 'youtube', name: 'YouTube', region: lt(lang, 'regStream'), url: 'https://www.youtube.com/generate_204' },
    { id: 'apple', name: 'Apple CDN', region: lt(lang, 'regGlobal'), url: 'https://captive.apple.com/hotspot-detect.html' },
    { id: 'baidu', name: lt(lang, 'radarBaidu'), region: lt(lang, 'regCn'), url: 'https://www.baidu.com/favicon.ico' },
  ];

  return Promise.all(
    targets.map(async (target) => {
      const t0 = performance.now();
      try {
        await fetch(`${target.url}${target.url.includes('?') ? '&' : '?'}_t=${Date.now()}`, {
          mode: 'no-cors',
          cache: 'no-store',
          signal: AbortSignal.timeout(4500),
        });
        const rttMs = Math.round(performance.now() - t0);
        return {
          ...target,
          reachable: true,
          rttMs,
          quality: rttMs < 180 ? 'fast' : rttMs < 480 ? 'medium' : 'slow',
        };
      } catch {
        return { ...target, reachable: false, rttMs: null, quality: 'blocked' };
      }
    })
  );
}
