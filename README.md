# IP Sentinel

Self-hosted / Cloudflare Workers IP purity, type, leak-diagnostics, and threat-intelligence console.

* **Purity Score & Risk Breakdown:** Transparent deduction model across anonymity, datacenter/transit hosting, broadcast routing, GeoIP drift, RPKI, DNSBL, and `/24` neighborhood contamination.
* **Provider-Authoritative IP Classification & Unknown-ASN Topology Profiling:** Distinguishes Public DNS (`8.8.8.8`, `1.1.1.1`, `9.9.9.9`, `223.5.5.5`, etc.), **Verified Official Crawlers (`Googlebot`, `Bingbot`, `OpenAI GPTBot`)**, CDN Edge, First-Party Platform, ISP Core Infrastructure, Backbone Transit/NSP, Carrier IDC, Cloud/VPS, VPN Hosting, Mobile Cellular, Satellite, Education, and Verified Consumer Residential ISPs (130+ global broadband ASNs) — backed by **PeeringDB ASN `info_type`**, **RIPEstat BGP ASN Topology**, **Global IPv4+IPv6 Datacenter/VPN CIDRs (123k+)**, **IPcat Named Datacenters (3.4k+)**, and **Fake-Residential / Provider-Type Mismatch** detection.
* **Strict 5-Layer Proxy / VPN / Tor / Unlisted-IP Detection (550,000+ Live Indicators):** Integrates **27 live IPv4 & IPv6 databases** via a two-wave Cloudflare-Workers-safe architecture — including **AbuseIPDB 100%-Confidence 7d (128k+)**, **FireHOL Level 1/2/3**, **Spamhaus DROP & DROPv6**, **IPsum L2+**, **StopForumSpam 30d (48k)**, **CleanTalk 30d (38k)**, **ThreatView (17k)**, **BinaryDefense**, **BruteForceBlocker**, **BotScout 30d**, **Full Tor Network Relays (10.7k)**, **Mullvad / NordVPN / IVPN / X4BNet IPv4+IPv6 VPN**, **123k IPv4+IPv6 Datacenter CIDRs**, **IPcat**, **6 live open-proxy feeds**, and **Verified Official Crawlers** — with zero-sort 256-bucket `Uint32Array` IPv4 indexing, lazy 16-bit hextet `BigInt` IPv6 indexing, zero-parse `O(log N)` binary search, 70+ commercial VPN/proxy ASNs, 4-tier proxy risk scoring, and a **Single-Weak-Signal Guard**.
* **15-Source DoH DNSBL with Official Return-Code Semantics:** Queries DNSBLs over DNS-over-HTTPS (immune to local Fake-IP hijacking), preserves raw response codes, separates confirmed malicious listings (`127.0.0.2`), suspicious/config warnings (`127.0.0.3`), non-malicious network attribute markers (e.g., SPFBL `127.0.0.4`, Mailspike neutral/good codes), unknown codes, `NXDOMAIN`, DNS query failures, and timeouts.
* **Service Region & Risk Compatibility Matrix:** Evaluates 8 mainstream services (OpenAI, Claude, Google/Gemini, TikTok, Netflix, PayPal/Stripe, Amazon, SMTP) with strict `0%` + `Region Unsupported` enforcement for geo-restricted regions.
* **Full In-Browser Leak Diagnostics:** WebRTC ICE candidate leak, HTTPS EDNS DNS leak, IPv4/IPv6 dual-stack consistency, timezone/clock skew, HTTP header anonymity, browser fingerprint, interactive Leaflet map, and opt-in latency radar.
* **4 Languages & Dual Theme:** 简体中文 · English · 繁體中文 · 日本語, with dark/light mode and memory-only session history.

> 中文说明见下方 [中文](#中文)。

---

## Quick Start

### Node.js (Self-Hosted)

```bash
npm ci
npm run build
npm start                    # http://127.0.0.1:3780
```

Development (hot reload):

```bash
npm run dev:server           # API on :3780
npm run dev:client           # UI on :5173 (proxies /api)
```

Run automated tests (DNSBL return codes, provider-authoritative IP classification, strict VPN/proxy heuristics):

```bash
npm test
```

### Cloudflare Workers + Static Assets

Ready to deploy on Cloudflare Workers Free tier with zero required API keys:

```bash
npm ci
npm run build
npx wrangler deploy
```

To bind a custom domain, uncomment `routes` in `wrangler.toml` (or pass a local copy via `wrangler deploy -c wrangler.local.toml`, which is gitignored).

### Docker

```bash
docker build -t ip-sentinel .
docker run -d --name ip-sentinel -p 127.0.0.1:3780:3780 ip-sentinel
```

---

## Configuration

All configuration is via server environment variables (see [`.env.example`](.env.example)). With Node ≥ 20.6 you can use `npm run start:env` to load a local `.env` (never commit `.env`).

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `3780` | Listen port (Node server) |
| `HOST` | `127.0.0.1` | Bind address (Docker sets `0.0.0.0`) |
| `TRUST_PROXY` | _(empty)_ | Hop count / Express expression. Set **only** behind a reverse proxy you control |
| `ENABLE_PROBE` | `1` | `0` disables the on-demand TCP/TLS probe |
| `ABUSEIPDB_API_KEY`, `IPQS_API_KEY`, `PROXYCHECK_API_KEY`, `VIRUSTOTAL_API_KEY` | _(empty)_ | Optional premium intel, **server-side only** |

---

## Privacy & Security Model

* **Zero secrets in the browser or repo:** API keys are read strictly from server/Worker environment variables. The frontend has no key inputs, stores no keys, and ships with sourcemaps disabled (`sourcemap: false`).
* **No persisted history:** Session lookup history stays in memory only and disappears on refresh. Exported reports contain leak *verdicts* only — never raw WebRTC, LAN, IPv6, or DNS resolver addresses.
* **No tracking, no analytics, no external font CDNs:** Fonts (`@fontsource-variable/inter`, `@fontsource-variable/jetbrains-mono`) and Leaflet are self-hosted in the bundle. Browser third-party calls are limited to leak-test endpoints, Esri map tiles, and the opt-in latency radar.
* **Stateless server:** Short-lived in-memory / edge caching (~3 minutes), no database, no access logging.
* **Hardening:** Strict allow-list CSP, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, COOP/CORP, HSTS over HTTPS, same-origin API policy, and per-IP rate limiting.

---

## License

GPL-3.0 — see [LICENSE](LICENSE).

---

## 中文

开源、零必填密钥的 IP 纯净度、类型、泄露与威胁情报检测平台，支持 **Node.js / Docker 自托管** 与 **Cloudflare Workers 一键部署**：

* **服务商优先 IP 类型分辨、官方爬虫专检与未知 ASN 拓扑画像**：融合 PeeringDB 权威 ASN 类型、**RIPEstat BGP 自治域拓扑画像**、**123,000+ 全球 IPv4/IPv6 机房/VPN 网段**、**IPcat 3,400+ 命名数据中心库**、**官方认证爬虫库（Googlebot / Bingbot / OpenAI GPTBot）**与 130+ 全球真实家宽运营商库，精准分辨公共 DNS、官方爬虫、CDN、自有平台、运营商基础设施、骨干转发（Transit/NSP）、机房/云主机、移动蜂窝与真实家宽，并对伪家宽强制按真实服务商类型纠偏。
* **55 万+ 指标 27 大 IPv4/IPv6 实时情报库与两波次免超限架构**：聚合 **AbuseIPDB 100% 置信度 7d 社区库（12.8 万+）**、**FireHOL L1/L2/L3**、**Spamhaus DROP & DROPv6**、**IPsum L2+**、**StopForumSpam 30d（4.8 万）**、**CleanTalk 30d（3.8 万）**、**ThreatView（1.7 万）**、**BinaryDefense**、**BruteForceBlocker**、**BotScout 30d**、**Tor 全网中继（1.07 万）**、商业 VPN（Mullvad / NordVPN / IVPN / X4BNet IPv4+IPv6）及 6 路活跃公开代理库；采用 256 桶 `Uint32Array` IPv4 索引、惰性 16-bit IPv6 `BigInt` 索引与零解析 `O(log N)` 字符串二分查找，在 Cloudflare Workers 免费额度下两波次自动预热且零超限。
* **15 源 DoH DNSBL 官方返回码解析**：经 DNS-over-HTTPS 直查，按官方语义严格区分确认黑名单（如 SPFBL `127.0.0.2`）、疑似/配置告警（`127.0.0.3`）、非恶意网络属性标记（`127.0.0.4`）、未知返回码（未知状态）、`NXDOMAIN`、查询失败与查询超时，并完整保留原始返回码。
* **受限地区严格归 `0%`**：对 OpenAI、Claude、Google/Gemini、TikTok、Netflix、支付/电商等服务的官方受限地区严格显示 `0%` 并标注「地区不支持」。
* **隐私与安全**：前端与仓库不含任何 API Key 或个人隐私信息；构建禁用 sourcemap；字体与地图库本地打包；检测历史仅驻留内存；无统计追踪脚本。
