# IP Sentinel

Self-hosted / Cloudflare Workers IP purity, type, leak-diagnostics, and threat-intelligence console.

* **Purity Score & Risk Breakdown:** Transparent deduction model across anonymity, datacenter/transit hosting, broadcast routing, GeoIP drift, RPKI, DNSBL, and `/24` neighborhood contamination.
* **Provider-Authoritative IP Classification & Unknown-ASN Topology Profiling:** Distinguishes Public DNS (`8.8.8.8`, `1.1.1.1`, `9.9.9.9`, `223.5.5.5`, etc.), CDN Edge, First-Party Platform, ISP Core Infrastructure, Backbone Transit/NSP, Carrier IDC, Cloud/VPS, VPN Hosting, Mobile Cellular, Satellite, Education, and Verified Consumer Residential ISPs (130+ global broadband ASNs) — backed by **PeeringDB ASN `info_type`**, **RIPEstat BGP ASN Topology** (announced IPv4 space, `/24` fragmentation ratio, upstream/downstream neighbor profiling for unknown ASNs), **Global Datacenter/VPN CIDRs (88k+)**, **IPcat Named Datacenters (3.4k+)**, and **Fake-Residential / Provider-Type Mismatch** detection.
* **Strict 5-Layer Proxy / VPN / Tor / Unlisted-IP Detection:** Integrates **17 live threat, official VPN (Mullvad, NordVPN, IVPN, X4BNet), datacenter (88k+ CIDRs + IPcat named vendors), active attack (Spamhaus DROP, FireHOL L1 & L2, IPsum L2+, Blocklist.de, CINS, ET, GreenSnow, Feodo C2), and open-proxy feeds (245,000+ indicators)** with zero-sort 256-bucket `Uint32Array` CIDR indexing, 70+ commercial VPN/SASE/proxy ASNs, Cloudflare WARP & Apple iCloud Private Relay detection, IPQuery risk signals, same-`/24` VPN/proxy neighbor correlation, VLESS-Reality stealth VPS heuristics, 4-tier proxy risk scoring, and a **Single-Weak-Signal Guard** preventing false positives on clean verified residential ISPs.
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

* **服务商优先 IP 类型分辨、未知 ASN 拓扑画像与伪家宽纠偏**：融合 PeeringDB 权威 ASN 网络类型、**RIPEstat BGP 自治域拓扑画像**（自动分析未知 ASN 的 IPv4 宣告体量、`/24` 碎片率与上下游邻居）、**88,000+ 全球机房/VPN 网段**、**IPcat 3,400+ 命名数据中心库**与 130+ 全球真实家宽运营商库，精准区分公共 DNS、CDN、自有平台、运营商基础设施、骨干转发（Transit/NSP）、机房/云主机、移动蜂窝与真实家宽；对“自报家宽但服务商非家宽运营商”的 IP 强制按真实服务商类型判定并标注伪家宽纠偏。
* **24.5 万+ 指标 17 大实时情报库与多源仲裁判断逻辑**：聚合 17 大实时威胁（含 FireHOL L1/L2、IPsum L2+、Spamhaus DROP 等）、商业 VPN（Mullvad / NordVPN / IVPN / X4BNet）、88k 机房段、IPcat 命名机房与公开代理（Monosans / Proxifly / FireHOL SOCKS & SSL），采用 256 桶 `Uint32Array` 微秒级 CIDR 索引；配合 70+ 商业 VPN/代理 ASN、WARP / iCloud 中继、同 `/24` 邻域扫描、VLESS-Reality 伪装指纹、四级代理风险分层与**已验证家宽单源弱信号防误杀机制**，兼顾未收录 IP 高检出率与零误杀。
* **15 源 DoH DNSBL 官方返回码解析**：经 DNS-over-HTTPS 直查，按官方语义严格区分确认黑名单（如 SPFBL `127.0.0.2`）、疑似/配置告警（`127.0.0.3`）、非恶意网络属性标记（`127.0.0.4`）、未知返回码（未知状态）、`NXDOMAIN`、查询失败与查询超时，并完整保留原始返回码。
* **受限地区严格归 `0%`**：对 OpenAI、Claude、Google/Gemini、TikTok、Netflix、支付/电商等服务的官方受限地区严格显示 `0%` 并标注「地区不支持」。
* **隐私与安全**：前端与仓库不含任何 API Key 或个人隐私信息；构建禁用 sourcemap；字体与地图库本地打包；检测历史仅驻留内存；无统计追踪脚本。
