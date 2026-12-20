# IP Sentinel

Self-hosted / Cloudflare Workers IP purity, type, leak-diagnostics, and threat-intelligence console.

* **Purity Score & Risk Breakdown:** Transparent deduction model across anonymity, datacenter/transit hosting, broadcast routing, GeoIP drift, RPKI, DNSBL, and `/24` neighborhood contamination.
* **Provider-Authoritative IP Classification:** Distinguishes Public DNS (`8.8.8.8`, `1.1.1.1`, `9.9.9.9`, `223.5.5.5`, etc.), CDN Edge, First-Party Platform, ISP Core Infrastructure, Backbone Transit/NSP, Carrier IDC, Cloud/VPS, VPN Hosting, Mobile Cellular, Satellite, Education, and Verified Consumer Residential ISPs — backed by **PeeringDB ASN `info_type`**, **X4BNet Datacenter CIDRs (46k+ ranges)**, and **Fake-Residential / Provider-Type Mismatch** detection.
* **Strict 5-Layer Proxy / VPN / Tor / Unlisted-IP Detection:** Integrates **15 live threat, official VPN (Mullvad, NordVPN, IVPN, X4BNet), datacenter, and open-proxy feeds (160,000+ indicators)**, Cloudflare WARP & Apple iCloud Private Relay detection, IPQuery risk signals, RDAP/BGP leased-block forensics, same-`/24` VPN/proxy neighbor correlation, and VLESS-Reality / stealth VPS tunnel heuristics.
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

* **服务商优先 IP 类型分辨与伪家宽纠偏**：融合 PeeringDB 权威 ASN 网络类型、X4BNet 46,000+ 全球数据中心网段与真实家宽运营商库，精准区分公共 DNS（如 `8.8.8.8`、`1.1.1.1`、`9.9.9.9`、`223.5.5.5`）、CDN 边缘、互联网自有平台、运营商基础设施、骨干转发/批发网络（Transit/NSP）、机房/云主机、移动蜂窝与真实家宽；对“自报家宽但服务商非家宽运营商”的 IP 强制按真实服务商类型判定并标注伪家宽纠偏。
* **严苛 5 层 VPN / 代理 / 未收录 IP 检测**：聚合 15 大实时威胁、商业 VPN（Mullvad / NordVPN / IVPN / X4BNet）、机房段与公开代理库（160,000+ 指标），结合 IPQuery、Cloudflare WARP / iCloud Private Relay 专检、同 `/24` 代理/VPN 邻域扫描、RDAP 租赁块/小 `/24` 宣告与 VLESS-Reality 伪装指纹，对未收录 IP 同样具备高识别力。
* **15 源 DoH DNSBL 官方返回码解析**：经 DNS-over-HTTPS 直查，按官方语义严格区分确认黑名单（如 SPFBL `127.0.0.2`）、疑似/配置告警（`127.0.0.3`）、非恶意网络属性标记（`127.0.0.4`）、未知返回码（未知状态）、`NXDOMAIN`、查询失败与查询超时，并完整保留原始返回码。
* **受限地区严格归 `0%`**：对 OpenAI、Claude、Google/Gemini、TikTok、Netflix、支付/电商等服务的官方受限地区严格显示 `0%` 并标注「地区不支持」。
* **隐私与安全**：前端与仓库不含任何 API Key 或个人隐私信息；构建禁用 sourcemap；字体与地图库本地打包；检测历史仅驻留内存；无统计追踪脚本。
