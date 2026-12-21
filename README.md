# IP Sentinel

Self-hosted / Cloudflare Workers IP purity, type, leak-diagnostics, and threat-intelligence console.

* **Purity Score & Risk Breakdown:** Transparent deduction model across anonymity, datacenter/transit hosting, broadcast routing, GeoIP drift, RPKI, DNSBL, and `/24` neighborhood contamination.
* **Provider-Authoritative IP Classification, Official Whitelists & Cloud Regions:** Distinguishes Public DNS (`8.8.8.8`, `1.1.1.1`, `9.9.9.9`, `223.5.5.5`, etc.), **9 Official Search & AI Crawlers (`Googlebot/Common`, `Google Special`, `Bingbot`, `Applebot`, `OpenAI GPTBot / OAI-SearchBot / ChatGPT-User`, `PerplexityBot`, `AhrefsBot`)**, **Official CDN / Platform / Payment / Monitoring Whitelists (`Cloudflare`, `Fastly`, `GitHub`, `Google`, `Telegram`, `Stripe API & Webhooks`, `UptimeRobot`)**, **Dual Live DoH Reputation Whitelists (`DNSWL.org` + `Mailspike WL`)**, **Official Public Cloud Region Registries (`Google Cloud GCP`, `Oracle Cloud OCI`, `DigitalOcean` — 3.5k+ regional prefixes)**, ISP Core, Backbone Transit/NSP, Carrier IDC, Cloud/VPS, VPN Hosting, Mobile Cellular, Satellite, Education, and Verified Consumer Residential ISPs (130+ global broadband ASNs) — backed by **PeeringDB**, **RIPEstat BGP ASN Topology**, **Global IPv4+IPv6 Datacenter/VPN CIDRs (123k+)**, **IPcat Named Datacenters**, and **Fake-Residential** detection.
* **Strict 5-Layer Blacklist / C2 / Proxy / VPN / Tor / Unlisted-IP Engine (1,300,000+ Live Indicators):** Integrates **67 live IPv4/IPv6 databases (49 blacklist/C2/VPN/cloud/proxy feeds + 18 official whitelists)** via a 4-wave Cloudflare-Workers-safe architecture — including **AbuseIPDB 100%-Confidence 60d (249k+)**, **StopForumSpam 180d (280k+)**, **FireHOL Abusers 30d (174k+)**, **FireHOL Level 4 (172k+)**, **FireHOL Level 1/2/3 + Webserver + Webclient**, **Spamhaus DROP+EDROP & DROPv6**, **SANS DShield Top 20**, **C2IntelFeeds 30d (Cobalt Strike / C2)**, **CriticalPath Compromised**, **RomainMarcoux Malicious-40k**, **Cybercrime Tracker**, **IPsum L2+**, **CleanTalk 30d**, **ThreatView**, **BinaryDefense**, **BruteForceBlocker**, **BotScout 30d**, **Full Tor Network Relays**, **Mullvad / NordVPN / IVPN / Riseup VPN / Tailscale DERP / X4BNet IPv4+IPv6 VPN**, **123k IPv4+IPv6 Datacenter CIDRs**, **3.5k+ Official Cloud Regions**, and **7 live open-proxy feeds (incl. TheSpeedX SOCKS5)** — using zero-parse `O(log N)` binary search, 256-bucket `Uint32Array` IPv4 indexing, lazy 16-bit `BigInt` IPv6 indexing, 4-tier proxy risk scoring, and a **Single-Weak-Signal Guard**.
* **15-Source DoH DNSBL + Dual Live DoH Whitelists (`DNSWL.org` & `Mailspike WL`):** Queries 15 DNSBLs plus `list.dnswl.org` & `wl.mailspike.net` over DNS-over-HTTPS with official per-zone return-code semantics.
* **Service Region & Risk Compatibility Matrix:** Evaluates 8 mainstream services (OpenAI, Claude, Google/Gemini, TikTok, Netflix, PayPal/Stripe, Amazon, SMTP) with strict `0%` + `Region Unsupported` enforcement for geo-restricted regions.
* **Standalone WebRTC & DNS Leak Diagnostics + Full Exit-IP Visibility:** Dedicated standalone **WebRTC Leak** tab (5 STUN servers, full ICE candidate table, side-by-side HTTP Exit IP vs WebRTC exposed IPv4/IPv6/LAN/mDNS with one-click IP inspection) and standalone **DNS Leak** tab (6× quick & 12× deep randomized HTTPS probes, full DNS exit server IP/ISP/ASN table, EDNS Client Subnet check, side-by-side HTTP Exit IP display), alongside Dual-Stack IPv4/IPv6, timezone/clock skew, HTTP header anonymity, browser fingerprint, interactive Leaflet map, and opt-in latency radar.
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

* **67 大实时情报库（49 黑名单·云段 + 18 官方白名单，130 万+ IPv4/IPv6 实时指标）**：黑名单与风险库升级至 **AbuseIPDB 100% 置信度 60d（24.9 万）**、**StopForumSpam 180d（28 万）**、**FireHOL Abusers 30d（17.4 万）**、**FireHOL Level 4（17.2 万）**、**FireHOL L1/L2/L3 + Webserver + Webclient**、**Spamhaus DROP+EDROP & DROPv6**、**C2IntelFeeds 30d（Cobalt Strike / 活跃 C2）**、**CriticalPath 被入侵主机**、**Malicious-40k**、**SANS DShield Top 20**、**Cybercrime Tracker**、**Tor 全网中继（1.07 万）**、**Riseup VPN & Tailscale DERP 官方中继**、7 路实时公开代理（含 **TheSpeedX SOCKS5**）、12.3 万全球机房段及 **Google Cloud / Oracle Cloud / DigitalOcean 官方区域云段（3,500+）**；白名单接入 **`DNSWL.org` + `Mailspike WL` 双实时 DoH 信誉白名单**、**Cloudflare / Fastly 官方 CDN**、**GitHub / Google / Telegram / Stripe API & Webhooks / UptimeRobot 官方基础设施**、**9 大官方搜索/AI 爬虫（新增 AhrefsBot）**与 50+ 公共 DNS 权威库。
* **独立 WebRTC 与独立 DNS 泄露检测（直显出口 IP）**：提供独立导航标签页的 **WebRTC 泄露检测**（5 路 STUN、完整 ICE 候选明细、HTTP 出口 IP 与 WebRTC 暴露公网/内网 IP 并排对比、一键检测暴露 IP）与 **DNS 泄露检测**（支持 6 路标准 / 12 路深度随机子域探针、直显当前出口 IP 与全部 DNS 出口服务器 IP/归属地/运营商/ASN 及 EDNS Client Subnet 透传检测）。
* **15 源 DoH DNSBL 官方返回码解析**：经 DNS-over-HTTPS 直查，按官方语义严格区分确认黑名单（如 SPFBL `127.0.0.2`）、疑似/配置告警（`127.0.0.3`）、非恶意网络属性标记（`127.0.0.4`）、未知返回码（未知状态）、`NXDOMAIN`、查询失败与查询超时，并完整保留原始返回码。
* **受限地区严格归 `0%`**：对 OpenAI、Claude、Google/Gemini、TikTok、Netflix、支付/电商等服务的官方受限地区严格显示 `0%` 并标注「地区不支持」。
* **隐私与安全**：前端与仓库不含任何 API Key 或个人隐私信息；构建禁用 sourcemap；字体与地图库本地打包；检测历史仅驻留内存；无统计追踪脚本。
