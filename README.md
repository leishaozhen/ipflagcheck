# IPFlagCheck (`ipflagcheck.cc`)

[![Website](https://img.shields.io/badge/Live_App-ipflagcheck.cc-10B981?style=flat-square)](https://ipflagcheck.cc)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](./LICENSE)
[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D20-339933?style=flat-square)](https://nodejs.org)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0-111827?style=flat-square)](#cli-quick-start)

> **Free, zero-log IP geolocation, Meta CN-flag verification, and browser leak diagnostics** — built for cross-border e-commerce and overseas social media operators.
>
> **免费、零日志的海外社媒 IP 真实归属与防泄漏检测工具** —— 专查公开 IP 库测不出的 Meta（Facebook / Instagram）内部“送中”、多库交叉偏差、全球 RDAP、DNSBL 黑名单与浏览器 WebRTC / IPv6 / DNS 泄漏。

![IPFlagCheck Overview](https://ipflagcheck.cc/images/og-banner.jpg)

---

## Why IPFlagCheck Exists / 为什么做这个工具？

Standard IP lookup sites (`IPinfo`, `IP-API`, `Whoer`, `Scamalytics`) rely primarily on RIR registry feeds and static commercial GeoIP tables. In real-world cross-border operations, a **US static residential ISP IP** can score 100% clean on public lookup sites while **Meta's internal crowd-sourced GeoIP database** has already remapped its `/24` subnet to `CN` — causing Facebook's *"Where you're logged in"* to display China and triggering account checkpoints.

常规查 IP 网站主要读取静态公开库，导致很多跨境用户在公开库测出“美国本土静态住宅、0 风险”，一登录 Facebook 后台却显示“中国广州/东莞”。**IPFlagCheck** 将公开多库交叉核验与真实平台侧出口识别、以及客户端零泄漏体检结合在一起，并在 **零日志（Zero-Log）** 架构下免费开放：

- **Live Web App / 在线全能验货台**: [https://ipflagcheck.cc](https://ipflagcheck.cc)
- **Bare IP Intelligence (Password-Free / 0 密码裸查)**: Cross-checks `ip-api`, `IPinfo`, Global RDAP (`rdap.org`), Cloudflare DoH PTR (`in-addr.arpa`), Scamalytics, and 4 major DNSBL abuse zones (`Spamhaus ZEN`, `Barracuda`, `SpamCop`, `DroneBL`).
- **Browser Leak & Fingerprint Audit / 本机白话体检**: Client-side WebRTC IPv4/IPv6 ICE candidate leak check (RFC 8839), IPv6 dual-stack exposure check, timezone/locale alignment, and WebGL/Canvas fingerprint diagnostics.
- **Open-Source CLI & Anti-Leak Guides / 开源命令行与零泄漏文档**: Inspect bare IPs or live exit regions straight from your terminal with zero third-party npm dependencies.

---

## CLI Quick Start / 命令行快速上手

Requires **Node.js 20+** (zero `npm install` dependencies needed).

```bash
git clone https://github.com/leishaozhen/ipflagcheck.git
cd ipflagcheck

# 1. Password-free Bare IP intelligence (ip-api + IPinfo + Global RDAP + PTR + 4x DNSBL)
node bin/ipflagcheck.mjs 1.1.1.1

# 2. Audit your current exit IP + live Meta (PolarisSiteData) & YouTube (GL) region
node bin/ipflagcheck.mjs --self

# 3. Output machine-readable JSON for scripts/CI
node bin/ipflagcheck.mjs 1.1.1.1 --json
```

### Quick Meta CN-Flag Check via `curl` (SOCKS5 Proxy)

Before logging into Facebook or Instagram on a newly purchased static ISP proxy, run a cookie-free `en-US` probe through your proxy:

```bash
curl -s --socks5-hostname USER:PASS@HOST:PORT \
  -H "Accept-Language: en-US,en;q=0.9" \
  "https://www.instagram.com/" | grep -o '"PolarisSiteData",\[\],{[^}]*}'
```

If `"country_code"` returns `"CN"` while public GeoIP shows `"US"`, that `/24` subnet is flagged inside Meta's internal GeoIP database. Swapping to another IP inside the same `/24` rarely helps — request a different residential ISP ASN instead.

---

## Documentation / 技术文档

- [Detection Methodology (`docs/methodology.md`)](./docs/methodology.md) — How Meta internal GeoIP, Global RDAP (RFC 7484), Netflix 2-step `GET` probes, and WebRTC IPv4/IPv6 ICE leak detection work.
- [iPhone + Clash Mi Zero-Leak Checklist (`docs/clash-mi-zero-leak.md`)](./docs/clash-mi-zero-leak.md) — Fixing the Mihomo `udp: false` DIRECT fallback trap, blocking IPv6 leaks, and pinning TCP DoH to your static exit.
- [Web Guides (`ipflagcheck.cc/guides`)](https://ipflagcheck.cc/guides) — Bilingual case studies and safe IP migration checklists.

---

## Privacy & Zero-Log Architecture / 隐私与零日志声明

- This CLI runs **100% locally** on your machine and only queries standard public endpoints (`ip-api.com`, `ipinfo.io`, `rdap.org`, `cloudflare-dns.com`, `cloudflare.com`, `instagram.com`, `youtube.com`).
- The hosted web app at [ipflagcheck.cc](https://ipflagcheck.cc) is **stateless and zero-log**: see [Privacy Policy](https://ipflagcheck.cc/privacy) and [About & Methodology](https://ipflagcheck.cc/about).

---

## Links & Contact

- **Website**: [https://ipflagcheck.cc](https://ipflagcheck.cc)
- **About & Methodology**: [https://ipflagcheck.cc/about](https://ipflagcheck.cc/about)
- **Privacy Policy**: [https://ipflagcheck.cc/privacy](https://ipflagcheck.cc/privacy)
- **Contact**: `contact@ipflagcheck.cc`
- **License**: [MIT](./LICENSE)
