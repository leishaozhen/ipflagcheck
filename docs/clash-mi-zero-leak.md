# Zero-Leak iPhone + Clash Mi (Mihomo) Checklist

Companion reference for [ipflagcheck.cc/guides/iphone-clash-mi-zero-leak-guide](https://ipflagcheck.cc/guides/iphone-clash-mi-zero-leak-guide).

## Why Leaks Happen Even With TUN Enabled

1. **The `udp: false` DIRECT Fallback Trap (Mihomo / Clash Meta)**:
   Many commercial static residential SOCKS5 proxies do not support UDP (`UDP ASSOCIATE`), and Mihomo proxy definitions default to `udp: false`. If your rules only block `UDP 443` (QUIC), WebRTC STUN probes on UDP `3478` / `19302` or ephemeral ports hit the static exit node, fail UDP capability checks, and **fall back to `DIRECT`**, exposing your real home broadband IP.
2. **Dual-Stack IPv6 Bypass**:
   Residential Wi-Fi routers frequently assign native IPv6 addresses. If TUN or proxy rules only match IPv4 (`0.0.0.0/0`), mobile apps can connect directly over IPv6.
3. **Local DNS Leakage**:
   Splitting domestic/overseas DNS on a dedicated overseas social device risks resolving CDNs or telemetry endpoints through domestic DNS servers.

## Minimal Sanitized Rule & DNS Override Template

> Replace all `YOUR_*` placeholders with your own node parameters. Do **not** commit real proxy credentials to version control.

```yaml
ipv6: false

dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  # Used ONLY to resolve your Hop-1 transit server hostname (prevents bootstrap deadlock)
  proxy-server-nameserver:
    - https://223.5.5.5/dns-query
  # Pin all app DNS over TCP 443 through your Hop-2 static residential exit
  nameserver:
    - https://1.1.1.1/dns-query#YOUR_STATIC_ISP_NODE

rules:
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve
  - IP-CIDR6,::/0,REJECT,no-resolve
  # If your static proxy does NOT support UDP (or you want strict zero-leak hardening):
  # Note: blocking all UDP disables FaceTime / UDP voice calls on this dedicated device,
  # while keeping regular web browsing, video playback, and posting unaffected.
  - NETWORK,UDP,REJECT
  - MATCH,YOUR_STATIC_ISP_NODE
```

## Hardware & iOS Checklist

- Remove domestic SIM cards on dedicated overseas social phones.
- Disable **Location Services** (`Settings → Privacy & Security → Location Services`).
- Disable **Set Automatically** under `Date & Time` and lock the time zone to the exact city of your static ISP.
- Align iOS **Region** and **Language** with the target market.
- In Clash Mi TUN settings, enable `DNS Hijack`, `strict-route`, `includeAllNetworks`, and `enforceRoutes`, and keep `IPv6` disabled.
- Verify the final phone browser state at [https://ipflagcheck.cc](https://ipflagcheck.cc).
