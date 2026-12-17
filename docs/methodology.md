# IPFlagCheck Detection Methodology

This document explains the open technical principles behind [IPFlagCheck](https://ipflagcheck.cc) and `bin/ipflagcheck.mjs`.

## 1. Why Public GeoIP Differs From Platform Internal GeoIP

Public databases (`IPinfo`, `ip-api`, `MaxMind`, `IP2Location`) primarily synthesize RIR allocations (ARIN, RIPE, APNIC, LACNIC, AFRINIC), BGP announcements, and commercial ISP feeds.

Large social platforms such as **Meta (Facebook / Instagram / Threads)** additionally compute dynamic subnet geolocation from aggregated client telemetry (device GPS, Wi-Fi BSSIDs, carrier signals, and historical login clusters). When a commercial `/24` proxy block is heavily used by clients whose devices leak domestic network or location signals, Meta can remap the entire `/24` subnet to `CN` even while every public GeoIP database continues reporting `US`.

### Cookie-Free Meta Probe
Sending a stateless, cookie-free `GET` request with `Accept-Language: en-US,en;q=0.9` to `https://www.instagram.com/` returns server-rendered bootstrap metadata containing `"PolarisSiteData",[],{...,"country_code":"XX"}`. Comparing that `country_code` against Cloudflare `/cdn-cgi/trace` (`loc` and `colo`) and public GeoIP quickly exposes hidden subnet remapping before an account ever touches the IP.

## 2. Global RDAP (RFC 7484) & Cross-Database Consistency

Querying only ARIN fails on European (RIPE), Asia-Pacific (APNIC), Latin American (LACNIC), and African (AFRINIC) IP ranges. IPFlagCheck queries the IANA bootstrap router `https://rdap.org/ip/<ip>` and parses both the top-level `country` field and entity `vcardArray` address blocks.

When `ip-api`, `IPinfo`, and Global RDAP disagree on country code, the prefix may be a reallocated or broadcast block rather than a locally originated residential ISP subnet.

## 3. DNSBL & Reverse DNS via DNS-over-HTTPS (DoH)

To avoid local ISP DNS hijacking and work seamlessly across serverless runtimes (such as Cloudflare Workers) and local terminals, both PTR (`in-addr.arpa`) and 4 major DNSBL zones are queried over HTTPS (`cloudflare-dns.com/dns-query`):

- **Spamhaus ZEN** (`zen.spamhaus.org`)
- **Barracuda** (`b.barracudacentral.org`)
- **SpamCop** (`bl.spamcop.net`)
- **DroneBL** (`dnsbl.dronebl.org`)

An IP is marked listed only when a valid `127.0.0.x` A-record response is returned.

## 4. Client-Side WebRTC Dual-Stack Leak Detection (RFC 8839)

Browser WebRTC ICE gathering can expose both IPv4 and IPv6 host/srflx candidates outside HTTP proxy rules. IPFlagCheck's web inspector (`https://ipflagcheck.cc`) parses SDP candidate lines for both IPv4 and IPv6 public addresses per RFC 8839, rather than matching IPv4 strings alone.

## 5. Streaming Probe Reliability (Netflix 2-Step GET)

Using HTTP `HEAD` requests against Netflix title pages triggers false-positive `403` responses from edge WAFs. Accurate streaming reachability requires standard `GET` checks against both a licensed non-original title (e.g., `81280792`) and a Netflix Original title (e.g., `80018499`) to distinguish full catalog access, Originals-only, and blocked exits.
