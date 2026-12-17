#!/usr/bin/env node
/**
 * IPFlagCheck CLI — Zero-dependency, zero-log IP & exit-region diagnostic tool
 * Official web app: https://ipflagcheck.cc
 * Contact: contact@ipflagcheck.cc
 * License: MIT
 */

const DNSBL_ZONES = [
  { name: "Spamhaus ZEN", suffix: "zen.spamhaus.org" },
  { name: "Barracuda", suffix: "b.barracudacentral.org" },
  { name: "SpamCop", suffix: "bl.spamcop.net" },
  { name: "DroneBL", suffix: "dnsbl.dronebl.org" },
];

function isPrivateOrInvalidIp(ip) {
  const s = String(ip || "").trim();
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return true;
  const [a, b, c, d] = m.slice(1).map(Number);
  if ([a, b, c, d].some((n) => n > 255)) return true;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 169 && b === 254) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

async function fetchJson(url, timeoutMs = 5500, headers = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: ctrl.signal, headers });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function fetchText(url, timeoutMs = 6000, headers = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: ctrl.signal, headers });
    if (!res.ok) return null;
    return await res.text();
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function dohQuery(name, type = "A") {
  const j = await fetchJson(
    `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`,
    3500,
    { Accept: "application/dns-json" }
  );
  if (!j || typeof j.Status !== "number") return null;
  if (j.Status !== 0 || !Array.isArray(j.Answer)) return [];
  return j.Answer.map((a) => String(a.data || "").replace(/\.$/, "")).filter(Boolean);
}

async function checkDnsbl(ip) {
  const rev = ip.split(".").reverse().join(".");
  const listed = [];
  let checked = 0;
  await Promise.all(
    DNSBL_ZONES.map(async (zone) => {
      const answers = await dohQuery(`${rev}.${zone.suffix}`, "A");
      if (answers === null) return;
      checked += 1;
      if (answers.some((a) => a.startsWith("127.0.0."))) listed.push(zone.name);
    })
  );
  return { checked, total: DNSBL_ZONES.length, listed };
}

async function lookupPtr(ip) {
  const rev = ip.split(".").reverse().join(".");
  const ans = await dohQuery(`${rev}.in-addr.arpa`, "PTR");
  return ans && ans[0] ? ans[0] : null;
}

async function probeRdap(ip) {
  const j = await fetchJson(`https://rdap.org/ip/${encodeURIComponent(ip)}`, 10000, {
    Accept: "application/rdap+json, application/json",
    "User-Agent": "IPFlagCheck-CLI/1.0 (+https://ipflagcheck.cc)",
  });
  if (!j) return null;
  let registrant = null;
  let vcardCountry = null;
  for (const ent of j.entities || []) {
    const vcard = ent.vcardArray?.[1] || [];
    const fn = vcard.find((x) => x[0] === "fn");
    if (!registrant && fn && fn[3]) registrant = fn[3];
    const adr = vcard.find((x) => x[0] === "adr");
    if (!vcardCountry && adr) {
      const label = String(adr[1]?.label || "");
      const arrCountry = Array.isArray(adr[3]) ? String(adr[3][6] || "") : "";
      const raw = (arrCountry || label).trim();
      if (/\b(united states|usa|us)\b/i.test(raw)) vcardCountry = "US";
      else if (/\b(united kingdom|uk|gb)\b/i.test(raw)) vcardCountry = "GB";
      else if (/\b(canada|ca)\b/i.test(raw)) vcardCountry = "CA";
      else if (/\b(germany|de)\b/i.test(raw)) vcardCountry = "DE";
      else if (/\b(japan|jp)\b/i.test(raw)) vcardCountry = "JP";
      else if (/\b(singapore|sg)\b/i.test(raw)) vcardCountry = "SG";
      else if (/\b(hong kong|hk)\b/i.test(raw)) vcardCountry = "HK";
      else if (/^[A-Z]{2}$/.test(raw)) vcardCountry = raw;
    }
  }
  return {
    country: (j.country || vcardCountry || null)?.toUpperCase() || null,
    range: j.startAddress && j.endAddress ? `${j.startAddress} - ${j.endAddress}` : null,
    registrant,
  };
}

async function probeSecondaryGeo(ip) {
  const ipInfo = await fetchJson(`https://ipinfo.io/${encodeURIComponent(ip)}/json`, 5000);
  if (ipInfo?.country) {
    return {
      source: "IPinfo",
      country: ipInfo.country,
      label: `${ipInfo.country} / ${ipInfo.region || ""} / ${ipInfo.city || ""}`,
      org: ipInfo.org || null,
    };
  }
  const ipWho = await fetchJson(`https://ipwho.is/${encodeURIComponent(ip)}`, 5500);
  if (ipWho?.success && ipWho.country_code) {
    return {
      source: "ipwho.is",
      country: ipWho.country_code,
      label: `${ipWho.country_code} / ${ipWho.region || ""} / ${ipWho.city || ""}`,
      org: ipWho.connection?.org || ipWho.connection?.isp || null,
    };
  }
  return null;
}

async function auditBareIp(ip) {
  const [ipApi, secondaryGeo, rdap, ptr, dnsbl] = await Promise.all([
    fetchJson(`http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,countryCode,regionName,city,isp,org,as,hosting,proxy`, 6000),
    probeSecondaryGeo(ip),
    probeRdap(ip),
    lookupPtr(ip),
    checkDnsbl(ip),
  ]);

  const countries = [
    ipApi?.status === "success" ? ipApi.countryCode : null,
    secondaryGeo?.country || null,
    rdap?.country || null,
  ].filter(Boolean);
  const uniqueCountries = [...new Set(countries)];

  return {
    ip,
    geo: {
      ipApi: ipApi?.status === "success" ? `${ipApi.countryCode} / ${ipApi.regionName} / ${ipApi.city}` : null,
      secondarySource: secondaryGeo?.source || "IPinfo",
      secondaryGeo: secondaryGeo?.label || null,
      rdapCountry: rdap?.country || null,
      crossDbConsistent: countries.length >= 2 ? uniqueCountries.length === 1 : null,
    },
    network: {
      isp: ipApi?.isp || null,
      org: ipApi?.org || secondaryGeo?.org || null,
      asn: ipApi?.as || null,
      hostingFlag: ipApi?.hosting ?? null,
      proxyFlag: ipApi?.proxy ?? null,
      ptr,
      rdapRegistrant: rdap?.registrant || null,
      rdapRange: rdap?.range || null,
    },
    dnsbl,
    webAuditUrl: "https://ipflagcheck.cc/",
  };
}

async function auditSelfExit() {
  const ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
  const [cfTrace, igHtml, ytHtml] = await Promise.all([
    fetchText("https://www.cloudflare.com/cdn-cgi/trace", 5000, { "User-Agent": ua }),
    fetchText("https://www.instagram.com/", 6500, { "User-Agent": ua, "Accept-Language": "en-US,en;q=0.9" }),
    fetchText("https://www.youtube.com/?hl=en", 6500, { "User-Agent": ua, "Accept-Language": "en-US,en;q=0.9" }),
  ]);

  const traceMap = {};
  if (cfTrace) {
    for (const line of cfTrace.split("\n")) {
      const idx = line.indexOf("=");
      if (idx > 0) traceMap[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
    }
  }

  const metaCountry =
    igHtml?.match(/"PolarisSiteData"\s*,\s*\[\]\s*,\s*\{[^}]*"country_code"\s*:\s*"([A-Z]{2})"/)?.[1] ||
    igHtml?.match(/"country_code"\s*:\s*"([A-Z]{2})"/)?.[1] ||
    null;

  const ytCountry =
    ytHtml?.match(/"GL"\s*:\s*"([A-Z]{2})"/)?.[1] ||
    ytHtml?.match(/"countryCode"\s*:\s*"([A-Z]{2})"/)?.[1] ||
    null;

  const ip = traceMap.ip || null;
  const bare = ip && !isPrivateOrInvalidIp(ip) ? await auditBareIp(ip) : null;

  return {
    exitIp: ip,
    cloudflarePop: traceMap.colo || null,
    cloudflareLoc: traceMap.loc || null,
    metaCountryCode: metaCountry,
    youtubeRegion: ytCountry,
    possibleMetaCnFlag: metaCountry === "CN" && traceMap.loc && traceMap.loc !== "CN",
    bareIpIntel: bare,
    webAuditUrl: "https://ipflagcheck.cc/",
  };
}

function printHelp() {
  console.log(`IPFlagCheck CLI v1.0.0 — Zero-Log IP & Meta GeoIP Audit Tool
Web app: https://ipflagcheck.cc

Usage:
  ipflagcheck <ipv4>          Bare IP audit (ip-api, IPinfo, Global RDAP, PTR, 4x DNSBL)
  ipflagcheck --self          Audit current exit IP + live Meta & YouTube region flags
  ipflagcheck <ipv4> --json   Output structured JSON
  ipflagcheck --self --json   Output structured JSON for current exit

Examples:
  node bin/ipflagcheck.mjs 1.1.1.1
  node bin/ipflagcheck.mjs --self
`);
}

const args = process.argv.slice(2);
const asJson = args.includes("--json");
const selfMode = args.includes("--self");
const targetIp = args.find((a) => !a.startsWith("-"));

if (args.includes("-h") || args.includes("--help") || (!selfMode && !targetIp)) {
  printHelp();
  process.exit(0);
}

if (selfMode) {
  const result = await auditSelfExit();
  if (asJson) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log("\n=== IPFlagCheck Exit Audit (https://ipflagcheck.cc) ===");
    console.log(`Exit IP         : ${result.exitIp || "unknown"}`);
    console.log(`Cloudflare PoP  : ${result.cloudflarePop || "unknown"} (loc: ${result.cloudflareLoc || "unknown"})`);
    console.log(`Meta GeoIP      : ${result.metaCountryCode || "unavailable"}`);
    console.log(`YouTube GL      : ${result.youtubeRegion || "unavailable"}`);
    if (result.possibleMetaCnFlag) {
      console.log("WARNING         : Meta returned CN while Cloudflare loc is non-CN (subnet likely CN-flagged!)");
    }
    if (result.bareIpIntel) {
      const b = result.bareIpIntel;
      console.log(`ISP / ASN       : ${b.network.isp || "-"} (${b.network.asn || "-"})`);
      console.log(`RDAP Country    : ${b.geo.rdapCountry || "-"} (${b.network.rdapRegistrant || "-"})`);
      console.log(`PTR (rDNS)      : ${b.network.ptr || "none"}`);
      console.log(`DNSBL (${b.dnsbl.checked}/${b.dnsbl.total})     : ${b.dnsbl.checked === 0 ? "Unavailable (network error)" : b.dnsbl.listed.length ? b.dnsbl.listed.join(", ") : "Clean (0 listed)"}`);
    }
    console.log("");
  }
} else {
  if (isPrivateOrInvalidIp(targetIp)) {
    console.error(`Invalid or non-public IPv4 address: ${targetIp}`);
    process.exit(1);
  }
  const result = await auditBareIp(targetIp);
  if (asJson) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(`\n=== IPFlagCheck Bare IP Audit: ${result.ip} (https://ipflagcheck.cc) ===`);
    console.log(`ip-api Geo      : ${result.geo.ipApi || "-"}`);
    console.log(`${(result.geo.secondarySource + " Geo").padEnd(16)}: ${result.geo.secondaryGeo || "-"}`);
    console.log(`Global RDAP     : ${result.geo.rdapCountry || "-"} | ${result.network.rdapRegistrant || "-"}`);
    console.log(`Cross-DB Match  : ${result.geo.crossDbConsistent === null ? "Insufficient data" : result.geo.crossDbConsistent ? "Consistent" : "MISMATCH (possible broadcast/reallocated block)"}`);
    console.log(`ISP / Org       : ${result.network.isp || "-"} | ${result.network.org || "-"}`);
    console.log(`ASN             : ${result.network.asn || "-"}`);
    console.log(`Hosting / Proxy : hosting=${result.network.hostingFlag} proxy=${result.network.proxyFlag}`);
    console.log(`PTR (rDNS)      : ${result.network.ptr || "none"}`);
    console.log(`DNSBL (${result.dnsbl.checked}/${result.dnsbl.total})     : ${result.dnsbl.checked === 0 ? "Unavailable (network error)" : result.dnsbl.listed.length ? result.dnsbl.listed.join(", ") : "Clean (0 listed)"}`);
    console.log("");
  }
}
