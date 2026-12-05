# Borrowed Readiness: Post-Quantum Key Exchange Across Six Arab Country-Code Domains

**Mhammad Ali Dirany**
Draft v0.1 (wave 1 of 2): 5 December 2026. Not yet peer-reviewed.

> **Status of this draft.** All numbers come from wave 1 (5 Dec 2026). Sections marked **[W2]** will be completed after wave 2 (≈ 4 weeks later). That wave adds the repeat measurement, the SMTP STARTTLS probes from a clean-reputation vantage point, and in-country vantage points to quantify geo-blocking. Re-run the literature search before submission.

---

## Abstract
Post-quantum key exchange protects today's encrypted traffic against "harvest-now, decrypt-later" attacks. Its deployment has been measured for globally popular websites and for one country (the UK), but not for the Arab region. We measure support for the NIST ML-KEM hybrid groups on the web domains of six Arab countries: Lebanon, Jordan, the UAE, Saudi Arabia, Qatar and Egypt.

The sampling frame is 9,711 registered domains under the countries' second-level zones that hold currently valid certificates in Certificate Transparency logs. It is complemented by the 2,110 country-code domains in the Tranco top 1M and two global baselines: rank-matched long-tail sites and the top 1,000. Using a TLS 1.3 HelloRetryRequest probe validated with no false positives in 100 re-probes, we find that **54.9% [53.8–56.0]** of 7,675 reachable Arab sites support ML-KEM, close to the global top 1,000 (63.0%) but below comparable long-tail sites (67.2%).

This readiness is largely *borrowed*. **77.0%** of supporting Arab sites sit on a handful of large CDN and cloud networks, 60.5% on Cloudflare alone. Self-hosted sites reach only **24.8% [23.5–26.2]**. Government is the starkest case. Across 980 reachable government sites, those on large providers support ML-KEM at 68.2%, but self-hosted ones at **8.2% [6.3–10.5]**, and half of the self-hosted ones do not offer TLS 1.3, the prerequisite for ML-KEM. Weighted country estimates range from 30.1% (Egypt) to 70.0% (Saudi Arabia). Government email is mostly self-hosted: 40–95% of government primary MX hosts are on none of the large networks, and over 78% in four of the six countries. That motivates the SMTP measurement in wave 2.

We release the scanner (kemprobe, Apache-2.0) and the full pipeline, and publish only aggregates.

## 1 Introduction
A sufficiently large quantum computer would break the elliptic-curve and RSA key exchanges that protect almost all TLS traffic today. Because ciphertext can be recorded now and decrypted later, confidentiality is already at risk for data that must stay secret for years. Examples include government correspondence, health and banking records, and telecom signalling. NIST standardised ML-KEM (FIPS 203) in August 2024, and browsers and large CDNs now negotiate the hybrid group X25519MLKEM768 by default.

Measurement studies show that this progress is concentrated. In the global top 1M, "nearly 70%" of post-quantum TLS deployment is attributable to two platforms [Wickramasinghe et al. 2026]. F5 Labs reports that adoption falls from 54% to 22% once Cloudflare-hosted domains are excluded [F5 2026]. The only national study we found covers UK organisations: 44.0% of HTTPS services but only 6.4% of SMTP services supported a post-quantum group [Loizou & Ghadafi 2026]. To our knowledge, no study measures Arab country-code domains, Arab government domains or Arab email. Existing country breakdowns either assign countries by company headquarters among the global top 100k [F5 2026], or cover SSH only [Haque et al. 2026].

**Contributions.**
1. The first (to our knowledge) multi-country measurement of post-quantum key exchange on Arab country-code domains: 11,517 domains measured across six countries and two global baselines, with Wilson confidence intervals and stratified country estimates.
2. A provider attribution showing that most Arab readiness is *borrowed* from large CDNs and clouds, and a quantification of the much lower readiness of self-hosted, and especially government, infrastructure.
3. A fair-comparison design. A rank-matched global long-tail baseline shows that comparing national domains with the global top 1,000 overstates national standing.
4. An open, reproducible pipeline and scanner whose definitions match the UK study, so results are directly comparable.

## 2 Background
**ML-KEM in TLS 1.3.** A TLS 1.3 client lists the groups it supports in `supported_groups` and usually sends a key share for one of them. Hybrid groups such as X25519MLKEM768 (codepoint 0x11EC) combine a classical and a post-quantum key encapsulation, so a session stays secure if either holds. ML-KEM groups exist only in TLS 1.3.

**Measuring support without implementing ML-KEM.** RFC 8446 §4.2.8 lets a client send an empty `client_shares` vector. A server that supports a listed group must then answer with a HelloRetryRequest naming it, and otherwise it aborts with a `handshake_failure` alert. Listing exactly one group per ClientHello therefore tests support for that group without generating keys or completing a handshake. This works on any client, whatever its TLS library supports.

**Certificates.** Post-quantum signatures (ML-DSA, FIPS 204) are not yet issued by public CAs. Authentication remains classical everywhere, which is a separate, later migration wave.

## 3 Related work
| Study | Population | Key finding | Arab coverage |
|---|---|---|---|
| Loizou & Ghadafi, arXiv 2608.02147 (2026) | 4,665 UK organisations; HTTPS and SMTP STARTTLS; 30 Jun 2026 | HTTPS 44.0% [42.5–45.5]; SMTP 6.4% [5.6–7.2]; Cloudflare 95% of PQ HTTPS endpoints | none |
| Wickramasinghe et al., arXiv 2607.29005, IMC 2026 | top 1M, 11 vantage points, 3 rounds | "nearly 70%" of PQ-TLS deployment from Cloudflare and Fastly | vantage point in Dubai; no country results |
| Dubey & Varshney, arXiv 2606.16473 (2026) | 32,011 domains | 49.3% hybrid PQ; 0% PQ certificates; 15.70% still TLS 1.2 | none |
| F5 Labs (2026) | top 1M; country by company HQ in the top 100k | 54% overall, 22% excluding Cloudflare; government 35.4% | no Arab country listed |
| Haque et al. (Bitsight), arXiv 2611.09703 (2026) | 1.52M SSH hosts | 45.2% PQ KEX; parts of North Africa / Middle East "30% to 50%" (approximate) | SSH only, from a map |

We adopt the UK study's definitions (same four groups, highest-priority MX, Wilson intervals), so our numbers can be compared with it directly.

## 4 Method
### 4.1 Sampling frames
**Country frames (CT).** For each country we queried crt.sh's public database, one second-level zone at a time (gov, edu/ac, com/co, org, net, and country-specific zones). We collected certificates that are currently valid and reduced every name to its registered domain using the Public Suffix List. Queries used subject CN and SAN names, falling back to CN only where a zone exceeded crt.sh's server-side time limit. Table A1 lists the method per zone. Two large zones could not be collected (`com.sa`, `com.eg`), and names registered directly under a ccTLD (most of `.ae`) cannot be listed this way. We cover them through the popular group below and report the gap.

**Strata.** Within each country: *government* (`gov.*`, census), *education* (`edu.*`/`ac.*`, census) and *other* (all remaining zones, census up to 1,500 domains, otherwise a simple random sample of 1,500 with a fixed seed). Only Saudi Arabia's "other" stratum (3,631) was sampled.

**Popular.** Every domain of the six ccTLDs in the Tranco top 1M (list 94LV2, 3 Dec 2026): 2,110 domains.

**Baselines.** (i) *Long-tail*: a random sample of 1,500 non-Arab domains from Tranco ranks 100,001–1,000,000, a popularity range comparable to national sites. (ii) *Top 1k*: Tranco ranks 1–1,000, the comparison most press coverage uses.

### 4.2 Measurements
For each domain we connect to port 443 on the apex, falling back to `www.`. We perform one ordinary TLS handshake (negotiated version, certificate chain), then one HelloRetryRequest probe each for X25519MLKEM768, SecP256r1MLKEM768, MLKEM1024 and SecP384r1MLKEM1024, plus the legacy X25519Kyber768Draft00 for context. A site *supports ML-KEM* if it selects any of the four standard groups.

We resolve the highest-priority MX (ties broken alphabetically). Every web and mail IP is mapped to its origin AS (Team Cymru bulk whois) and grouped into providers: Cloudflare, Akamai (incl. Linode), Fastly, Amazon, Google, Microsoft, or other. *Self-hosted* below means "not on one of these six networks". That includes national ISPs, local data centres and smaller hosts.

**SMTP [W2].** We built and tested an SMTP STARTTLS probe (EHLO → STARTTLS → the same HelloRetryRequest probes, no MAIL FROM). From our residential vantage point, mail servers rejected the connection at the greeting (554, sender reputation) for 3 of 6 pilot domains. Measuring from there would bias results, and mass port-25 probing from a residential address risks blocklisting it. Wave 2 will run SMTP from a clean-reputation network.

### 4.3 Statistics
Proportions carry 95% Wilson score intervals. Our implementation reproduces the UK study's published intervals exactly (1,788/4,063 → 44.0% [42.5–45.5]). Country estimates combine strata weighted by frame size (estimated reachable population), with binomial variance per stratum. Cells with fewer than 10 reachable endpoints are suppressed.

### 4.4 Validation
We re-probed 60 randomly chosen *self-hosted* ML-KEM-positive Arab sites (where false positives would hide) with a nonexistent group codepoint (0x7A7A): **0/60** accepted it, and **60/60** re-confirmed ML-KEM. Of 40 random TLS 1.3 sites classified negative, **0/40** showed ML-KEM on re-probe, and 39/40 answered a classical-group probe, confirming the probe was working. A pilot on 1,103 Lebanese sites (4 Dec 2026) gave the same results (0/40 false positives, 40/40 re-confirmed).

### 4.5 Ethics
Each site received one standard TLS handshake and five ClientHellos, the same first message any browser sends, with no HTTP requests or logins. Shared mail infrastructure would be contacted once per host. Only aggregates are published, cells under 10 are suppressed and no organisation is named. A missing post-quantum group is not an exploitable vulnerability today, and the aim is to inform migration, not to shame anyone. Site owners can check their own domains with the open-source scanner.

## 5 Results (wave 1, 5 Dec 2026)
### 5.1 Overall and by country
Across 7,675 reachable Arab sites, **54.9% [53.8–56.0]** support ML-KEM. All of them select X25519MLKEM768. Weighted country estimates:

| Country | Frame (gov/edu/other) | Web ML-KEM, weighted |
|---|---|---|
| Saudi Arabia | 341 / 756 / 3,631 | 70.0% [68.0–71.9] |
| Lebanon | 143 / 182 / 968 | 55.0% [52.2–57.9] |
| Qatar | 129 / 36 / 1,044 | 51.5% [48.6–54.5] |
| Jordan | 175 / 221 / 533 | 45.2% [41.8–48.7] |
| UAE | 489 / 112 / 214 † | 41.1% [37.2–45.0] |
| Egypt | 274 / 315 / 148 † | 30.1% [26.7–33.6] |

† Frame excludes `com.eg` and names directly under `.ae`. These estimates mostly reflect government and academic domains. The popular group (Table 2) is the better comparison for the UAE and Egypt.

### 5.2 Fair comparison
| Group | Reachable | ML-KEM | On large providers | Self-hosted |
|---|---|---|---|---|
| Global long-tail (Tranco 100k–1M) | 1,322 | **67.2%** [64.7–69.7] | 88.6% | 29.4% |
| Global top 1,000 | 773 | 63.0% [59.5–66.3] | 78.7% | 29.8% |
| Arab, all strata | 7,675 | 54.9% [53.8–56.0] | – | 24.8% [23.5–26.2] |

Comparing national domains with the global top 1,000 *understates* the gap. Rank-matched long-tail sites are further ahead, mainly because 63.9% of them sit on large providers.

### 5.3 Borrowed readiness
Of the Arab sites that support ML-KEM, **77.0% [75.7–78.2]** are on the six large networks: Cloudflare 60.5%, Amazon 7.2%, Google 3.8%, Microsoft 3.1%, Akamai 1.4% and Fastly 1.0%. On Cloudflare, 99.2% of 2,568 sites support ML-KEM. Of the 20 that do not, 18 negotiate only TLS 1.2, which shows that a CDN's defaults can be overridden by site settings. Among self-hosted sites, support is 24.8%, or 31.8% [30.2–33.5] for those that do offer TLS 1.3.

### 5.4 Government
| Country | Gov reachable | Gov ML-KEM | ...on large providers | ...self-hosted | Gov TLS 1.3 |
|---|---|---|---|---|---|
| Lebanon | 131 | 51.1% [42.7–59.5] | 98.1% (n=53) | 19.2% (n=78) | 92.4% |
| UAE | 306 | 32.0% [27.0–37.4] | 68.9% (n=122) | 7.6% (n=184) | 59.8% |
| Qatar | 81 | 28.4% [19.7–39.0] | 32.7% (n=52) | 20.7% (n=29) | 54.3% |
| Saudi Arabia | 153 | 24.2% [18.1–31.5] | 79.5% (n=39) | 5.3% (n=114) | 54.9% |
| Egypt | 213 | 15.5% [11.2–21.0] | 60.0% (n=40) | 5.2% (n=173) | 44.6% |
| Jordan | 96 | 13.5% [8.1–21.8] | 75.0% (n=12) | 4.8% (n=84) | 83.3% |
| **Pooled** | **980** | **27.7% [24.9–30.5]** | **68.2%** (n=318) | **8.2% [6.3–10.5]** (n=662) | 61.9% |

Government domains lag every other stratum. Where they are self-hosted, which covers two-thirds of reachable government sites, about 1 in 12 supports ML-KEM. Half of them (50.0% [46.2–53.8]) do not offer TLS 1.3, so they cannot support ML-KEM until their TLS stack is upgraded. Lebanon is the exception: its government sites rely heavily on a CDN.

### 5.5 Email landscape
Wave 1 records each domain's primary MX and its network. Government mail is mostly self-hosted. The share of government primary MX hosts on none of the six large networks is 95.3% in Jordan, 87.7% in Egypt, 83.5% in Saudi Arabia, 78.4% in Lebanon, 55.7% in the UAE and 40.2% in Qatar. Academic mail is most often hosted by Microsoft (35–57%). In the UK study, every SMTP endpoint that supported post-quantum key exchange was Google's, so self-hosted Arab government mail is the population most likely to lack it. **[W2] SMTP STARTTLS support and ML-KEM rates.**

### 5.6 Certificates
Of 7,675 reachable Arab sites, 55.4% present RSA and 44.1% ECDSA leaf certificates. None is post-quantum, as expected while public CAs do not issue ML-DSA certificates.

### 5.7 Change over time **[W2]**
Repeat of the identical pipeline about 4 weeks later; paired per-domain transitions.

## 6 Discussion
**Readiness is mostly a by-product of where a site is hosted.** For most Arab domains that support ML-KEM, the decision was made by a CDN, not by the operator. That is good news for coverage, but fragile. It depends on a few foreign platforms, and site settings such as a TLS 1.2 maximum can switch it off.

**The government gap is a TLS-stack problem first.** Self-hosted government sites lag not because ML-KEM is exotic, but because many still lack TLS 1.3. Upgrading web servers to current OpenSSL (3.5+), BoringSSL or AWS-LC builds would close much of the gap, and national CERTs and regulators could track it with the same open tooling.

**Email is likely the bigger risk.** Government mail is overwhelmingly self-hosted, and in the only national study, post-quantum SMTP came almost entirely from Google. Wave 2 will measure this directly.

## 7 Limitations
- **Vantage point and geo-blocking.** We measured from Lebanon. Timeouts on government sites (Saudi Arabia 102, UAE 66, Jordan 58) suggest geo-blocking of foreign clients. These sites are missing, not negative. Wave 2 adds in-country cloud vantage points. [W2]
- **Frame coverage.** `com.sa` and `com.eg` could not be collected, names directly under `.ae` are not listable via crt.sh, and `com.lb` and `com.jo` used CN only. CT frames include only domains with publicly logged certificates. DNS failures (domains with certificates but no website) count as unreachable.
- **Support, not use.** We measure whether a server *can* negotiate ML-KEM, not how many connections do. Modern browsers offer it by default.
- **Provider attribution by ASN.** A site on Amazon or Google networks may terminate TLS itself (e.g. on a VM), so "large provider" means hosting network, not necessarily provider-managed TLS.
- **Single snapshot.** Wave 1 is one day. [W2]

## 8 Conclusion
Just over half of Arab websites can already protect new connections against harvest-now-decrypt-later attacks, but mostly because large CDNs turned it on. Self-hosted infrastructure, and government above all, lags far behind, and the first obstacle is TLS 1.3 rather than post-quantum cryptography itself. Wave 2 will add email, in-country vantage points and change over time.

## Availability
Scanner: `pip install kemprobe` (Apache-2.0). Pipeline: `studies/arab-pqc-2026/` (`collect_ct.py`, `measure.py`, `analyze.py`). Aggregates: `results_w1.json`. Per-domain data is not published.

## References
- K. Loizou, E. Ghadafi. *Measuring Post-Quantum TLS Deployment Across UK Internet Sectors.* arXiv:2608.02147, 2026.
- N. Wickramasinghe, F. Li, S. Jha, A. Shaghaghi. *Mind the Gap: Policy vs Reality in Post-Quantum TLS Deployment.* ACM IMC 2026; arXiv:2607.29005.
- V. M. Dubey, G. Varshney. *Measurement Study of Post-Quantum Readiness of Internet: 2026.* arXiv:2606.16473, 2026.
- D. Warburton, K. Stewart, C. Abbott. *2026 State of PQC on the Web.* F5 Labs, 22 Sep 2026.
- M. A. Haque, S. Vinberg, B. Edwards, J. Cruz. *Empirical Study of Post-Quantum Cryptography Adoption Status in SSH Infrastructure.* arXiv:2611.09703, 2026.
- NIST. *FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard.* August 2024.
- E. Rescorla. *RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3.* IETF, 2018.
- V. Le Pochat et al. *Tranco: A Research-Oriented Top Sites Ranking Hardened Against Manipulation.* NDSS 2019.

---

### Appendix A1: frame collection per zone (wave 1)
See `results_w1.json` → `meta.frame_methods`: domains per zone and the method used (CN+SAN, or CN only), plus failed zones (`com.sa`, `com.eg`).
