# Borrowed Readiness: Post-Quantum Key Exchange Across Six Arab Country-Code Domains

**Mhammad Ali Dirany**
Draft v0.2 (wave 1 of 2): 5 December 2026. Not yet peer-reviewed.

> **Status of this draft.** All numbers come from wave 1 (measured 5 Dec 2026). Sections marked **[W2]** will be completed after wave 2 (≈ 4 weeks later), which adds the repeat measurement, SMTP STARTTLS probes from a clean-reputation network, and in-country vantage points to quantify geo-blocking. Re-run the literature search before submission.
>
> **Changes from v0.1.** The sampling frame is now complete. Every zone is collected over certificate CN and SAN at a fixed, replica-safe snapshot date (§4.1). The frame grew from 9,711 to 33,500 domains, which moved two country estimates (Saudi Arabia 70.0% → 58.3%, Egypt 30.1% → 41.5%). Samples now use independent random streams, and the long-tail baseline is doubled to 3,000 sites. The government findings did not change materially.

---

## Abstract
Post-quantum key exchange protects today's encrypted traffic against "harvest-now, decrypt-later" attacks. Its deployment has been measured for globally popular websites and for one country (the UK), but not for the Arab region. We measure support for the NIST ML-KEM hybrid groups on the web domains of six Arab countries: Lebanon, Jordan, the UAE, Saudi Arabia, Qatar and Egypt.

The sampling frame is 33,500 registered domains under the countries' second-level zones that held valid certificates in Certificate Transparency logs on 15 October 2026. It is complemented by the ccTLD domains in the Tranco top 1M and two global baselines: 3,000 rank-matched long-tail sites and the top 1,000. Using a TLS 1.3 HelloRetryRequest probe validated with no false positives, we find that **49.8% [48.8–50.7]** of 10,614 reachable Arab sites support ML-KEM, against **65.7% [63.8–67.5]** for comparable global long-tail sites.

This readiness is largely *borrowed*. **66.3%** of supporting Arab sites sit on six large CDN and cloud networks, 48.7% on Cloudflare alone, while self-hosted sites reach **27.7% [26.6–28.8]**. Government is the starkest case. Across 1,171 reachable government sites, those on large providers support ML-KEM at 68.6%, but self-hosted ones at **8.5% [6.8–10.7]**, and about half of the self-hosted ones do not offer TLS 1.3, the prerequisite for ML-KEM. Weighted country estimates range from 40.7% (UAE) to 58.3% (Saudi Arabia). Government email is mostly self-hosted: 40–96% of government primary MX hosts are on none of the large networks. That motivates the SMTP measurement in wave 2.

We release the scanner (kemprobe, Apache-2.0) and the full pipeline, and publish only aggregates.

## 1 Introduction
A sufficiently large quantum computer would break the elliptic-curve and RSA key exchanges that protect almost all TLS traffic today. Because ciphertext can be recorded now and decrypted later, confidentiality is already at risk for data that must stay secret for years. Examples include government correspondence, health and banking records, and telecom signalling. NIST standardised ML-KEM (FIPS 203) in August 2024, and browsers and large CDNs now negotiate the hybrid group X25519MLKEM768 by default.

Measurement studies show that this progress is concentrated. In the global top 1M, "nearly 70%" of post-quantum TLS deployment is attributable to two platforms [Wickramasinghe et al. 2026]. F5 Labs reports that adoption falls from 54% to 22% once Cloudflare-hosted domains are excluded [F5 2026]. The only national study we found covers UK organisations: 44.0% of HTTPS services but only 6.4% of SMTP services supported a post-quantum group [Loizou & Ghadafi 2026]. To our knowledge, no study measures Arab country-code domains, Arab government domains or Arab email. Existing country breakdowns either assign countries by company headquarters among the global top 100k [F5 2026], or cover SSH only [Haque et al. 2026].

**Contributions.**
1. The first (to our knowledge) multi-country measurement of post-quantum key exchange on Arab country-code domains: a complete 33,500-domain CT frame, 16,461 domains measured across six countries and two global baselines, Wilson confidence intervals and stratified country estimates.
2. A provider attribution showing that most Arab readiness is *borrowed* from large CDNs and clouds, and a quantification of the far lower readiness of self-hosted, and especially government, infrastructure.
3. A fair-comparison design. A rank-matched global long-tail baseline shows that comparing national domains with the global top 1,000 *understates* the gap.
4. A practical finding for CT-based measurement. crt.sh's public replicas lag by weeks and disagree with each other, so "currently valid" frames are not reproducible. We give a replica-safe frame definition.
5. An open, reproducible pipeline and scanner whose definitions match the UK study, so results are directly comparable.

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
### 4.1 Sampling frame
**Source.** For each country we queried crt.sh's public PostgreSQL database, one second-level zone at a time (gov, edu/ac, com/co, org, net and country-specific zones; 46 zones in all). We reduced every subject CN and SAN DNS name to its registered domain using the Public Suffix List.

**A replica-safe snapshot.** crt.sh's guest endpoint is served by read replicas. On 5 December 2026 we observed replication lags of **44.5 and 45.9 days** on different connections. Identical "currently valid" queries therefore returned different results (for example 135 vs 133 domains for `gov.lb`), and such a frame silently drops domains whose renewals the replica has not yet seen. We instead define the frame at a fixed snapshot date older than any observed lag. It contains registered domains with a CT-logged certificate **issued before and still valid on 15 October 2026**. With a 20 October snapshot, the two replicas agreed exactly on `gov.lb` (190 domains) but differed by one domain on `edu.jo` (292 vs 291), most likely a certificate logged days after issuance. We therefore moved the snapshot five days earlier. During the final collection only the less-lagged replica answered, so cross-replica agreement at 15 October is expected but not directly verified. The observed lag is recorded with the frame.

**Completeness.** crt.sh's certificate table is range-partitioned on `notAfter`. Filtering on that exact expression prunes expired partitions, so every zone, including `com.sa` (16,923 domains) and `com.eg` (3,244), was collected over CN *and* SAN in one query, well within the server's 30 s limit. The resulting frame has **33,500 domains**: Saudi Arabia 23,441, Egypt 4,186, Lebanon 1,893, Qatar 1,676, Jordan 1,325 and UAE 979. One gap remains: names registered directly under a ccTLD (most of `.ae`) are not under a second-level zone, so the popular group below covers them.

**Strata.** Within each country: *government* (`gov.*`, census), *education* (`edu.*`/`ac.*`, census) and *other* (all remaining zones, census up to 1,500 domains, otherwise a simple random sample of 1,500). Only Saudi Arabia (21,934) and Egypt (3,451) were sampled. Every sample uses its own named random stream (seed 20261205), so no sample shifts when another frame changes.

**Popular.** Every domain of the six ccTLDs in the Tranco top 1M (list 94LV2, 3 Dec 2026): 2,110 domains.

**Baselines.** (i) *Long-tail*: a random sample of 3,000 non-Arab domains from Tranco ranks 100,001–1,000,000, a popularity range comparable to national sites. (ii) *Top 1k*: Tranco ranks 1–1,000, the comparison most press coverage uses.

In total, 16,461 domains were measured: 12,461 Arab and 4,000 baseline.

### 4.2 Measurements
For each domain we connect to port 443 on the apex, falling back to `www.`. We perform one ordinary TLS handshake (negotiated version, certificate chain), then one HelloRetryRequest probe each for X25519MLKEM768, SecP256r1MLKEM768, MLKEM1024 and SecP384r1MLKEM1024, plus the legacy X25519Kyber768Draft00 for context. A site *supports ML-KEM* if it selects any of the four standard groups.

We resolve the highest-priority MX (ties broken alphabetically). Every web and mail IP is mapped to its origin AS (Team Cymru bulk whois) and grouped into providers: Cloudflare, Akamai (incl. Linode), Fastly, Amazon, Google, Microsoft, or other. *Self-hosted* below means "not on one of these six networks". That includes national ISPs, local data centres and smaller hosts.

All measurements were taken from one vantage point in Lebanon on 5 December 2026 (13:00–20:45 UTC).

**SMTP [W2].** We built and tested an SMTP STARTTLS probe (EHLO → STARTTLS → the same HelloRetryRequest probes, no MAIL FROM). From our residential vantage point, mail servers rejected the connection at the greeting (554, sender reputation) for 3 of 6 pilot domains. Measuring from there would bias results, and mass port-25 probing from a residential address risks blocklisting it. Wave 2 will run SMTP from a clean-reputation network.

### 4.3 Statistics
Proportions carry 95% Wilson score intervals. Our implementation reproduces the UK study's published intervals exactly (1,788/4,063 → 44.0% [42.5–45.5]; 246/3,858 → 6.4% [5.6–7.2]). Country estimates combine strata weighted by frame size (estimated reachable population), with binomial variance per stratum. Cells with fewer than 10 reachable endpoints are suppressed.

### 4.4 Validation
We re-probed 60 randomly chosen *self-hosted* ML-KEM-positive Arab sites (where false positives would hide) with a nonexistent group codepoint (0x7A7A): **0/60** accepted it, and **60/60** re-confirmed ML-KEM. Of 40 random TLS 1.3 sites classified negative, **0/40** showed ML-KEM on re-probe, and 39/40 answered a classical-group probe, confirming the probe was working. A pilot on 1,103 Lebanese sites (4 Dec 2026) gave the same results (0/40 false positives, 40/40 re-confirmed).

### 4.5 Ethics
Each site received one standard TLS handshake and five ClientHellos, the same first message any browser sends, with no HTTP requests or logins. Only aggregates are published, cells under 10 are suppressed and no organisation is named. A missing post-quantum group is not an exploitable vulnerability today, and the aim is to inform migration, not to shame anyone. Site owners can check their own domains with the open-source scanner.

## 5 Results (wave 1, 5 Dec 2026)
### 5.1 Overall and by country
Across 10,614 reachable Arab sites, **49.8% [48.8–50.7]** support ML-KEM. All of them select X25519MLKEM768.

| Country | Frame (gov / edu / other) | Web ML-KEM, weighted | Popular (Tranco) sites |
|---|---|---|---|
| Saudi Arabia | 385 / 1,122 / 21,934 | 58.3% [55.8–60.7] | 53.0% [48.5–57.5] (n=466) |
| Lebanon | 190 / 248 / 1,455 | 50.1% [47.8–52.5] | 42.0% [31.1–53.8] (n=69) |
| Qatar | 148 / 43 / 1,485 | 50.1% [47.6–52.7] | 53.7% [44.9–62.4] (n=121) |
| Jordan | 233 / 293 / 799 | 44.7% [41.8–47.6] | 39.5% [31.4–48.3] (n=124) |
| Egypt | 351 / 384 / 3,451 | 41.5% [39.2–43.8] | 38.4% [33.0–44.0] (n=297) |
| UAE | 560 / 138 / 281 † | 40.7% [37.1–44.2] | 63.3% [59.7–66.8] (n=687) |

† The UAE frame excludes names registered directly under `.ae`, so its estimate mostly reflects government and academic domains. For the UAE, the popular group is the better guide.

### 5.2 Fair comparison
| Group | Reachable | ML-KEM | Sites on large providers | Self-hosted ML-KEM |
|---|---|---|---|---|
| Global long-tail (Tranco 100k–1M) | 2,605 | **65.7%** [63.8–67.5] | 60.2% | 29.6% [26.9–32.5] |
| Global top 1,000 | 773 | 63.0% [59.5–66.3] | 67.9% | 29.8% [24.5–35.8] |
| Arab, all strata | 10,614 | **49.8%** [48.8–50.7] | **39.5%** [38.6–40.4] | 27.7% [26.6–28.8] |

Comparing national domains with the global top 1,000 understates the gap. Rank-matched long-tail sites are further ahead. Self-hosted sites, however, are much alike everywhere (28–30%). The difference comes almost entirely from *how many* sites use large providers: 39.5% of Arab sites vs 60.2% of comparable global sites.

### 5.3 Borrowed readiness
Of the Arab sites that support ML-KEM, **66.3% [65.0–67.6]** are on the six large networks: Cloudflare 48.7%, Amazon 8.2%, Google 4.7%, Microsoft 2.0%, Akamai 1.7% and Fastly 1.0%. On Cloudflare, 99.0% of 2,598 sites support ML-KEM. Of the 25 that do not, 20 negotiate only TLS 1.2, which shows that a CDN's defaults can be overridden by site settings. Among self-hosted sites, support is 27.7%, or 33.9% [32.6–35.1] for those that do offer TLS 1.3.

### 5.4 Government
| Country | Gov reachable | Gov ML-KEM | ...on large providers | ...self-hosted | Gov TLS 1.3 |
|---|---|---|---|---|---|
| Lebanon | 176 / 190 | 51.7% [44.4–59.0] | 95.8% (n=71) | 21.9% (n=105) | 90.3% |
| UAE | 340 / 560 | 30.9% [26.2–36.0] | 67.7% (n=130) | 8.1% (n=210) | 59.7% |
| Qatar | 88 / 148 | 27.3% [19.1–37.4] | 31.6% (n=57) | 19.4% (n=31) | 54.5% |
| Saudi Arabia | 165 / 385 | 23.6% [17.8–30.7] | 80.0% (n=40) | 5.6% (n=125) | 54.5% |
| Egypt | 275 / 351 | 14.9% [11.2–19.6] | 62.5% (n=48) | 4.8% (n=227) | 46.2% |
| Jordan | 127 / 233 | 14.2% [9.2–21.3] | 76.5% (n=17) | 4.5% (n=110) | 85.0% |
| **Pooled** | **1,171** | **27.2% [24.7–29.8]** | **68.6%** (n=363) | **8.5% [6.8–10.7]** (n=808) | 62.8% |

Government domains lag every other stratum. Where they are self-hosted, which covers 69% of reachable government sites, about 1 in 12 supports ML-KEM. Of those self-hosted sites, 48.1% do not offer TLS 1.3 at all, so they cannot support ML-KEM until their TLS stack is upgraded. Lebanon is the exception: its government sites rely heavily on a CDN.

### 5.5 Email landscape
Wave 1 records each domain's primary MX and its network. Government mail is mostly self-hosted. The share of government primary MX hosts on none of the six large networks is 95.8% in Jordan, 88.5% in Egypt, 83.7% in Saudi Arabia, 76.0% in Lebanon, 57.5% in the UAE and 40.4% in Qatar. Academic mail is most often hosted by Microsoft (33–57%). In the UK study, every SMTP endpoint that supported post-quantum key exchange was Google's, so self-hosted Arab government mail is the population most likely to lack it. **[W2] SMTP STARTTLS support and ML-KEM rates.**

### 5.6 Certificates
Of 10,614 reachable Arab sites, 61.6% present RSA and 38.0% ECDSA leaf certificates. None is post-quantum, as expected while public CAs do not issue ML-DSA certificates.

### 5.7 Change over time **[W2]**
Repeat of the identical pipeline about 4 weeks later; paired per-domain transitions.

## 6 Discussion
**Readiness is mostly a by-product of where a site is hosted.** Self-hosted sites look alike in the Arab region and globally (28–30%). The Arab gap comes from fewer sites sitting on large CDNs and clouds, which enable ML-KEM by default. That is good news for coverage, but fragile. It depends on a few foreign platforms, and site settings such as a TLS 1.2 maximum switch it off.

**The government gap is a TLS-stack problem first.** Self-hosted government sites lag not because ML-KEM is exotic, but because about half still lack TLS 1.3. Upgrading web servers to current OpenSSL (3.5+), BoringSSL or AWS-LC builds would close much of the gap, and national CERTs and regulators could track it with the same open tooling.

**Email is likely the bigger risk.** Government mail is mostly self-hosted, and in the only national study, post-quantum SMTP came almost entirely from Google. Wave 2 will measure this directly.

**CT frames need a snapshot date.** Researchers using crt.sh's public replicas should define frames at a date older than the replica lag, and record that lag. Otherwise frames are neither complete nor reproducible.

## 7 Limitations
- **Vantage point and geo-blocking.** We measured from Lebanon. Many government sites timed out (Saudi Arabia 114 of 385, Jordan 78/233, UAE 76/560, Egypt 45/351), which suggests geo-blocking of foreign clients. These sites are missing, not negative. Wave 2 adds in-country cloud vantage points. [W2] Other unreachable sites have no web presence at all (DNS failures, e.g. domains used only for mail).
- **Frame.** The frame is a CT snapshot (15 Oct 2026) measured 7 weeks later. Domains without publicly logged certificates are absent, and names registered directly under `.ae` are not covered.
- **Support, not use.** We measure whether a server *can* negotiate ML-KEM, not how many connections do. Modern browsers offer it by default.
- **Provider attribution by ASN.** A site on Amazon or Google networks may terminate TLS itself (e.g. on a VM), so "large provider" means hosting network, not necessarily provider-managed TLS.
- **Single snapshot.** Wave 1 is one day. [W2]

## 8 Conclusion
About half of Arab websites can already protect new connections against harvest-now-decrypt-later attacks, but mostly because large CDNs turned it on. Self-hosted infrastructure, and government above all, lags far behind, and the first obstacle is TLS 1.3 rather than post-quantum cryptography itself. Wave 2 will add email, in-country vantage points and change over time.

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

### Appendix A1: frame per zone (snapshot 15 Oct 2026)
`results_w1.json` → `meta.frame_methods` gives the domain count and method per zone (all 46 zones CN+SAN, single query) and `meta.frame_definition` gives the snapshot date and observed replica lag.
