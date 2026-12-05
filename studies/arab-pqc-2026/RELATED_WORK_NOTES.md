# Related work: verified facts only (checked 5 Dec 2026)

Only statements confirmed in the source text itself are listed. Anything marked ⚠ was seen only in a secondary summary, so **do not cite it** without re-checking.

| Source | Population and method | Verified figures | Arab coverage |
|---|---|---|---|
| Loizou & Ghadafi, *Measuring Post-Quantum TLS Deployment Across UK Internet Sectors*, arXiv 2608.02147 (Aug 2026) | 4,665 UK organisations, 10 sectors; HTTPS 443 and SMTP STARTTLS on the highest-priority MX; groups X25519MLKEM768, SecP256r1MLKEM768, MLKEM1024, SecP384r1MLKEM1024; one snapshot, 30 Jun 2026; Wilson CIs | HTTPS 44.0% [42.5–45.5] (1,788/4,063); SMTP 6.4% [5.6–7.2] (246/3,858); Cloudflare 95.05% of PQ HTTPS endpoints; Google 242/242 PQ SMTP endpoints; no PQ certificates | none (UK only) |
| Wickramasinghe, Li, Jha, Shaghaghi, *Mind the Gap: Policy vs Reality in Post-Quantum TLS Deployment*, arXiv 2607.29005, ACM IMC 2026 | Top 1M domains (DomCop), 11 vantage points, three rounds (Jul 2025, Nov 2025, Mar 2026), >2B handshakes | "nearly 70%" of PQ-TLS deployment attributable to Cloudflare and Fastly. ⚠ 336,919 domains and 31.26%→49.22% are unconfirmed | a vantage point in Dubai; no Arab country-level results |
| Dubey & Varshney, *Measurement Study of Post-Quantum Readiness of Internet: 2026*, arXiv 2606.16473 | 32,011 domains (31,884 Tranco + 127 Indian banks); OpenSSL/cURL/Chrome | 49.3% hybrid PQ key exchange; 0% PQ certificates; 15.70% still TLS 1.2. ⚠ RSA 56.9% / ECDSA 43.1% unconfirmed | none found |
| Warburton, Stewart, Abbott, *2026 State of PQC on the Web*, F5 Labs (22 Sep 2026) | Top 1M; country and sector only for the top 100k, by company HQ (not TLD) | 54% of top 1M; 22% excluding Cloudflare-hosted; government 35.4%, telecom 35.2%, oil & gas 34.5%, utilities 39.4% | **no Arab country in the report** (full text re-read end to end, 3 verbatim ranges, Dec 2026) |
| Haque, Vinberg, Edwards, Cruz (Bitsight), *Empirical Assessment of PQC Adoption Status in TLS*, arXiv 2611.09707 (6 Nov 2026) | 70,000 IPv4 origin servers (10,000 per service: HTTPS, LDAPS, SMTPS, IMAP-SSL, POP3-SSL, TELNETS, RDP), OpenSSL 3.5 from GCP; scan date not stated | PQC share of TLS 1.3 connections: HTTPS 9.11% (816/8,960), LDAPS 7.39%, IMAP-SSL 0.64%, SMTPS 0.45%, RDP 0.01%; only X25519MLKEM768 seen. ⚠ its Cloudflare figure ("83.6%") does not match its own counts (9,297/11,979 = 77.6%) | none |
| Haque, Vinberg, Edwards, Cruz (Bitsight), *Empirical Study of PQC Adoption Status in SSH Infrastructure*, arXiv 2611.09703 | SSH port 22, 1,523,998 hosts, one scan day (16 Feb 2026) | 45.2% of hosts support PQ KEX; sntrup761x25519 dominant | "parts of Northern Africa/Middle East (e.g., Morocco, Egypt, Saudi Arabia)" in a 30–50% range, approximate, from a map |
| Schaumann, blog posts on PQC on websites and in SMTP STARTTLS (2026) | cited by Loizou & Ghadafi | not yet read | – |

**Gap this study fills:** no source checked measures Arab **ccTLDs**, Arab **government** domains or Arab **email**. F5's country figures use company HQ, and the SSH study is SSH only. Claim it as "to our knowledge", and re-run the literature search before submission.

**Not related work:** arXiv 2609.07849 (Han, *Nothing Breaks…*) is about PQC downgrade in configurations, not adoption. Cite it only in a discussion of downgrade risk, if at all.

## Press figures for UAE / Saudi Arabia
"UAE websites score 56.7% and Saudi Arabia 53.66%" appears in **tbreak.com** (A. J. Ali, *Post-quantum cryptography lags in oil, gas, and telecoms*, 9 Nov 2026). The article cites F5 for its sector and global figures, which match F5 verbatim, but the Gulf sentence has **no attribution**, and the figures are **not in F5's report**. Mention them only as unattributed press figures, if at all, and never as F5 data.
