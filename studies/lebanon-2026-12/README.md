# How quantum-safe is the Lebanese web? (December 2026)

**54% of Lebanese websites already use post-quantum key exchange (ML-KEM). More than half of that comes from Cloudflare's defaults, not from deliberate configuration. Without Cloudflare, Lebanon is at 35%, against 57% for the world's top sites.**

*بالعربية في الأسفل ↓*

## Headline numbers

Measured on 4 December 2026 with [kemprobe](../../README.md).

| Sample | Sites reachable | TLS 1.3 | **ML-KEM (X25519MLKEM768)** | Behind Cloudflare | ML-KEM sites behind Cloudflare | ML-KEM **excluding** Cloudflare |
|---|---|---|---|---|---|---|
| **Lebanon: all `.lb` sites with a valid certificate** | 1,103 / 1,192 | 87.9% | **53.9%** (595) | 30.1% | **55.0%** | **34.8%** |
| Lebanon: popular (`.lb` in the Tranco top 1M) | 69 / 73 | 76.8% | 42.0% (29) | 30.4% | 69.0% | 18.8% |
| Global top 1,000 (Tranco) | 770 / 1,000 | 83.6% | 62.6% (482) | 15.3% | 23.4% | 56.6% |

### Lebanon by sector (aggregates only)

| Zone | Sites reachable | TLS 1.3 | ML-KEM | Behind Cloudflare |
|---|---|---|---|---|
| `gov.lb` (government) | 121 | 91.7% | 49.6% | 32.2% |
| `edu.lb` (education) | 156 | 83.3% | 47.4% | 25.6% |
| `org.lb` (organisations) | 113 | 91.2% | 50.4% | 29.2% |
| `com.lb` (business) | 690 | 88.0% | 57.4% | 31.0% |
| `net.lb` (network) | 18 | 72.2% | 33.3% | 27.8% |

Certificates: 0 sites anywhere used RSA keys shorter than 2,048 bits. In Lebanon, 54% of leaf certificates are RSA and 45% ECDSA, and **every one is quantum-vulnerable**. Post-quantum (ML-DSA) web certificates are not yet issued by public CAs, so this is expected. It is the next migration wave.

## What it means
1. **Key exchange is moving faster than people think.** Half of Lebanese websites already protect new connections against *harvest-now-decrypt-later*, mostly without their owners doing anything.
2. **That progress is borrowed.** 55% of Lebanon's ML-KEM sites get it from Cloudflare, versus 23% globally. Sites that run their own servers or local hosting lag behind: 35% in Lebanon vs 57% globally. Updating server TLS libraries (OpenSSL 3.5+, or a recent nginx/Apache build) closes most of that gap.
3. **The popular Lebanese sites are behind the long tail.** Only 19% of the most-visited `.lb` sites that are not on Cloudflare negotiate ML-KEM. These include the banks, media and services with the most sensitive traffic.
4. **TLS 1.3 is the prerequisite.** About 12% of Lebanese sites still negotiate TLS 1.2 or lower, and ML-KEM cannot run there at all.

## Method
- **Lebanese sample:** every registered domain under `gov.lb`, `edu.lb`, `org.lb`, `net.lb` and `com.lb` that has a currently valid certificate in Certificate Transparency logs ([crt.sh](https://crt.sh) public database, [`collect_domains.py`](collect_domains.py)), plus the 73 `.lb` domains in the [Tranco](https://tranco-list.eu) top 1M (list `94LV2`, 3 Dec 2026). One website per registered domain, so internal hostnames are never scanned. For `com.lb` only certificate common names were used, because the full query timed out, so that zone is slightly under-sampled.
- **Global baseline:** Tranco top 1,000. About 23% are infrastructure or CDN domains that do not serve a website on the apex or `www`, so they count as unreachable.
- **Probe ([`measure.py`](measure.py)):** port 443 on the apex domain, falling back to `www.`. One normal TLS handshake (version + certificate), then one ClientHello each for `X25519MLKEM768` and the legacy `X25519Kyber768Draft00` with an empty key share. A server that supports the group must answer with a HelloRetryRequest naming it ([how this works](../../docs/HOW_IT_WORKS.md)). No HTTP requests, no login, no content fetched.
- **Cloudflare:** the resolved IP is matched against Cloudflare's [published ranges](https://api.cloudflare.com/client/v4/ips).
- **Validation:**
  - 40 random non-Cloudflare ML-KEM sites were re-probed: all 40 re-confirmed ML-KEM, and 0 of 40 "accepted" a made-up group code (`0x7A7A`), so there were no false positives.
  - 20 random TLS 1.3 sites without ML-KEM still showed none on re-probe, and 19 of 20 answered a normal `x25519` probe, so the probe itself was working.

## Ethics
- Only standard, unauthenticated TLS handshakes, the same as any browser's first message. Three short connections per site.
- **Only totals are published.** Per-site results are kept private, and sectors with fewer than 10 reachable sites are not reported. Organisations are not named, because a missing ML-KEM group is not a vulnerability anyone can exploit today. The goal is awareness, not shaming.
- Site owners who want to check their own domain can run `kemprobe yourdomain.lb`.

## Limitations
- `.lb` is not the whole Lebanese web. Many Lebanese organisations use `.com` and are not counted.
- This is a single snapshot from one vantage point (Lebanon). CDNs may behave differently in other regions.
- It measures *support* for ML-KEM, not whether every client actually uses it. Browsers released since 2024 do use it by default.

## Reproduce
```bash
pip install "psycopg[binary]" -e ../..
python collect_domains.py lb_domains.json
curl -L https://tranco-list.eu/download/94LV2/1000000 -o top-1m.csv
python measure.py --lb lb_domains.json --tranco top-1m.csv --raw raw.jsonl --out results.json
```
Aggregates: [`results.json`](results.json).

---

## بالعربية: ما مدى جاهزية المواقع اللبنانية لعصر الحوسبة الكمّية؟ (كانون الأول 2026)

**54% من المواقع اللبنانية تستخدم اليوم تبادل مفاتيح مقاوماً للحوسبة الكمّية (ML-KEM)، لكن أكثر من نصفها يحصل على ذلك تلقائياً عبر Cloudflare، لا نتيجة قرار مقصود. من دون Cloudflare تنخفض النسبة في لبنان إلى 35%، مقابل 57% لدى أكبر المواقع عالمياً.**

- شمل القياس 1,103 مواقع لبنانية (`.lb`) لديها شهادات سارية، والمقارنة مع أكبر 1,000 موقع في العالم.
- القطاع الحكومي (`gov.lb`): ‏49.6%. التعليم (`edu.lb`): ‏47.4%. الشركات (`com.lb`): ‏57.4%.
- المواقع اللبنانية الأكثر زيارة متأخرة: 19% فقط منها خارج Cloudflare تدعم ML-KEM.
- نحو 12% من المواقع ما زالت تعمل على TLS 1.2 أو أقدم، ولا يمكن تفعيل ML-KEM عليها أصلاً.
- جميع الشهادات الرقمية ما زالت تعتمد RSA أو ECDSA، أي أنها معرّضة للحواسيب الكمّية. هذه هي مرحلة الانتقال التالية.

**لماذا يهمّ ذلك الآن؟** يمكن للمهاجم أن يسجّل الاتصالات المشفّرة اليوم ويفكّ تشفيرها لاحقاً عندما تتوفر حواسيب كمّية قادرة ("اجمع الآن، فُكّ لاحقاً"). البيانات المصرفية والصحية والحكومية يجب أن تبقى سرّية لسنوات طويلة.

**المنهجية والأخلاقيات:** اعتمد القياس على مصافحات TLS عادية فقط، من دون أي طلبات HTTP أو تسجيل دخول. ننشر الأرقام الإجمالية فقط، ولا نذكر أسماء أي جهة. يمكن لأي جهة فحص موقعها بنفسها باستخدام `kemprobe`.
