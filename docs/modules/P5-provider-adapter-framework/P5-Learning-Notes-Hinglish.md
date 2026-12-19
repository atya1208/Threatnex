# P5 — Provider-Adapter Framework (Hinglish Learning Notes)

## Yeh Kya Hai?
P5 ne THREATNEX ke saare external threat-intel connectors ko ek **standard, safe, pluggable adapter contract** (`BaseProviderAdapter`) me daal diya hai — taaki future me koi bhi naya provider (VirusTotal, abuse.ch, NVD, Shodan) add karne par core code rewrite na karna pade.

## Key Security & Cost Decisions (₹0 Budget)
- **Zero raw API keys in DB/UI:** Database me sirf env var ka **naam** store hota hai (jaise `ABUSECH_AUTH_KEY`), kabhi actual secret nahi! UI me koi password box nahi hai — sirf `Configured` ya `Missing` status pill dikhta hai.
- **Verified 2026 Zero-Key Adapters Enabled:**
  - `first_epss` (30-day exploitation probability)
  - `cisa_kev` (CC0 1.0 Public Domain Known Exploited Vulnerabilities)
  - Plus existing 5 M22 passive lookups (`dns_doh`, `reverse_dns`, `rdap`, `asn_geo_cymru`, `tls_ct_crtsh`)
- **Disabled by Default:** `abusech_threatfox`, `urlhaus`, `malwarebazaar` (free Auth-Key required), `nist_nvd_v2`, `abusech_feodo_tracker` (upstream currently empty datasets report karta hai), aur commercial stubs (`virustotal`, `abuseipdb`, `shodan`, `censys`, `alienvault_otx`).
- **Confidential IOC Privacy Gate:** Agar IOC `TLP:RED` ya `TLP:AMBER+STRICT` hai toh external lookup automatically `409 PRIVACY_CONFIRMATION_REQUIRED` deke ruk jaata hai jab tak analyst modal me explicitly confirm na kare!
- **Quota & Health:** Daily usage count aur honest health state (`healthy`, `degraded`, `rate_limited`, `unavailable`, `disabled`) track hote hain; missing/timeout data ko kabhi benign nahi maana jaata.
