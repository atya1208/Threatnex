# THREATNEX — M22 Learning Notes (Hinglish)

## M22 kya karta hai?
- **M21** ne bina internet ke offline validation aur scope classification (`public_ipv4`, `private_rfc1918`, `high_entropy_label`) kiya tha.
- **M22 (IOC Enrichment Engine)** ab free, **₹0 / zero-API-key** passive sources se extra context lata hai:
  1. **`dns_doh` (`dns.google`)** — Domain, URL host, ya Email domain ke `A`, `AAAA`, `MX`, `NS`, `TXT` records.
  2. **`reverse_dns` (`dns.google`)** — Public IP ka PTR hostname lookup.
  3. **`rdap` (`rdap.org`)** — Registrar/organization, CIDR range, country, registration & expiry dates.
  4. **`asn_geo_cymru`** — Team Cymru BGP/ASN lookup (sirf country/RIR level — city-level GeoIP nahi milta!).
  5. **`tls_ct_crtsh` (`crt.sh`)** — Passive Certificate Transparency logs (issuers, CNs, SANs) — target server/C2 ko direct connect kiye bina!

## OPSEC & Security Rules (bahut important!)
- **Private / non-routable IP (`10.x.x.x`, `192.168.x.x`, `127.0.0.1`)** ya aisa URL jiska host private IP ho — kabhi bahar ke server ko nahi bheja jata (`status = unsupported`, `0` network calls).
- **Hashes (`md5`/`sha1`/`sha256`)** ke liye abhi koi zero-key free provider configured nahi hai — isliye honestly `unsupported` mark hota hai. **"No data" ya "unsupported" ka matlab "safe/benign" kabhi nahi hota!**
- **SSRF Guard:** Sirf allowlisted HTTPS hosts (`dns.google`, `rdap.org`, `crt.sh`), `follow_redirects=False`, max `2` redirect hops, har redirect `Location` par M09 DNS/IP SSRF check (jaise `169.254.169.254` block ho jata hai), `8s` timeout, aur `1 MiB` response cap.
- **24h TTL Cache:** Agar fresh `ok` record pehle se stored hai aur `Force refresh` OFF hai, to duplicate external call nahi hoti (`Cached` badge dikhta hai).

## Unit tests me internet call kyu nahi hua?
- `backend/tests/test_enrichment.py` ne **`httpx.MockTransport`** use kiya — isse fast, deterministic, offline tests milte hain aur `429`, `timeout`, aur SSRF redirects safely verify ho jate hain!

## Next Module
- Explainable risk scoring (`0–100` score + evidence breakdown) **M23 (Reputation & Risk Assessment)** me banega.
