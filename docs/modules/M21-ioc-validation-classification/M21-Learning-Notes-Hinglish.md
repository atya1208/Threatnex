# THREATNEX — M21 IOC Validation & Classification Learning Notes (Hinglish)

## M21 Kya Karta Hai?
**M21 (IOC Validation & Classification)** sirf syntax check nahi karta — ye har IOC ko **100% offline** analyze karke uska:
- **Subtype** batata hai (`private_rfc1918`, `cgnat`, `documentation_ip`, `idn_punycode`, `dynamic_dns`, `url_with_ip_host`, `free_webmail`, `md5_hash`, etc.)
- **Network Scope & Routability** batata hai (`public`, `private`, `loopback`, `link_local`, `reserved`, `not_applicable`, `unknown`)
- **Heuristic Warnings** deta hai (jaise `non_routable_ip`, `high_entropy_label`, `plaintext_http_url`, `weak_hash_md5`, `empty_file_hash`, `free_webmail_provider`)

> **Important:** Warnings sirf technical observations hain — ye kisi IOC ke malicious ya benign hone ka final proof nahi hain. Live DNS/RDAP/WHOIS enrichment **M22** me aayega.

## 1. Python `ipaddress` Gotcha (Fixed Upfront!)
Python me `ipaddress.IPv4Address("192.0.2.1").is_private` **`True`** return karta hai!
Isliye `engine.py` me humne **documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`)**, **CGNAT (`100.64.0.0/10`)**, **loopback**, **link-local**, aur **multicast** ko `is_private` se **pehle** check kiya hai.

## 2. Domain Entropy & Punycode Heuristics
- `xn--` labels ko `idn_punycode` flag milta hai (homoglyph check ke liye).
- `duckdns.org`, `ddns.net`, `ngrok.io`, `trycloudflare.com` jaise suffixes ko `dynamic_dns_suffix` warning milti hai.
- Left-most label ka length `>= 12` aur Shannon entropy `>= 3.8` ho to `high_entropy_label` warning milti hai (DGA / random subdomains spot karne ke liye).

## 3. Auto-Classification + Interactive Workbench
- Har naya M19 IOC aur M20 bulk-imported IOC automatically classify hota hai.
- `#/ioc-classification` pe **1–100 indicators** paste karke dry-run inspect kar sakte ho (**zero DB writes**).
- `viewer` sirf summary & dry-run inspect dekh sakta hai (`Reclassify Stored IOCs` hidden & backend `403`).
- UI me saare defanged IOCs strictly **non-clickable `<code>` text** me render hote hain.
