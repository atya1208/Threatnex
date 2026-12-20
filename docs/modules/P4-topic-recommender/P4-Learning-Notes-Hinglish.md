# P4 — Intelligence Topic Recommender (Hinglish Learning Notes)

## Yeh Kya Hai?
P4 ek **deterministic offline Topic Recommender** hai (zero AI API, zero ₹ cost, zero fabricated topics). Yeh tumhare local DB records (CERT-In, Threat Actors, Malware, Campaigns, Vulnerabilities/KEV, IOCs, aur Intelligence Items) ko scan karke batata hai ki analyst ko next kaunsa topic investigate ya report karna chahiye.

## Scoring Kaise Kaam Karta Hai?
Har card ke paas transparent `signal_breakdown` hota hai:
- **Source Reliability (A–F):** Tier A/B (jaise CERT-In/CISA KEV) ko zyada score milta hai, low-reliability noise ko kam.
- **Data Freshness:** Fresh (`<= 7d`) > Aging (`<= 30d`) > Stale.
- **India / Sector / User Interests:** `Settings` me configured `preferred_sectors` aur `preferred_regions` matching topics ko boost dete hain.
- **Evidence Gap:** Unenriched IOCs, unpatched KEVs, ya bina hunt case wale high-severity advisories ko priority milti hai.
- **Honest Confidence Cap:** `confidence` kabhi `90%` se upar nahi jaata aur default `epistemic_label` hamesha `hypothesis` rehta hai.

## Analyst Actions & Integrations
- **Accept / Dismiss / Bookmark:** Team-wide state (`uq_topic_rec_decisions_org_rec`), jo dobara `Generate` karne par bhi safe rehta hai.
- **Start Hunt:** Seedha real `hunt_cases` row bana ke `#/hunting-room` kholta hai.
- **Draft Report:** P2 `templates.py` ke mapped template se real `threat_reports` draft bana ke `#/reports` kholta hai.
- **Empty DB Rule:** Agar local DB me koi real trigger row nahi hai toh **0** cards bante hain — fake demo suggestions kabhi nahi!
