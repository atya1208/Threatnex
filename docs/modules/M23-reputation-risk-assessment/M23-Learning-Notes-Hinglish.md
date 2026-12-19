# THREATNEX — M23 Learning Notes (Hinglish)

## M23 kya karta hai?
- **M23 (Reputation & Risk Assessment)** ek **100% offline, explainable** risk engine hai jo existing internal data ko combine karke batata hai ki ek IOC kitna risky hai — **bina kisi black-box score ya paid API ke**.
- Engine 4 jagah se evidence leta hai:
  1. **M19/M21:** Repeated sightings (`>= 3`), M21 warnings (`dynamic_dns`, `high_entropy_label`, `idn_punycode`), ya analyst ka explicit `benign`/`false_positive` confirmation.
  2. **M12/M13/M16:** Kya yeh IOC hamare ingested intelligence items ya CERT-In advisories me mila hai?
  3. **M22 Enrichment:** Jaise `<30 days` purana freshly registered RDAP domain (`+22` suspicious signal). Unavailable/timeout/unsupported records `missing_evidence_count` badhate hain — unhe safe nahi maana jata!
  4. **Recorded Reputation Verdicts:** Analyst ya manual blocklist notes se store kiye gaye `malicious` / `suspicious` / `benign` verdicts (confidence aur freshness weight ke sath).

## Golden Rules (Data Integrity)
- **Unknown != Benign:** Agar kisi IOC ke paas koi directional evidence nahi hai (sirf `timeout`/`unavailable` ya blank data), to score **`NULL`** aur band **`unknown`** (`insufficient` completeness, `confidence <= 25`) aata hai.
- **Confidence != 100% Certainty:** Automated confidence hard-capped hai **`<= 90%`** par.
- Har signal table me dikhaya jata hai (`label`, `direction`, `weight`, `source`, `evidence`, `epistemic_label`) taaki analyst verify kar sake score kaise bana.

## Next Module
- Threat Actor, Malware, aur Campaign profiles **M24–M26** me banenge.
