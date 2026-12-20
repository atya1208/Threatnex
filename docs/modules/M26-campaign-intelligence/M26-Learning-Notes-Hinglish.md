# THREATNEX — M26 Learning Notes (Hinglish)

## M26 kya karta hai?
- **M26 (Campaign Intelligence)** real cyber campaigns (`espionage`, `ransomware`, `supply_chain`, etc.) ko **chronological kill-chain timeline** ke sath track karta hai.
- Ek hi campaign me aap sab kuch connect kar sakte hain:
  - **Threat Actor (`M24`)**, **Malware Family (`M25`)**, **IOC (`M19`)**, **Intel Item (`M12/M16`)**, **CERT-In Advisory (`M13`)**, external reports, aur analyst notes.
- Har event par **kill-chain phase** (`initial_access`, `execution`, `persistence`, `command_and_control`, `exfiltration`, `impact`, etc.) aur optional **`event_at`** timestamp hota hai (dated events pehle ascending order me, undated events last me).

## Safety & Data Integrity
- **Observed window validation:** `last_observed_at >= first_observed_at` DB check constraint aur API dono par enforced hai.
- **No-leak scoping:** Agar shared campaign par org-private IOC, org-private Threat Actor, ya org-private Malware Family link hoti hai, to link automatically `organization_id = caller_org_id` par scope hota hai — chahe `is_shared=true` hi kyu na bheja ho.
- `0` links hone par UI explicit evidence warning banner dikhata hai (`has_campaign_evidence = false`).

## Next Modules
- **M27:** Vulnerability Intelligence | **M28:** MITRE ATT&CK Mapping | **M29:** Threat Graph.
