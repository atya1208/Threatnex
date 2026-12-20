# M19 Addendum — Local File Hash Calculator (`GAP-06`, Hinglish Notes)

## Yeh feature kya karta hai aur kyun zaroori hai?
CTI analyst ko kai baar suspicious file (`.exe`, `.pdf`, script) ka **SHA-256** ya **SHA-1** hash IOC list mein daalna padta hai. Pehle analyst ko terminal mein `sha256sum` chalakar hash manually copy-paste karna padta tha.

Ab **M19 — IOC Manager** ke andar ek **Zero-Upload Local File Hash Calculator** add kiya gaya hai:
- File browser ki memory mein hi **Web Crypto API (`crypto.subtle.digest`)** se hash hoti hai.
- **Zero bytes** server par upload hote hain — malware sample kabhi backend ko nahi jaata.
- Ek click mein **"Use SHA256 in IOC Form"** ya **"Use SHA1 in IOC Form"** dabate hi Create-IOC form auto-fill ho jaata hai.

## Files Created / Modified
- **Created:** `frontend/src/features/iocs/LocalFileHasherCard.tsx`
- **Modified:** `frontend/src/features/iocs/IocManagerView.tsx`
- **Created:** `frontend/tests/LocalFileHasherCard.test.tsx` (`3` unit tests)
- **Database / API changes:** **None** (`head` stays `20261219_0033`, `58` tables). Zero backend upload endpoint.

## Safety Guards & Limitations
- **50 MiB cap:** Browser tab crash hone se bachane ke liye badi files reject hoti hain.
- **Secure context:** Web Crypto API sirf `https://` ya `localhost` par chalta hai (clear error message dikhta hai agar unavailable ho).
- **Algorithms:** Native Web Crypto `SHA-256` aur `SHA-1` (zero external crypto npm packages; MD5 native Web Crypto mein supported nahi hai).
