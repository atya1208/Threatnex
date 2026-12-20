# THREATNEX M03 — Learning Notes (Beginner-Friendly Hinglish)

Yeh guide M03 (Authentication) ke core concepts ko simple Hinglish me samjhati hai taaki aap samajh sakein ki login, sessions, CSRF aur lockout kaise milkar account protect karte hain.

---

## 1. Password Hash (`password_hash`) Aur Argon2id
- `users` table me koi plaintext `password` column nahi hai — sirf **`password_hash`** (`Argon2id`, `64 MiB`).
- Agar user exist nahi karta tab bhi backend dummy Argon2id verify chalata hai, taaki response timing se koi attacker guess na kar sake ki email registered hai ya nahi.

## 2. HttpOnly Cookie + SHA-256 Session (`user_sessions`)
- Login hone par random opaque session token **`HttpOnly`** cookie (`threatnex_session`) me jaata hai — JavaScript (`document.cookie`) use padh nahi sakta (XSS se bachav!).
- Database me raw token **kabhi** save nahi hota — sirf uska **SHA-256 hash** (`token_hash`) save hota hai. Agar kabhi DB leak ho jaye to attacker active cookies hijack nahi kar sakta.

## 3. CSRF Token (`X-CSRF-Token`)
- Browser automatically cookies bhejta hai — iska fayda utha kar malicious site user se unwanted `POST /logout` (ya future mutations) karwa sakti hai (**CSRF**).
- Isliye state-changing route `POST /logout` ko **`X-CSRF-Token`** header chahiye jo server ke `csrf_token_hash` se constant-time match hota hai. Missing ya galat token → **`403 Forbidden`**.

## 4. Rate Limit (`429`) Aur Account Lockout (`423`)
- **Rate limit:** Ek hi IP se `/login` par 1 minute me `10` se zyada requests aayein → **`429 Too Many Requests`**.
- **Account lockout:** Ek hi account par lagatar `5` galat passwords → `15 minute` lockout (**`423 ACCOUNT_LOCKED`**) — chahe beech me sahi password hi kyun na daala jaye!

## 5. One-Time Bootstrap (`workspace_state`)
- First time fresh app open karne par admin account banane ke liye singleton row (`id = 1`) use hoti hai (`FOR UPDATE` lock ke saath). Ek baar setup complete hone par doosri `/bootstrap` request hamesha **`409 Conflict`** deti hai.
