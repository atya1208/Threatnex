# M47 — Learning Notes (Hinglish)

## Simple Concept: Bina Redis/Celery ke Background Jobs!
Aksar projects mein feeds fetch karne ke liye log Redis + Celery + Docker laga dete hain, jo mehenga aur complex ho jata hai. THREATNEX **₹0 budget Modular Monolith** hai, isliye humne simple CLI scheduler banaya hai jo Ubuntu ke built-in `systemd` timer se har ghante chalta hai.

## Key Points
1. **Command kaise chalta hai:**
   - `uv run --locked python -m app.cli.scheduler --task all --dry-run --max-items 25`
   - `--dry-run` matlab sirf check karo kaunse feeds/TAXII/rules due hain — DB mein kuch change nahi aur koi HTTP call nahi.
2. **RLS (Tenant Isolation) safe:**
   - Har organization ke liye pehle `set_tenant_context(db, org_id)` lagta hai aur `finally` mein `clear_tenant_context(db)`.
   - Ek org ya ek feed fail ho jaye toh baaki organizations ka kaam rukta nahi.
3. **Secret Safety:**
   - `systemd` file mein koi password nahi hai — sirf `EnvironmentFile=/etc/threatnex/backend.env` ka pointer hai.
   - Error messages se `user:pass@` aur tokens sanitize ho jaate hain.
4. **₹0 Production Deployment:**
   - `docs/DEPLOYMENT-ZERO-COST.md` mein Neon PostgreSQL ka `NOBYPASSRLS` role (`threatnex_app`), FastAPI free hosting, aur Cloudflare Pages/Netlify PWA deployment ke exact steps hain.
