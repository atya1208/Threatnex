# THREATNEX M05 — Learning Notes (Beginner-Friendly Hinglish)

- **App Shell kya hota hai?** Har screen ke upar ek consistent frame — left side me **Sidebar** (mobile par slide-over **Drawer**), upar **Top Bar** (page title, user role, theme toggle, logout), aur beech me active module content!
- **Hash Routing (`#/status`, `#/users`, `#/audit`):** Bina extra heavy library ke browser back/forward aur refresh cleanly kaam karta hai.
- **Protected Routes:** `Users & Roles` aur `Audit Log` bina login ke locked rehte hain (`Authentication Required` → `Go to Sign In`).
- **Zero Token in `localStorage`:** `localStorage` me sirf `threatnex-theme` (`dark`/`light`) save hota hai — koi session token, CSRF token, ya password kabhi nahi!
