FLAXXI CLOUD project
Files:
- index.html: public FLAXXI information, price list, contacts
- admin.html: admin login, reseller account creation/blocking, admin key generation, contacts
- reseller.html: reseller login and own key generation/history
- app.js/style.css: shared frontend
- src/index.js: Cloudflare Worker API
- schema.sql: D1 schema and starter plans

IMPORTANT DEPLOY STEPS
1) Backup your current Worker code and D1 database before changing anything.
2) Run schema.sql against the existing D1 database only after checking existing table columns. Existing tables are not altered by CREATE TABLE IF NOT EXISTS. If your current tables have different columns, migrate them carefully; do not drop production tables.
3) Deploy src/index.js to the existing Worker with wrangler.jsonc and D1 binding DB.
4) Set Worker secrets: BOOTSTRAP_SECRET (long random value), ADMIN_USERNAME and ADMIN_PASSWORD. Bootstrap endpoint creates the first admin only when no admin exists. Call POST /api/auth/bootstrap-admin once with header x-bootstrap-secret: <secret>, then remove bootstrap secrets.
5) Render Static Site: connect same GitHub repo, branch main, Build Command blank, Publish Directory ".". Frontend uses the Worker URL in app.js.
6) Test admin/reseller logins. Do not publish secrets or tokens in HTML, GitHub, or chat.

This bundle is a coherent starter implementation. Because the D1 database already exists, verify its current schema before applying the SQL or replacing the Worker. Do not run destructive DROP commands.
