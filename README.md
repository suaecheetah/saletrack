# SaleTrack Cloud setup

The app remains usable locally. On each page load, entering the correct four-digit PIN enables shared Cloudflare D1 storage for that page session. A wrong PIN, invalid PIN, or cancel leaves the app in local-storage mode and does not request the saved cloud data. The PIN is required again after a reload. Online data is not copied into localStorage, so local mode retains a separate per-device data set.

## Deploy to Cloudflare Pages

1. Create a D1 database:

   ```powershell
   npx wrangler d1 create saletrack
   ```

2. Copy the returned database ID into `wrangler.toml`, replacing `REPLACE_WITH_D1_DATABASE_ID`.
3. Apply the schema:

   ```powershell
   npx wrangler d1 migrations apply saletrack --remote
   ```

4. Create or select a Pages project named `saletrack`, then set the PIN and a separate, randomly generated session-signing secret:

   ```powershell
   npx wrangler pages secret put ACCESS_PIN --project-name saletrack
   npx wrangler pages secret put SESSION_SECRET --project-name saletrack
   ```

   Enter exactly four digits for `ACCESS_PIN` and a long random value for `SESSION_SECRET`. The cloud session expires after 12 hours. Do not put either secret in the HTML or commit it.

5. Deploy the project root (including `functions/`):

   ```powershell
   npx wrangler pages deploy . --project-name saletrack
   ```

The first successful PIN entry initializes an empty cloud database from that device's current local data. Later authorized devices load the shared cloud data. Incorrect PIN attempts are limited to five per IP per 15-minute window. A four-digit PIN still has limited strength; this is a family convenience gate, not protection for highly sensitive data. If two devices edit from different revisions, the stale device is warned and must reload before saving again; edits are not automatically merged.
