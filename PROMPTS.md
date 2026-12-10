# AI Engineering Log (`PROMPTS.md`)

This log documents real design decisions, edge cases caught, and mistakes corrected while building **TrustVault** with AI assistance.

---

## 1. Conflict Between Post-Insert `UPDATE` and Append-Only Audit Triggers
- **What happened**: The initial draft of the hash-chained audit logger planned to `INSERT` the row to obtain an auto-incrementing `seq`, then run an `UPDATE audit_logs SET entry_hash = ? WHERE seq = ?`.
- **Why that was wrong**: Adding `BEFORE UPDATE` immutability triggers (`prevent_audit_update`) causes any `UPDATE` on `audit_logs` to abort immediately—which would break audit writes completely!
- **What I changed**: Inside a `BEGIN IMMEDIATE` SQLite transaction, `appendAuditEntry()` reads the latest `seq` and `entry_hash` first, computes `nextSeq = (last?.seq ?? 0) + 1`, calculates the SHA-256 `entry_hash` up front, and performs a single immutable `INSERT` with zero `UPDATE` statements.

## 2. Share Links Needed Authentication + Recipient Binding (Not Anonymous Bearer Links)
- **What happened**: A naive implementation of share links (`?shareToken=...`) would let anyone holding the URL view the document without logging in, or let a different logged-in user open a forwarded link.
- **Why that was wrong**: That would violate **G1** (unauthorized user reaches a document not shared with them) and make audit logs lose attribution ("who" accessed the document).
- **What I changed**: Share-token routes (`/api/shares/token/:token/*`) still pass through `requireAuth`, require `share.recipient_id === req.user.id || doc.owner_id === req.user.id`, check `revoked_at IS NULL` in real time, and record the authenticated `actor_id` in `audit_logs`.

## 3. Stored XSS via Inline Viewing of Uploaded HTML and SVG Files
- **What happened**: Serving `/api/documents/:id/view` with the uploaded file's raw `mime_type` and `Content-Disposition: inline` would allow an attacker to upload a malicious `.html` or `.svg` file containing `<script>` tags and execute JavaScript under the TrustVault origin when the owner or recipient opens it.
- **Why that was wrong**: Executing uploaded active content under the application origin lets an attacker steal session state or trigger forged API calls on the victim's behalf.
- **What I changed**: Added `safeInlineMimeType()` in `src/server/app.ts` to coerce `text/html`, `application/xhtml+xml`, `image/svg+xml`, `text/javascript`, and `application/xml` to `text/plain; charset=utf-8` on `/view`, combined with `X-Content-Type-Options: nosniff`, and rendered text previews in React using safe JSX text nodes (`<pre>{textContent}</pre>`).

## 4. `HttpOnly; Secure; SameSite=None` Cookies vs Local HTTP Testing
- **What happened**: Sending `Secure; SameSite=None; Partitioned` unconditionally works inside HTTPS hosted preview iframes, but plain HTTP `localhost` clients (`supertest` and local `curl` testing) drop `Secure` cookies over non-HTTPS connections.
- **Why that was wrong**: Automated tests and local development would fail to persist session cookies unless HTTPS awareness was handled properly.
- **What I changed**: `setSessionCookie()` inspects `req.secure || req.get('x-forwarded-proto') === 'https'` (with `app.set('trust proxy', 1)`): HTTPS deployments emit `HttpOnly; Secure; SameSite=None; Partitioned`, while plain HTTP local/test requests emit `HttpOnly; SameSite=Lax`, paired with strict `Origin` verification on cookie-authenticated mutations.

## 5. Keeping Server Entry Compatible with Both `tsx` and Native Node `node server.ts`
- **What happened**: Standard TypeScript projects often omit `.ts` file extensions on imports or use `enum` syntax, which works in `tsx` / bundlers but breaks under `node server.ts` type-stripping in Node 22.
- **Why that was wrong**: Deployment targets running `"start": "node server.ts"` would fail at startup.
- **What I changed**: All server modules under `src/server/` use explicit `.ts` import extensions and standard union types (`'view' | 'download'`, `'user' | 'admin'`) so both `npm run dev` (`tsx server.ts`) and `npm start` (`node server.ts`) execute cleanly.
