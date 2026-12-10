# Threat Model & Security Controls (`THREATS.md`)

TrustVault is designed around the assumption that **client-side controls are advisory only** and an attacker can sign up for an account, inspect network traffic, forge HTTP requests, guess or reuse document IDs and share links, and attempt to alter audit records.

Below are the concrete threats analyzed, the server-side controls that stop each one, and the automated tests in `tests/security.test.ts` that prove them.

---

## 1. Direct Object Reference / ID Guessing (G1)
- **Threat**: An authenticated user (`Bob`) guesses or obtains a document UUID (`Alice`'s private file) and calls `GET /api/documents/:id`, `GET /api/documents/:id/view`, or `GET /api/documents/:id/download` directly.
- **Control**:
  - Every document is private by default with zero rows in `document_shares`.
  - Document IDs are UUIDv4 (non-sequential).
  - Every endpoint calls `evaluateDocumentAccess(dbCtx, doc, req.user)` on the server, requiring `doc.owner_id === user.id` or an active (`revoked_at IS NULL`) share row for `recipient_id === user.id`.
  - Uploaded files are stored in `data/uploads/` outside `dist/` and `public/`, using random UUID storage keys rather than original filenames, and are never exposed via static file middleware.
- **Verified By**: `tests/security.test.ts` → *"G1: Unauthenticated and unauthorized users cannot list, view, or download unshared documents"*.

## 2. Stale Links, Cached Files, & Post-Revocation Access (G2)
- **Threat**: After `Alice` revokes `Bob`'s access, `Bob` tries to reopen the document using:
  1. The document ID that worked moments earlier
  2. A direct `/download` or `/view` URL
  3. A copied `?shareToken=...` share link
  4. A browser-cached response
- **Control**:
  - Revocation (`DELETE /api/documents/:id/shares/:shareId`) immediately sets `revoked_at` inside a `BEGIN IMMEDIATE` transaction.
  - All document and share-token routes query SQLite live (`WHERE revoked_at IS NULL AND deleted_at IS NULL`)—no stateless signed URLs or long-lived JWT share tokens exist.
  - Every `/view` and `/download` response sends `Cache-Control: no-store, no-cache, must-revalidate, private` and `Pragma: no-cache`.
- **Verified By**: `tests/security.test.ts` → *"G2: Revoking access immediately blocks document ID, direct view/download, and share token links"*.

## 3. Share Link Forwarding / Token Hijacking (G2)
- **Threat**: `Bob` forwards his `shareToken` URL to `Eve` (or `Eve` intercepts it) and `Eve` attempts to open `/api/shares/token/:token/view`.
- **Control**:
  - Share-token endpoints require full session authentication (`requireAuth`) and enforce `share.recipient_id === req.user.id || doc.owner_id === req.user.id`. Unauthenticated callers get `401`; other authenticated users get `403`.
- **Verified By**: `tests/security.test.ts` → *"G2 (Link Forwarding Defense): Share tokens are bound to the authenticated recipient"*.

## 4. Permission Bypass: View-Only User Attempting Download (G3)
- **Threat**: `Bob` is granted `view` permission, opens DevTools or `curl`, and calls `GET /api/documents/:id/download` or `GET /api/shares/token/:token/download`.
- **Control**:
  - Both `/download` endpoints check `access.canDownload` (`isOwner || share.permission === 'download'`). Any `view`-only user receives HTTP `403 Forbidden` and an `ACCESS_DENIED` audit log entry is written.
- **Verified By**: `tests/security.test.ts` → *"G3: View-only permission allows inline view but refuses download on both document and share-token routes"*.

## 5. Non-Owner Privilege Escalation on Sharing & Deletion (G4)
- **Threat**: A recipient with `download` permission (or an unrelated user) calls `POST /api/documents/:id/shares`, `PATCH /api/documents/:id/shares/:shareId`, `DELETE /api/documents/:id/shares/:shareId`, or `DELETE /api/documents/:id`, or tries to claim `role: 'admin'` during `/api/auth/signup`.
- **Control**:
  - `canManageDocument(doc, user)` enforces `doc.owner_id === user.id || user.role === 'admin'` on all share-management and deletion routes.
  - Public signup forces `role = 'user'`; `claimAdmin: true` is permitted **only** when zero admins exist in the database and permanently locks (`403`) afterward.
- **Verified By**: `tests/security.test.ts` → *"G4: Only the document owner (or admin) can inspect shares, share, revoke, or delete"*.

## 6. Audit Log Gaps, Edits, Deletions, & Database Tampering (G5)
- **Threat**: An attacker or malicious insider attempts to delete or alter audit log entries via API routes, omit audit entries on partial failures, or silently modify rows directly in the SQLite database.
- **Control**:
  - **Atomicity**: Every mutation (`UPLOAD`, `SHARE`, `REVOKE`, `DELETE`, `SIGNUP`, `LOGIN`, `LOGOUT`) writes its domain change and its single `audit_logs` row inside the same `BEGIN IMMEDIATE` SQLite transaction.
  - **API Rejection**: `PUT`, `PATCH`, and `DELETE` on `/api/audit*` explicitly return `405 Method Not Allowed`.
  - **Database Triggers**: `prevent_audit_update` and `prevent_audit_delete` SQLite triggers execute `RAISE(ABORT, ...)` on any `UPDATE` or `DELETE` against `audit_logs`.
  - **Cryptographic Hash Chain**: Each entry pre-computes contiguous `seq` and `entry_hash = SHA256(prev_hash, seq, id, timestamp, actor, action, document, target, permission, ip, details)`. `GET /api/audit/verify` recomputes every hash from `seq = 1` to detect any out-of-band modification or sequence gap.
- **Verified By**: `tests/security.test.ts` → *"G5: Audit trail logs every action once, blocks edits/deletes, and detects DB tampering via SHA-256 chain"*.

## 7. Stored XSS via Uploaded Files, Path Traversal, & Cross-Site Request Forgery (CSRF)
- **Threat**:
  - Attacker uploads an `.html` or `.svg` file containing `<script>alert(1)</script>` and tricks a victim into viewing it inline.
  - Attacker uploads a filename like `../../server.ts` to overwrite or read server files.
  - Malicious third-party website submits a cross-origin `POST` using the victim's `HttpOnly` cookie.
- **Control**:
  - **Stored XSS**: `safeInlineMimeType()` downgrades `text/html`, `application/xhtml+xml`, `image/svg+xml`, `text/javascript`, and `application/xml` to `text/plain; charset=utf-8` alongside `X-Content-Type-Options: nosniff`.
  - **Path Confinement**: Disk filenames are generated UUIDs (`storage_key`), original names are stripped with `path.basename`, and `resolveSafeUploadPath()` enforces `resolved.startsWith(uploadsDir + path.sep)`.
  - **CSRF**: `requireAuth()` verifies `Origin` host matches `X-Forwarded-Host` / `Host` on all cookie-authenticated `POST`/`PUT`/`PATCH`/`DELETE` requests.
  - **Session & Password Hygiene**: Passwords use `scrypt` with random 16-byte per-user salts and `crypto.timingSafeEqual`; session tokens are 32 random bytes stored as SHA-256 digests in SQLite and transmitted in `HttpOnly` cookies.
- **Verified By**: `tests/security.test.ts` → *"Hardening: Neutralizes stored XSS in uploaded HTML/SVG and blocks cross-site origin mutations"*.
