# TrustVault

Confidential document-sharing system with server-enforced access control, immediate revocation, granular `view` vs `download` permissions, and a tamper-evident SHA-256 hash-chained audit ledger.

## Architecture

- **Frontend**: React 19 + TypeScript + Tailwind CSS v4 (`src/`)
- **Backend**: Express + TypeScript (`server.ts`, `src/server/`)
- **Database**: Relational SQLite via Node built-in `node:sqlite` (`data/trustvault.db`, WAL mode, foreign keys enabled, versioned schema migrations)
- **File Storage**: Path-confined disk storage under `data/uploads/` using UUIDv4 storage keys (never exposed via static routes)

## Security Guarantees Implemented

1. **Accounts & Server-Side Sessions**: Passwords hashed with `scrypt` + random 16-byte per-user salts (`crypto.timingSafeEqual`). Sessions stored as SHA-256 token digests in SQLite and issued via `HttpOnly` cookies with CSRF `Origin` validation.
2. **Private by Default & Server-Enforced Authorization (G1)**: Every document is private on upload. All metadata, inline view, download, share, revoke, and delete endpoints authorize `req.user` against `documents` and `document_shares` on the server.
3. **Immediate Revocation (G2)**: Revoking a share sets `revoked_at` inside an atomic SQLite transaction and immediately invalidates document access, `/download`, `/view`, and `?shareToken=...` links. Share tokens are also bound to the authenticated recipient.
4. **Granular Permission Enforcement (G3)**: `view`-only recipients can preview inline (`Cache-Control: no-store`) and receive HTTP `403` on `/download` endpoints.
5. **Owner-Only Control (G4)**: Only the document owner (or an admin) can inspect share lists, grant/modify shares, revoke access, or delete a document.
6. **Tamper-Evident Append-Only Audit Trail (G5)**: Every `SIGNUP`, `LOGIN`, `LOGIN_FAILED`, `LOGOUT`, `UPLOAD`, `SHARE`, `REVOKE`, `VIEW`, `DOWNLOAD`, `DELETE`, and `ACCESS_DENIED` event writes one entry with contiguous `seq` and chained `SHA-256` hashes, protected by SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers and verifiable via `GET /api/audit/verify`.

## Local Setup & Commands

```bash
# 1. Install dependencies
npm install

# 2. Start development server (Express API + Vite middleware on port 3000)
npm run dev

# 3. Run automated security & integration test suite (G1–G5)
npm test

# 4. Type-check and build production bundle
npm run lint
npm run build

# 5. Run production server
NODE_ENV=production npm start
```

## Environment Variables & Production Deployment

See `.env.example`:
- `PORT`: Server port (defaults to `3000`)
- `NODE_ENV`: Set to `production` in deployed environments so Express serves the built `dist/` bundle
- `TRUSTVAULT_DATA_DIR`: Directory for `trustvault.db` and `uploads/` (defaults to `./data`; set to `/var/data/trustvault` when attaching a persistent disk in production)

For production hosting (e.g., Render, Railway, Fly.io):
- **Build Command**: `npm install && npm run build`
- **Start Command**: `npm start`
- **Persistent Disk Mount**: `/var/data/trustvault` with `TRUSTVAULT_DATA_DIR=/var/data/trustvault` and `NODE_ENV=production`

## Documentation

- `THREATS.md`: Threat model, mitigations, and test coverage mapping.
- `PROMPTS.md`: Honest engineering log of AI mistakes caught and resolved.
