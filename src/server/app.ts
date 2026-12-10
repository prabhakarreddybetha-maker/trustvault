import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express, { type Express, type NextFunction, type Request, type Response } from 'express';
import multer from 'multer';
import { appendAuditEntry, verifyAuditChain, type AuditRow } from './audit.ts';
import {
  clearSessionCookie,
  createSession,
  getClientIp,
  hashPassword,
  isValidEmail,
  normalizeEmail,
  requireAuth,
  setSessionCookie,
  verifyPassword,
  type AuthenticatedUser,
} from './auth.ts';
import { createDatabase, withWriteTransaction, type DatabaseContext } from './db.ts';

const MAX_UPLOAD_BYTES = 25 * 1024 * 1024; // 25 MB

const UNSAFE_INLINE_MIMES = new Set([
  'text/html',
  'application/xhtml+xml',
  'image/svg+xml',
  'text/javascript',
  'application/javascript',
  'application/ecmascript',
  'application/xml',
  'text/xml',
]);

interface DocumentRow {
  id: string;
  owner_id: string;
  original_name: string;
  mime_type: string;
  size_bytes: number;
  sha256: string;
  storage_key: string;
  deleted_at: string | null;
  created_at: string;
}

interface ShareRow {
  id: string;
  document_id: string;
  recipient_id: string;
  granted_by: string;
  permission: 'view' | 'download';
  share_token: string;
  created_at: string;
  updated_at: string;
  revoked_at: string | null;
  revoked_by: string | null;
}

function sanitizeOriginalName(rawName: string): string {
  const base = path.basename(rawName || 'document');
  const cleaned = base.replace(/[\x00-\x1f\x7f"\\]/g, '').replace(/\s+/g, ' ').trim();
  if (!cleaned) return 'document';
  return cleaned.slice(0, 200);
}

function safeExtension(filename: string): string {
  const ext = path.extname(filename).toLowerCase();
  if (/^\.[a-z0-9]{1,10}$/.test(ext)) {
    return ext;
  }
  return '';
}

function resolveSafeUploadPath(uploadsDir: string, storageKey: string): string {
  if (!storageKey || storageKey.includes('..') || storageKey.includes('/') || storageKey.includes('\\')) {
    throw new Error('Invalid storage key');
  }
  const base = path.resolve(uploadsDir);
  const resolved = path.resolve(base, storageKey);
  if (!resolved.startsWith(base + path.sep)) {
    throw new Error('Path traversal blocked');
  }
  return resolved;
}

function buildContentDisposition(disposition: 'inline' | 'attachment', filename: string): string {
  const asciiFallback = filename.replace(/[^\x20-\x7e]/g, '_').replace(/["\\;]/g, '_');
  const utf8Encoded = encodeURIComponent(filename);
  return `${disposition}; filename="${asciiFallback}"; filename*=UTF-8''${utf8Encoded}`;
}

function safeInlineMimeType(mimeType: string): string {
  const normalized = (mimeType || 'application/octet-stream').split(';')[0].trim().toLowerCase();
  if (UNSAFE_INLINE_MIMES.has(normalized)) {
    return 'text/plain; charset=utf-8';
  }
  return normalized || 'application/octet-stream';
}

function getActiveDocument(dbCtx: DatabaseContext, docId: string): DocumentRow | undefined {
  return dbCtx.db
    .prepare('SELECT * FROM documents WHERE id = ? AND deleted_at IS NULL')
    .get(docId) as DocumentRow | undefined;
}

function evaluateDocumentAccess(
  dbCtx: DatabaseContext,
  doc: DocumentRow,
  user: AuthenticatedUser,
): {
  allowed: boolean;
  isOwner: boolean;
  permission: 'owner' | 'view' | 'download' | null;
  canView: boolean;
  canDownload: boolean;
  canManage: boolean;
  shareId: string | null;
  shareToken: string | null;
} {
  if (doc.owner_id === user.id) {
    return {
      allowed: true,
      isOwner: true,
      permission: 'owner',
      canView: true,
      canDownload: true,
      canManage: true,
      shareId: null,
      shareToken: null,
    };
  }

  const share = dbCtx.db
    .prepare(
      `SELECT id, permission, share_token
       FROM document_shares
       WHERE document_id = ? AND recipient_id = ? AND revoked_at IS NULL`,
    )
    .get(doc.id, user.id) as { id: string; permission: 'view' | 'download'; share_token: string } | undefined;

  if (share) {
    return {
      allowed: true,
      isOwner: false,
      permission: share.permission,
      canView: true,
      canDownload: share.permission === 'download',
      canManage: false,
      shareId: share.id,
      shareToken: share.share_token,
    };
  }

  return {
    allowed: false,
    isOwner: false,
    permission: null,
    canView: false,
    canDownload: false,
    canManage: user.role === 'admin',
    shareId: null,
    shareToken: null,
  };
}

function canManageDocument(doc: DocumentRow, user: AuthenticatedUser): boolean {
  return doc.owner_id === user.id || user.role === 'admin';
}

export interface TrustVaultServer {
  app: Express;
  dbCtx: DatabaseContext;
  close: () => void;
}

export function createTrustVaultApp(options?: { dataDir?: string }): TrustVaultServer {
  const dbCtx = createDatabase(options?.dataDir);
  const { db, uploadsDir } = dbCtx;

  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');

  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  app.use(express.json({ limit: '1mb' }));

  const upload = multer({
    storage: multer.memoryStorage(),
    limits: {
      fileSize: MAX_UPLOAD_BYTES,
      files: 1,
    },
  });

  const authMiddleware = requireAuth(db);

  // Health check
  app.get('/api/health', (_req, res) => {
    res.json({ ok: true });
  });

  // Auth status (whether workspace has an admin yet)
  app.get('/api/auth/status', (_req, res) => {
    const row = db
      .prepare("SELECT COUNT(*) as count FROM users WHERE role = 'admin'")
      .get() as { count: number };
    res.json({ hasAdmin: row.count > 0 });
  });

  // Sign up
  app.post('/api/auth/signup', (req, res) => {
    const rawEmail = typeof req.body?.email === 'string' ? req.body.email : '';
    const rawPassword = typeof req.body?.password === 'string' ? req.body.password : '';
    const rawFullName = typeof req.body?.fullName === 'string' ? req.body.fullName : '';
    const claimAdmin = req.body?.claimAdmin === true;

    const email = normalizeEmail(rawEmail);
    const fullName = rawFullName.trim().slice(0, 120);

    if (!isValidEmail(email)) {
      res.status(400).json({ error: 'Please provide a valid email address' });
      return;
    }
    if (fullName.length < 2) {
      res.status(400).json({ error: 'Full name must be at least 2 characters' });
      return;
    }
    if (rawPassword.length < 8 || rawPassword.length > 128) {
      res.status(400).json({ error: 'Password must be between 8 and 128 characters' });
      return;
    }

    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
    if (existing) {
      res.status(409).json({ error: 'An account with this email already exists' });
      return;
    }

    const ip = getClientIp(req);
    const userId = crypto.randomUUID();
    const passwordHash = hashPassword(rawPassword);
    const createdAt = new Date().toISOString();

    let assignedRole: 'user' | 'admin' = 'user';
    try {
      withWriteTransaction(db, () => {
        if (claimAdmin) {
          const adminCount = db
            .prepare("SELECT COUNT(*) as count FROM users WHERE role = 'admin'")
            .get() as { count: number };
          if (adminCount.count > 0) {
            throw new Error('ADMIN_ALREADY_CLAIMED');
          }
          assignedRole = 'admin';
        }

        db.prepare(
          `INSERT INTO users (id, email, full_name, password_hash, role, created_at)
           VALUES (?, ?, ?, ?, ?, ?)`,
        ).run(userId, email, fullName, passwordHash, assignedRole, createdAt);

        appendAuditEntry(db, {
          actorId: userId,
          actorEmail: email,
          action: 'SIGNUP',
          ipAddress: ip,
          details: { role: assignedRole },
        });
      });
    } catch (err) {
      if (err instanceof Error && err.message === 'ADMIN_ALREADY_CLAIMED') {
        res.status(403).json({ error: 'Workspace administrator has already been initialized' });
        return;
      }
      if (err instanceof Error && err.message.includes('UNIQUE')) {
        res.status(409).json({ error: 'An account with this email already exists' });
        return;
      }
      throw err;
    }

    const rawToken = createSession(db, userId, req);
    setSessionCookie(req, res, rawToken);

    res.status(201).json({
      user: {
        id: userId,
        email,
        fullName,
        role: assignedRole,
      },
    });
  });

  // Login
  app.post('/api/auth/login', (req, res) => {
    const rawEmail = typeof req.body?.email === 'string' ? req.body.email : '';
    const rawPassword = typeof req.body?.password === 'string' ? req.body.password : '';
    const email = normalizeEmail(rawEmail);
    const ip = getClientIp(req);

    if (!email || !rawPassword) {
      res.status(400).json({ error: 'Email and password are required' });
      return;
    }

    const user = db
      .prepare('SELECT id, email, full_name, password_hash, role FROM users WHERE email = ?')
      .get(email) as
      | {
          id: string;
          email: string;
          full_name: string;
          password_hash: string;
          role: 'user' | 'admin';
        }
      | undefined;

    if (!user || !verifyPassword(rawPassword, user.password_hash)) {
      appendAuditEntry(
        db,
        {
          actorId: user?.id ?? null,
          actorEmail: email || 'unknown',
          action: 'LOGIN_FAILED',
          ipAddress: ip,
          details: { reason: 'Invalid credentials' },
        },
        true,
      );
      res.status(401).json({ error: 'Invalid email or password' });
      return;
    }

    const rawToken = withWriteTransaction(db, () => {
      const token = createSession(db, user.id, req);
      appendAuditEntry(db, {
        actorId: user.id,
        actorEmail: user.email,
        action: 'LOGIN',
        ipAddress: ip,
        details: { role: user.role },
      });
      return token;
    });

    setSessionCookie(req, res, rawToken);
    res.json({
      user: {
        id: user.id,
        email: user.email,
        fullName: user.full_name,
        role: user.role,
      },
    });
  });

  // Logout
  app.post('/api/auth/logout', authMiddleware, (req, res) => {
    const user = req.user!;
    const ip = getClientIp(req);
    withWriteTransaction(db, () => {
      db.prepare('UPDATE sessions SET revoked_at = ? WHERE id = ?').run(
        new Date().toISOString(),
        user.sessionId,
      );
      appendAuditEntry(db, {
        actorId: user.id,
        actorEmail: user.email,
        action: 'LOGOUT',
        ipAddress: ip,
      });
    });
    clearSessionCookie(req, res);
    res.json({ ok: true });
  });

  // Current user
  app.get('/api/auth/me', authMiddleware, (req, res) => {
    const user = req.user!;
    res.json({
      user: {
        id: user.id,
        email: user.email,
        fullName: user.fullName,
        role: user.role,
      },
    });
  });

  // Search colleague emails for sharing (authenticated, never leaks password_hash)
  app.get('/api/users/search', authMiddleware, (req, res) => {
    const query = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
    const currentUserId = req.user!.id;

    if (!query || query.length < 2) {
      res.json({ users: [] });
      return;
    }

    const likePattern = `%${query}%`;
    const rows = db
      .prepare(
        `SELECT id, email, full_name
         FROM users
         WHERE id != ?
           AND (LOWER(email) LIKE ? OR LOWER(full_name) LIKE ?)
         ORDER BY email ASC
         LIMIT 8`,
      )
      .all(currentUserId, likePattern, likePattern) as Array<{
      id: string;
      email: string;
      full_name: string;
    }>;

    res.json({
      users: rows.map((r) => ({
        id: r.id,
        email: r.email,
        fullName: r.full_name,
      })),
    });
  });

  // List My Documents (owned + sharedWithMe)
  app.get('/api/documents', authMiddleware, (req, res) => {
    const user = req.user!;

    const ownedRows = db
      .prepare(
        `SELECT
           d.id, d.original_name, d.mime_type, d.size_bytes, d.sha256, d.created_at,
           (SELECT COUNT(*) FROM document_shares s WHERE s.document_id = d.id AND s.revoked_at IS NULL) AS active_shares_count
         FROM documents d
         WHERE d.owner_id = ? AND d.deleted_at IS NULL
         ORDER BY d.created_at DESC`,
      )
      .all(user.id) as Array<{
      id: string;
      original_name: string;
      mime_type: string;
      size_bytes: number;
      sha256: string;
      created_at: string;
      active_shares_count: number;
    }>;

    const sharedRows = db
      .prepare(
        `SELECT
           d.id, d.original_name, d.mime_type, d.size_bytes, d.sha256, d.created_at,
           s.id AS share_id, s.permission, s.share_token, s.created_at AS shared_at, s.updated_at AS share_updated_at,
           u.email AS owner_email, u.full_name AS owner_name
         FROM document_shares s
         JOIN documents d ON d.id = s.document_id
         JOIN users u ON u.id = d.owner_id
         WHERE s.recipient_id = ?
           AND s.revoked_at IS NULL
           AND d.deleted_at IS NULL
         ORDER BY s.updated_at DESC`,
      )
      .all(user.id) as Array<{
      id: string;
      original_name: string;
      mime_type: string;
      size_bytes: number;
      sha256: string;
      created_at: string;
      share_id: string;
      permission: 'view' | 'download';
      share_token: string;
      shared_at: string;
      share_updated_at: string;
      owner_email: string;
      owner_name: string;
    }>;

    res.json({
      owned: ownedRows.map((d) => ({
        id: d.id,
        originalName: d.original_name,
        mimeType: d.mime_type,
        sizeBytes: d.size_bytes,
        sha256: d.sha256,
        createdAt: d.created_at,
        activeSharesCount: d.active_shares_count,
        permission: 'owner' as const,
      })),
      sharedWithMe: sharedRows.map((d) => ({
        id: d.id,
        originalName: d.original_name,
        mimeType: d.mime_type,
        sizeBytes: d.size_bytes,
        sha256: d.sha256,
        createdAt: d.created_at,
        shareId: d.share_id,
        shareToken: d.share_token,
        permission: d.permission,
        sharedAt: d.shared_at,
        shareUpdatedAt: d.share_updated_at,
        ownerEmail: d.owner_email,
        ownerName: d.owner_name,
      })),
    });
  });

  // Upload a document (private by default)
  app.post('/api/documents', authMiddleware, (req, res, next) => {
    upload.single('file')(req, res, (err: unknown) => {
      if (err) {
        if (err instanceof multer.MulterError && err.code === 'LIMIT_FILE_SIZE') {
          res.status(413).json({ error: 'File exceeds the 25 MB maximum size limit' });
          return;
        }
        res.status(400).json({ error: 'Invalid file upload payload' });
        return;
      }
      next();
    });
  }, (req, res) => {
    const user = req.user!;
    const file = req.file;
    if (!file) {
      res.status(400).json({ error: 'No file uploaded' });
      return;
    }

    const originalName = sanitizeOriginalName(file.originalname);
    const mimeType = (file.mimetype || 'application/octet-stream').slice(0, 120);
    const sizeBytes = file.size;
    const sha256 = crypto.createHash('sha256').update(file.buffer).digest('hex');
    const docId = crypto.randomUUID();
    const storageKey = `${crypto.randomUUID()}${safeExtension(originalName)}`;
    const targetPath = resolveSafeUploadPath(uploadsDir, storageKey);
    const createdAt = new Date().toISOString();
    const ip = getClientIp(req);

    fs.writeFileSync(targetPath, file.buffer);

    try {
      withWriteTransaction(db, () => {
        db.prepare(
          `INSERT INTO documents (id, owner_id, original_name, mime_type, size_bytes, sha256, storage_key, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        ).run(docId, user.id, originalName, mimeType, sizeBytes, sha256, storageKey, createdAt);

        appendAuditEntry(db, {
          actorId: user.id,
          actorEmail: user.email,
          action: 'UPLOAD',
          documentId: docId,
          documentName: originalName,
          ipAddress: ip,
          details: { sizeBytes, mimeType, sha256 },
        });
      });
    } catch (err) {
      try {
        fs.unlinkSync(targetPath);
      } catch {
        // Ignore cleanup failure
      }
      throw err;
    }

    res.status(201).json({
      document: {
        id: docId,
        originalName,
        mimeType,
        sizeBytes,
        sha256,
        createdAt,
        activeSharesCount: 0,
        permission: 'owner',
      },
    });
  });

  // Get single document metadata (server-enforced authorization)
  app.get('/api/documents/:id', authMiddleware, (req, res) => {
    const user = req.user!;
    const docId = String(req.params.id);
    const doc = getActiveDocument(dbCtx, docId);

    if (!doc) {
      res.status(404).json({ error: 'Document not found' });
      return;
    }

    const access = evaluateDocumentAccess(dbCtx, doc, user);
    if (!access.allowed) {
      appendAuditEntry(
        db,
        {
          actorId: user.id,
          actorEmail: user.email,
          action: 'ACCESS_DENIED',
          documentId: doc.id,
          documentName: doc.original_name,
          ipAddress: getClientIp(req),
          details: { endpoint: 'GET /api/documents/:id' },
        },
        true,
      );
      res.status(403).json({ error: 'Access denied: you do not have permission to access this document' });
      return;
    }

    const owner = db
      .prepare('SELECT email, full_name FROM users WHERE id = ?')
      .get(doc.owner_id) as { email: string; full_name: string } | undefined;

    res.json({
      document: {
        id: doc.id,
        originalName: doc.original_name,
        mimeType: doc.mime_type,
        sizeBytes: doc.size_bytes,
        sha256: doc.sha256,
        createdAt: doc.created_at,
        ownerEmail: owner?.email ?? '',
        ownerName: owner?.full_name ?? '',
        permission: access.permission,
        canView: access.canView,
        canDownload: access.canDownload,
        canManage: access.canManage,
      },
    });
  });

  // Stream inline view of document (allowed for owner, view, or download)
  app.get('/api/documents/:id/view', authMiddleware, (req, res) => {
    const user = req.user!;
    const docId = String(req.params.id);
    const doc = getActiveDocument(dbCtx, docId);

    if (!doc) {
      res.status(404).json({ error: 'Document not found' });
      return;
    }

    const access = evaluateDocumentAccess(dbCtx, doc, user);
    if (!access.allowed || !access.canView) {
      appendAuditEntry(
        db,
        {
          actorId: user.id,
          actorEmail: user.email,
          action: 'ACCESS_DENIED',
          documentId: doc.id,
          documentName: doc.original_name,
          ipAddress: getClientIp(req),
          details: { endpoint: 'GET /api/documents/:id/view' },
        },
        true,
      );
      res.status(403).json({ error: 'Access denied: you do not have permission to view this document' });
      return;
    }

    const filePath = resolveSafeUploadPath(uploadsDir, doc.storage_key);
    if (!fs.existsSync(filePath)) {
      res.status(404).json({ error: 'Document file missing on storage' });
      return;
    }

    appendAuditEntry(
      db,
      {
        actorId: user.id,
        actorEmail: user.email,
        action: 'VIEW',
        documentId: doc.id,
        documentName: doc.original_name,
        permission: access.permission,
        ipAddress: getClientIp(req),
      },
      true,
    );

    const contentType = safeInlineMimeType(doc.mime_type);
    res.setHeader('Content-Type', contentType);
    res.setHeader('Content-Disposition', buildContentDisposition('inline', doc.original_name));
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.sendFile(filePath);
  });

  // Download document (refuses 'view'-only users with 403!)
  app.get('/api/documents/:id/download', authMiddleware, (req, res) => {
    const user = req.user!;
    const docId = String(req.params.id);
    const doc = getActiveDocument(dbCtx, docId);

    if (!doc) {
      res.status(404).json({ error: 'Document not found' });
      return;
    }

    const access = evaluateDocumentAccess(dbCtx, doc, user);
    if (!access.allowed || !access.canDownload) {
      appendAuditEntry(
        db,
        {
          actorId: user.id,
          actorEmail: user.email,
          action: 'ACCESS_DENIED',
          documentId: doc.id,
          documentName: doc.original_name,
          permission: access.permission,
          ipAddress: getClientIp(req),
          details: {
            endpoint: 'GET /api/documents/:id/download',
            reason: access.allowed ? 'View-only permission cannot download' : 'No active share',
          },
        },
        true,
      );
      res.status(403).json({
        error: access.allowed
          ? 'Download forbidden: your permission level is view-only'
          : 'Access denied: you do not have permission to download this document',
      });
      return;
    }

    const filePath = resolveSafeUploadPath(uploadsDir, doc.storage_key);
    if (!fs.existsSync(filePath)) {
      res.status(404).json({ error: 'Document file missing on storage' });
      return;
    }

    appendAuditEntry(
      db,
      {
        actorId: user.id,
        actorEmail: user.email,
        action: 'DOWNLOAD',
        documentId: doc.id,
        documentName: doc.original_name,
        permission: access.permission,
        ipAddress: getClientIp(req),
      },
      true,
    );

    res.setHeader('Content-Type', doc.mime_type || 'application/octet-stream');
    res.setHeader('Content-Disposition', buildContentDisposition('attachment', doc.original_name));
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.sendFile(filePath);
  });

  // Delete document (G4: owner or admin only)
  app.delete('/api/documents/:id', authMiddleware, (req, res) => {
    const user = req.user!;
    const docId = String(req.params.id);
    const doc = getActiveDocument(dbCtx, docId);

    if (!doc) {
      res.status(404).json({ error: 'Document not found' });
      return;
    }

    if (!canManageDocument(doc, user)) {
      appendAuditEntry(
        db,
        {
          actorId: user.id,
          actorEmail: user.email,
          action: 'ACCESS_DENIED',
          documentId: doc.id,
          documentName: doc.original_name,
          ipAddress: getClientIp(req),
          details: { endpoint: 'DELETE /api/documents/:id', reason: 'Owner or admin required' },
        },
        true,
      );
      res.status(403).json({ error: 'Only the document owner or an admin can delete this document' });
      return;
    }

    const nowIso = new Date().toISOString();
    withWriteTransaction(db, () => {
      db.prepare('UPDATE documents SET deleted_at = ? WHERE id = ?').run(nowIso, doc.id);
      db.prepare(
        'UPDATE document_shares SET revoked_at = ?, revoked_by = ? WHERE document_id = ? AND revoked_at IS NULL',
      ).run(nowIso, user.id, doc.id);

      appendAuditEntry(db, {
        actorId: user.id,
        actorEmail: user.email,
        action: 'DELETE',
        documentId: doc.id,
        documentName: doc.original_name,
        ipAddress: getClientIp(req),
      });
    });

    try {
      const filePath = resolveSafeUploadPath(uploadsDir, doc.storage_key);
      if (fs.existsSync(filePath)) {
        fs.unlinkSync(filePath);
      }
    } catch {
      // File cleanup failure doesn't undo logical revocation/deletion
    }

    res.json({ ok: true });
  });

  // List shares for a document (G4: owner or admin only)
  app.get('/api/documents/:id/shares', authMiddleware, (req, res) => {
    const user = req.user!;
    const docId = String(req.params.id);
    const doc = getActiveDocument(dbCtx, docId);

    if (!doc) {
      res.status(404).json({ error: 'Document not found' });
      return;
    }

    if (!canManageDocument(doc, user)) {
      appendAuditEntry(
        db,
        {
          actorId: user.id,
          actorEmail: user.email,
          action: 'ACCESS_DENIED',
          documentId: doc.id,
          documentName: doc.original_name,
          ipAddress: getClientIp(req),
          details: { endpoint: 'GET /api/documents/:id/shares' },
        },
        true,
      );
      res.status(403).json({ error: 'Only the document owner or an admin can inspect share settings' });
      return;
    }

    const rows = db
      .prepare(
        `SELECT s.id, s.recipient_id, s.permission, s.share_token, s.created_at, s.updated_at, s.revoked_at,
                u.email AS recipient_email, u.full_name AS recipient_name
         FROM document_shares s
         JOIN users u ON u.id = s.recipient_id
         WHERE s.document_id = ?
         ORDER BY (s.revoked_at IS NOT NULL) ASC, s.updated_at DESC`,
      )
      .all(doc.id) as Array<{
      id: string;
      recipient_id: string;
      permission: 'view' | 'download';
      share_token: string;
      created_at: string;
      updated_at: string;
      revoked_at: string | null;
      recipient_email: string;
      recipient_name: string;
    }>;

    res.json({
      shares: rows.map((r) => ({
        id: r.id,
        recipientId: r.recipient_id,
        recipientEmail: r.recipient_email,
        recipientName: r.recipient_name,
        permission: r.permission,
        shareToken: r.revoked_at ? null : r.share_token,
        createdAt: r.created_at,
        updatedAt: r.updated_at,
        revokedAt: r.revoked_at,
      })),
    });
  });

  // Grant or update share on a document (G3 & G4: owner or admin only)
  app.post('/api/documents/:id/shares', authMiddleware, (req, res) => {
    const user = req.user!;
    const docId = String(req.params.id);
    const doc = getActiveDocument(dbCtx, docId);

    if (!doc) {
      res.status(404).json({ error: 'Document not found' });
      return;
    }

    if (!canManageDocument(doc, user)) {
      appendAuditEntry(
        db,
        {
          actorId: user.id,
          actorEmail: user.email,
          action: 'ACCESS_DENIED',
          documentId: doc.id,
          documentName: doc.original_name,
          ipAddress: getClientIp(req),
          details: { endpoint: 'POST /api/documents/:id/shares', reason: 'Owner or admin required' },
        },
        true,
      );
      res.status(403).json({ error: 'Only the document owner or an admin can share this document' });
      return;
    }

    const rawEmail = typeof req.body?.recipientEmail === 'string' ? req.body.recipientEmail : '';
    const permission = req.body?.permission;
    const recipientEmail = normalizeEmail(rawEmail);

    if (!isValidEmail(recipientEmail)) {
      res.status(400).json({ error: 'Valid recipient email is required' });
      return;
    }
    if (permission !== 'view' && permission !== 'download') {
      res.status(400).json({ error: 'Permission must be either "view" or "download"' });
      return;
    }

    const recipient = db
      .prepare('SELECT id, email, full_name FROM users WHERE email = ?')
      .get(recipientEmail) as { id: string; email: string; full_name: string } | undefined;

    if (!recipient) {
      res.status(404).json({ error: 'No user account found with that email address' });
      return;
    }

    if (recipient.id === doc.owner_id) {
      res.status(400).json({ error: 'The document owner already has full access' });
      return;
    }

    const nowIso = new Date().toISOString();
    const ip = getClientIp(req);

    const shareResult = withWriteTransaction(db, () => {
      const existing = db
        .prepare(
          'SELECT id, share_token FROM document_shares WHERE document_id = ? AND recipient_id = ? AND revoked_at IS NULL',
        )
        .get(doc.id, recipient.id) as { id: string; share_token: string } | undefined;

      let shareId: string;
      let shareToken: string;

      if (existing) {
        shareId = existing.id;
        shareToken = existing.share_token;
        db.prepare('UPDATE document_shares SET permission = ?, updated_at = ? WHERE id = ?').run(
          permission,
          nowIso,
          shareId,
        );
      } else {
        shareId = crypto.randomUUID();
        shareToken = crypto.randomBytes(24).toString('hex');
        db.prepare(
          `INSERT INTO document_shares
           (id, document_id, recipient_id, granted_by, permission, share_token, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        ).run(shareId, doc.id, recipient.id, user.id, permission, shareToken, nowIso, nowIso);
      }

      appendAuditEntry(db, {
        actorId: user.id,
        actorEmail: user.email,
        action: 'SHARE',
        documentId: doc.id,
        documentName: doc.original_name,
        targetUserId: recipient.id,
        targetUserEmail: recipient.email,
        permission,
        ipAddress: ip,
        details: { shareId, updatedExisting: Boolean(existing) },
      });

      return { shareId, shareToken };
    });

    res.status(201).json({
      share: {
        id: shareResult.shareId,
        recipientId: recipient.id,
        recipientEmail: recipient.email,
        recipientName: recipient.full_name,
        permission,
        shareToken: shareResult.shareToken,
        createdAt: nowIso,
        updatedAt: nowIso,
        revokedAt: null,
      },
    });
  });

  // Update active share permission (G4: owner or admin only)
  app.patch('/api/documents/:id/shares/:shareId', authMiddleware, (req, res) => {
    const user = req.user!;
    const docId = String(req.params.id);
    const shareId = String(req.params.shareId);
    const doc = getActiveDocument(dbCtx, docId);

    if (!doc) {
      res.status(404).json({ error: 'Document not found' });
      return;
    }

    if (!canManageDocument(doc, user)) {
      appendAuditEntry(
        db,
        {
          actorId: user.id,
          actorEmail: user.email,
          action: 'ACCESS_DENIED',
          documentId: doc.id,
          documentName: doc.original_name,
          ipAddress: getClientIp(req),
          details: { endpoint: 'PATCH /api/documents/:id/shares/:shareId' },
        },
        true,
      );
      res.status(403).json({ error: 'Only the document owner or an admin can update permissions' });
      return;
    }

    const permission = req.body?.permission;
    if (permission !== 'view' && permission !== 'download') {
      res.status(400).json({ error: 'Permission must be either "view" or "download"' });
      return;
    }

    const share = db
      .prepare(
        `SELECT s.id, s.recipient_id, u.email AS recipient_email
         FROM document_shares s
         JOIN users u ON u.id = s.recipient_id
         WHERE s.id = ? AND s.document_id = ? AND s.revoked_at IS NULL`,
      )
      .get(shareId, doc.id) as
      | { id: string; recipient_id: string; recipient_email: string }
      | undefined;

    if (!share) {
      res.status(404).json({ error: 'Active share record not found' });
      return;
    }

    const nowIso = new Date().toISOString();
    withWriteTransaction(db, () => {
      db.prepare('UPDATE document_shares SET permission = ?, updated_at = ? WHERE id = ?').run(
        permission,
        nowIso,
        share.id,
      );
      appendAuditEntry(db, {
        actorId: user.id,
        actorEmail: user.email,
        action: 'SHARE',
        documentId: doc.id,
        documentName: doc.original_name,
        targetUserId: share.recipient_id,
        targetUserEmail: share.recipient_email,
        permission,
        ipAddress: getClientIp(req),
        details: { shareId: share.id, updatedPermission: true },
      });
    });

    res.json({ ok: true, permission, updatedAt: nowIso });
  });

  // Revoke a share immediately (G2 & G4: owner or admin only)
  app.delete('/api/documents/:id/shares/:shareId', authMiddleware, (req, res) => {
    const user = req.user!;
    const docId = String(req.params.id);
    const shareId = String(req.params.shareId);
    const doc = getActiveDocument(dbCtx, docId);

    if (!doc) {
      res.status(404).json({ error: 'Document not found' });
      return;
    }

    if (!canManageDocument(doc, user)) {
      appendAuditEntry(
        db,
        {
          actorId: user.id,
          actorEmail: user.email,
          action: 'ACCESS_DENIED',
          documentId: doc.id,
          documentName: doc.original_name,
          ipAddress: getClientIp(req),
          details: { endpoint: 'DELETE /api/documents/:id/shares/:shareId' },
        },
        true,
      );
      res.status(403).json({ error: 'Only the document owner or an admin can revoke access' });
      return;
    }

    const share = db
      .prepare(
        `SELECT s.id, s.recipient_id, s.permission, u.email AS recipient_email
         FROM document_shares s
         JOIN users u ON u.id = s.recipient_id
         WHERE s.id = ? AND s.document_id = ? AND s.revoked_at IS NULL`,
      )
      .get(shareId, doc.id) as
      | { id: string; recipient_id: string; permission: string; recipient_email: string }
      | undefined;

    if (!share) {
      res.status(404).json({ error: 'Active share record not found' });
      return;
    }

    const nowIso = new Date().toISOString();
    withWriteTransaction(db, () => {
      db.prepare('UPDATE document_shares SET revoked_at = ?, revoked_by = ? WHERE id = ?').run(
        nowIso,
        user.id,
        share.id,
      );

      appendAuditEntry(db, {
        actorId: user.id,
        actorEmail: user.email,
        action: 'REVOKE',
        documentId: doc.id,
        documentName: doc.original_name,
        targetUserId: share.recipient_id,
        targetUserEmail: share.recipient_email,
        permission: share.permission,
        ipAddress: getClientIp(req),
        details: { shareId: share.id },
      });
    });

    res.json({ ok: true, revokedAt: nowIso });
  });

  // Share-token access resolution (G2: authenticated, bound to recipient, fails immediately on revocation)
  function resolveTokenShare(
    token: string,
    user: AuthenticatedUser,
    endpoint: string,
    ip: string,
  ):
    | { ok: true; doc: DocumentRow; share: ShareRow; isOwner: boolean }
    | { ok: false; status: number; error: string } {
    const row = db
      .prepare('SELECT * FROM document_shares WHERE share_token = ?')
      .get(token) as ShareRow | undefined;

    if (!row) {
      return { ok: false, status: 403, error: 'Share link is invalid or has been revoked' };
    }

    const doc = db
      .prepare('SELECT * FROM documents WHERE id = ?')
      .get(row.document_id) as DocumentRow | undefined;

    if (!doc || doc.deleted_at !== null || row.revoked_at !== null) {
      appendAuditEntry(
        db,
        {
          actorId: user.id,
          actorEmail: user.email,
          action: 'ACCESS_DENIED',
          documentId: row.document_id,
          documentName: doc?.original_name ?? null,
          ipAddress: ip,
          details: { endpoint, reason: 'Revoked or deleted share token' },
        },
        true,
      );
      return { ok: false, status: 403, error: 'Share link has been revoked and is no longer active' };
    }

    const isOwner = doc.owner_id === user.id;
    if (!isOwner && row.recipient_id !== user.id) {
      appendAuditEntry(
        db,
        {
          actorId: user.id,
          actorEmail: user.email,
          action: 'ACCESS_DENIED',
          documentId: doc.id,
          documentName: doc.original_name,
          ipAddress: ip,
          details: { endpoint, reason: 'Share token belongs to another recipient' },
        },
        true,
      );
      return { ok: false, status: 403, error: 'Access denied: this share link belongs to another user' };
    }

    return { ok: true, doc, share: row, isOwner };
  }

  app.get('/api/shares/token/:token', authMiddleware, (req, res) => {
    const user = req.user!;
    const result = resolveTokenShare(
      String(req.params.token),
      user,
      'GET /api/shares/token/:token',
      getClientIp(req),
    );
    if (!result.ok) {
      res.status(result.status).json({ error: result.error });
      return;
    }

    const { doc, share, isOwner } = result;
    const owner = db
      .prepare('SELECT email, full_name FROM users WHERE id = ?')
      .get(doc.owner_id) as { email: string; full_name: string } | undefined;

    res.json({
      document: {
        id: doc.id,
        originalName: doc.original_name,
        mimeType: doc.mime_type,
        sizeBytes: doc.size_bytes,
        sha256: doc.sha256,
        createdAt: doc.created_at,
        ownerEmail: owner?.email ?? '',
        ownerName: owner?.full_name ?? '',
        permission: isOwner ? 'owner' : share.permission,
        canView: true,
        canDownload: isOwner || share.permission === 'download',
        canManage: isOwner,
      },
    });
  });

  app.get('/api/shares/token/:token/view', authMiddleware, (req, res) => {
    const user = req.user!;
    const ip = getClientIp(req);
    const result = resolveTokenShare(String(req.params.token), user, 'GET /api/shares/token/:token/view', ip);
    if (!result.ok) {
      res.status(result.status).json({ error: result.error });
      return;
    }

    const { doc, share, isOwner } = result;
    const filePath = resolveSafeUploadPath(uploadsDir, doc.storage_key);
    if (!fs.existsSync(filePath)) {
      res.status(404).json({ error: 'Document file missing on storage' });
      return;
    }

    appendAuditEntry(
      db,
      {
        actorId: user.id,
        actorEmail: user.email,
        action: 'VIEW',
        documentId: doc.id,
        documentName: doc.original_name,
        permission: isOwner ? 'owner' : share.permission,
        ipAddress: ip,
        details: { via: 'share_token' },
      },
      true,
    );

    res.setHeader('Content-Type', safeInlineMimeType(doc.mime_type));
    res.setHeader('Content-Disposition', buildContentDisposition('inline', doc.original_name));
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.sendFile(filePath);
  });

  app.get('/api/shares/token/:token/download', authMiddleware, (req, res) => {
    const user = req.user!;
    const ip = getClientIp(req);
    const result = resolveTokenShare(
      String(req.params.token),
      user,
      'GET /api/shares/token/:token/download',
      ip,
    );
    if (!result.ok) {
      res.status(result.status).json({ error: result.error });
      return;
    }

    const { doc, share, isOwner } = result;
    if (!isOwner && share.permission !== 'download') {
      appendAuditEntry(
        db,
        {
          actorId: user.id,
          actorEmail: user.email,
          action: 'ACCESS_DENIED',
          documentId: doc.id,
          documentName: doc.original_name,
          permission: share.permission,
          ipAddress: ip,
          details: { endpoint: 'GET /api/shares/token/:token/download', reason: 'View-only permission' },
        },
        true,
      );
      res.status(403).json({ error: 'Download forbidden: your permission level is view-only' });
      return;
    }

    const filePath = resolveSafeUploadPath(uploadsDir, doc.storage_key);
    if (!fs.existsSync(filePath)) {
      res.status(404).json({ error: 'Document file missing on storage' });
      return;
    }

    appendAuditEntry(
      db,
      {
        actorId: user.id,
        actorEmail: user.email,
        action: 'DOWNLOAD',
        documentId: doc.id,
        documentName: doc.original_name,
        permission: isOwner ? 'owner' : share.permission,
        ipAddress: ip,
        details: { via: 'share_token' },
      },
      true,
    );

    res.setHeader('Content-Type', doc.mime_type || 'application/octet-stream');
    res.setHeader('Content-Disposition', buildContentDisposition('attachment', doc.original_name));
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.sendFile(filePath);
  });

  // Audit Trail (G5: owner reads logs for their documents; admin reads all; strictly append-only)
  app.get('/api/audit', authMiddleware, (req, res) => {
    const user = req.user!;
    const actionFilter = typeof req.query.action === 'string' && req.query.action ? req.query.action : null;
    const documentIdFilter =
      typeof req.query.documentId === 'string' && req.query.documentId ? req.query.documentId : null;
    const rawLimit = Number(req.query.limit ?? 150);
    const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(Math.trunc(rawLimit), 1), 500) : 150;

    const conditions: string[] = [];
    const params: Array<string | number> = [];

    if (user.role !== 'admin') {
      conditions.push(
        `(a.document_id IN (SELECT id FROM documents WHERE owner_id = ?) OR (a.actor_id = ? AND a.action IN ('SIGNUP', 'LOGIN', 'LOGOUT')))`,
      );
      params.push(user.id, user.id);
    }

    if (actionFilter) {
      conditions.push('a.action = ?');
      params.push(actionFilter);
    }

    if (documentIdFilter) {
      conditions.push('a.document_id = ?');
      params.push(documentIdFilter);
    }

    const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
    params.push(limit);

    const rows = db
      .prepare(
        `SELECT a.*
         FROM audit_logs a
         ${whereClause}
         ORDER BY a.seq DESC
         LIMIT ?`,
      )
      .all(...params) as unknown as AuditRow[];

    res.json({
      entries: rows.map((r) => ({
        seq: r.seq,
        id: r.id,
        timestamp: r.timestamp,
        actorId: r.actor_id,
        actorEmail: r.actor_email,
        action: r.action,
        documentId: r.document_id,
        documentName: r.document_name,
        targetUserId: r.target_user_id,
        targetUserEmail: r.target_user_email,
        permission: r.permission,
        ipAddress: r.ip_address,
        details: JSON.parse(r.details || '{}'),
        prevHash: r.prev_hash,
        entryHash: r.entry_hash,
      })),
    });
  });

  // Verify tamper-evident hash chain across all audit logs
  app.get('/api/audit/verify', authMiddleware, (_req, res) => {
    const verification = verifyAuditChain(db);
    res.json(verification);
  });

  // Explicitly refuse any attempt to modify or delete audit logs via API
  app.all(['/api/audit', '/api/audit/*'], authMiddleware, (_req, res) => {
    res.status(405).json({ error: 'Audit log is append-only and cannot be modified or deleted' });
  });

  // Unknown API routes return JSON 404
  app.all('/api/*', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found' });
  });

  // Error handler
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    console.error('[TrustVault API Error]', err);
    if (!res.headersSent) {
      res.status(500).json({ error: 'Internal server error' });
    }
  });

  return {
    app,
    dbCtx,
    close: () => {
      dbCtx.close();
    },
  };
}
