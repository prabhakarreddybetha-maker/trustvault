import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';

export const GENESIS_HASH = '0'.repeat(64);

export type AuditAction =
  | 'SIGNUP'
  | 'LOGIN'
  | 'LOGIN_FAILED'
  | 'LOGOUT'
  | 'UPLOAD'
  | 'SHARE'
  | 'REVOKE'
  | 'VIEW'
  | 'DOWNLOAD'
  | 'DELETE'
  | 'ACCESS_DENIED';

export interface AuditEntryInput {
  actorId: string | null;
  actorEmail: string;
  action: AuditAction;
  documentId?: string | null;
  documentName?: string | null;
  targetUserId?: string | null;
  targetUserEmail?: string | null;
  permission?: string | null;
  ipAddress?: string | null;
  details?: Record<string, unknown>;
}

export interface AuditRow {
  seq: number;
  id: string;
  timestamp: string;
  actor_id: string | null;
  actor_email: string;
  action: AuditAction;
  document_id: string | null;
  document_name: string | null;
  target_user_id: string | null;
  target_user_email: string | null;
  permission: string | null;
  ip_address: string | null;
  details: string;
  prev_hash: string;
  entry_hash: string;
}

export interface AuditVerificationResult {
  valid: boolean;
  totalEntries: number;
  headHash: string;
  brokenAtSeq: number | null;
  reason: string | null;
}

export function computeAuditHash(fields: {
  seq: number;
  id: string;
  timestamp: string;
  actorId: string | null;
  actorEmail: string;
  action: string;
  documentId: string | null;
  documentName: string | null;
  targetUserId: string | null;
  targetUserEmail: string | null;
  permission: string | null;
  ipAddress: string | null;
  details: string;
  prevHash: string;
}): string {
  const canonical = JSON.stringify([
    fields.seq,
    fields.id,
    fields.timestamp,
    fields.actorId ?? null,
    fields.actorEmail,
    fields.action,
    fields.documentId ?? null,
    fields.documentName ?? null,
    fields.targetUserId ?? null,
    fields.targetUserEmail ?? null,
    fields.permission ?? null,
    fields.ipAddress ?? null,
    fields.details,
    fields.prevHash,
  ]);
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

/**
 * Appends a single tamper-evident entry to audit_logs.
 * Must be called inside an active BEGIN IMMEDIATE transaction when bundled with a mutation,
 * or with manageTransaction = true for standalone events (e.g. VIEW/DOWNLOAD/LOGIN_FAILED).
 */
export function appendAuditEntry(
  db: DatabaseSync,
  input: AuditEntryInput,
  manageTransaction = false,
): AuditRow {
  const insert = () => {
    const last = db
      .prepare('SELECT seq, entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1')
      .get() as { seq: number; entry_hash: string } | undefined;

    const seq = last ? last.seq + 1 : 1;
    const prevHash = last ? last.entry_hash : GENESIS_HASH;
    const id = crypto.randomUUID();
    const timestamp = new Date().toISOString();
    const details = JSON.stringify(input.details ?? {});

    const entryHash = computeAuditHash({
      seq,
      id,
      timestamp,
      actorId: input.actorId,
      actorEmail: input.actorEmail,
      action: input.action,
      documentId: input.documentId ?? null,
      documentName: input.documentName ?? null,
      targetUserId: input.targetUserId ?? null,
      targetUserEmail: input.targetUserEmail ?? null,
      permission: input.permission ?? null,
      ipAddress: input.ipAddress ?? null,
      details,
      prevHash,
    });

    db.prepare(
      `INSERT INTO audit_logs (
        seq, id, timestamp, actor_id, actor_email, action,
        document_id, document_name, target_user_id, target_user_email,
        permission, ip_address, details, prev_hash, entry_hash
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      seq,
      id,
      timestamp,
      input.actorId,
      input.actorEmail,
      input.action,
      input.documentId ?? null,
      input.documentName ?? null,
      input.targetUserId ?? null,
      input.targetUserEmail ?? null,
      input.permission ?? null,
      input.ipAddress ?? null,
      details,
      prevHash,
      entryHash,
    );

    return {
      seq,
      id,
      timestamp,
      actor_id: input.actorId,
      actor_email: input.actorEmail,
      action: input.action,
      document_id: input.documentId ?? null,
      document_name: input.documentName ?? null,
      target_user_id: input.targetUserId ?? null,
      target_user_email: input.targetUserEmail ?? null,
      permission: input.permission ?? null,
      ip_address: input.ipAddress ?? null,
      details,
      prev_hash: prevHash,
      entry_hash: entryHash,
    };
  };

  if (!manageTransaction) {
    return insert();
  }

  db.exec('BEGIN IMMEDIATE;');
  try {
    const row = insert();
    db.exec('COMMIT;');
    return row;
  } catch (err) {
    try {
      db.exec('ROLLBACK;');
    } catch {
      // Ignore rollback errors
    }
    throw err;
  }
}

export function verifyAuditChain(db: DatabaseSync): AuditVerificationResult {
  const rows = db.prepare('SELECT * FROM audit_logs ORDER BY seq ASC').all() as unknown as AuditRow[];

  let expectedSeq = 1;
  let expectedPrevHash = GENESIS_HASH;

  for (const row of rows) {
    if (row.seq !== expectedSeq) {
      return {
        valid: false,
        totalEntries: rows.length,
        headHash: rows[rows.length - 1]?.entry_hash ?? GENESIS_HASH,
        brokenAtSeq: expectedSeq,
        reason: `Sequence gap detected: expected #${expectedSeq}, found #${row.seq}`,
      };
    }

    if (row.prev_hash !== expectedPrevHash) {
      return {
        valid: false,
        totalEntries: rows.length,
        headHash: rows[rows.length - 1]?.entry_hash ?? GENESIS_HASH,
        brokenAtSeq: row.seq,
        reason: `Previous hash mismatch at sequence #${row.seq}`,
      };
    }

    const expectedHash = computeAuditHash({
      seq: row.seq,
      id: row.id,
      timestamp: row.timestamp,
      actorId: row.actor_id,
      actorEmail: row.actor_email,
      action: row.action,
      documentId: row.document_id,
      documentName: row.document_name,
      targetUserId: row.target_user_id,
      targetUserEmail: row.target_user_email,
      permission: row.permission,
      ipAddress: row.ip_address,
      details: row.details,
      prevHash: row.prev_hash,
    });

    if (row.entry_hash !== expectedHash) {
      return {
        valid: false,
        totalEntries: rows.length,
        headHash: rows[rows.length - 1]?.entry_hash ?? GENESIS_HASH,
        brokenAtSeq: row.seq,
        reason: `Entry hash mismatch at sequence #${row.seq}`,
      };
    }

    expectedSeq += 1;
    expectedPrevHash = row.entry_hash;
  }

  return {
    valid: true,
    totalEntries: rows.length,
    headHash: expectedPrevHash,
    brokenAtSeq: null,
    reason: null,
  };
}
