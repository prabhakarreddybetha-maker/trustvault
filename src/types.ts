export interface User {
  id: string;
  email: string;
  fullName: string;
  role: 'user' | 'admin';
}

export interface OwnedDocument {
  id: string;
  originalName: string;
  mimeType: string;
  sizeBytes: number;
  sha256: string;
  createdAt: string;
  activeSharesCount: number;
  permission: 'owner';
}

export interface SharedDocument {
  id: string;
  originalName: string;
  mimeType: string;
  sizeBytes: number;
  sha256: string;
  createdAt: string;
  shareId: string;
  shareToken: string;
  permission: 'view' | 'download';
  sharedAt: string;
  shareUpdatedAt: string;
  ownerEmail: string;
  ownerName: string;
}

export interface DocumentDetail {
  id: string;
  originalName: string;
  mimeType: string;
  sizeBytes: number;
  sha256: string;
  createdAt: string;
  ownerEmail: string;
  ownerName: string;
  permission: 'owner' | 'view' | 'download';
  canView: boolean;
  canDownload: boolean;
  canManage: boolean;
}

export interface ShareRecord {
  id: string;
  recipientId: string;
  recipientEmail: string;
  recipientName: string;
  permission: 'view' | 'download';
  shareToken: string | null;
  createdAt: string;
  updatedAt: string;
  revokedAt: string | null;
}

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

export interface AuditEntry {
  seq: number;
  id: string;
  timestamp: string;
  actorId: string | null;
  actorEmail: string;
  action: AuditAction;
  documentId: string | null;
  documentName: string | null;
  targetUserId: string | null;
  targetUserEmail: string | null;
  permission: string | null;
  ipAddress: string | null;
  details: Record<string, unknown>;
  prevHash: string;
  entryHash: string;
}

export interface AuditVerification {
  valid: boolean;
  totalEntries: number;
  headHash: string;
  brokenAtSeq: number | null;
  reason: string | null;
}
