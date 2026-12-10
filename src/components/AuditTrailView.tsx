import React, { useEffect, useState } from 'react';
import { AlertTriangle, RefreshCw, ShieldCheck } from 'lucide-react';
import { apiFetch, ApiError, formatTimestamp } from '../api.ts';
import type { AuditAction, AuditEntry, AuditVerification } from '../types.ts';

interface AuditTrailViewProps {
  userRole: 'user' | 'admin';
  refreshSignal: number;
}

const ACTION_OPTIONS: Array<{ value: '' | AuditAction; label: string }> = [
  { value: '', label: 'All Actions' },
  { value: 'UPLOAD', label: 'Uploads' },
  { value: 'SHARE', label: 'Shares' },
  { value: 'REVOKE', label: 'Revocations' },
  { value: 'VIEW', label: 'Views' },
  { value: 'DOWNLOAD', label: 'Downloads' },
  { value: 'DELETE', label: 'Deletions' },
  { value: 'ACCESS_DENIED', label: 'Denied Attempts' },
  { value: 'LOGIN', label: 'Logins' },
];

function actionStyle(action: AuditAction): string {
  switch (action) {
    case 'REVOKE':
    case 'DELETE':
    case 'ACCESS_DENIED':
    case 'LOGIN_FAILED':
      return 'text-red-700 font-semibold';
    case 'SHARE':
    case 'VIEW':
      return 'text-amber-700 font-semibold';
    case 'UPLOAD':
    case 'DOWNLOAD':
    case 'LOGIN':
    case 'SIGNUP':
      return 'text-emerald-700 font-semibold';
    default:
      return 'text-slate-700 font-semibold';
  }
}

export function AuditTrailView({ userRole, refreshSignal }: AuditTrailViewProps) {
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [actionFilter, setActionFilter] = useState<'' | AuditAction>('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [verification, setVerification] = useState<AuditVerification | null>(null);
  const [verifying, setVerifying] = useState(false);

  async function loadAudit() {
    setLoading(true);
    setError(null);
    try {
      const qs = new URLSearchParams();
      if (actionFilter) qs.set('action', actionFilter);
      qs.set('limit', '200');
      const res = await apiFetch<{ entries: AuditEntry[] }>(`/api/audit?${qs.toString()}`);
      setEntries(res.entries);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load audit trail.');
    } finally {
      setLoading(false);
    }
  }

  async function verifyIntegrity() {
    setVerifying(true);
    try {
      const res = await apiFetch<AuditVerification>('/api/audit/verify');
      setVerification(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to verify hash chain.');
    } finally {
      setVerifying(false);
    }
  }

  useEffect(() => {
    loadAudit();
    verifyIntegrity();
  }, [actionFilter, refreshSignal]);

  return (
    <div className="space-y-5">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 bg-white border border-slate-200 rounded-xl p-4">
        <div className="flex items-start gap-3">
          <div
            className={`w-9 h-9 rounded-lg flex items-center justify-center shrink-0 ${
              verification?.valid === false
                ? 'bg-red-50 text-red-700'
                : 'bg-emerald-50 text-emerald-700'
            }`}
          >
            {verification?.valid === false ? (
              <AlertTriangle className="w-5 h-5" />
            ) : (
              <ShieldCheck className="w-5 h-5" />
            )}
          </div>
          <div className="min-w-0">
            <p className="text-sm font-semibold text-slate-900">
              {verification
                ? verification.valid
                  ? 'Audit Chain Integrity Verified'
                  : `Tampering Detected at Sequence #${verification.brokenAtSeq}`
                : 'Append-Only Cryptographic Audit Ledger'}
            </p>
            <p className="mt-0.5 text-xs text-slate-600 font-mono tabular-nums truncate">
              {verification
                ? verification.valid
                  ? `${verification.totalEntries} sequential entries · Head SHA-256: ${verification.headHash.slice(0, 16)}...`
                  : verification.reason
                : 'Checking SHA-256 hash chain...'}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2.5 shrink-0">
          <select
            aria-label="Filter audit actions"
            value={actionFilter}
            onChange={(e) => setActionFilter(e.target.value as '' | AuditAction)}
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-800 focus:outline-none focus:ring-2 focus:ring-blue-600"
          >
            {ACTION_OPTIONS.map((opt) => (
              <option key={opt.label} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>

          <button
            type="button"
            onClick={() => {
              loadAudit();
              verifyIntegrity();
            }}
            disabled={verifying}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${verifying ? 'animate-spin' : ''}`} />
            Verify Chain
          </button>
        </div>
      </div>

      <p className="text-xs text-slate-500">
        {userRole === 'admin'
          ? 'Administrator view: showing all workspace security events.'
          : 'Owner view: showing events on documents you own and your account authentication activity.'}{' '}
        Entries are append-only and cannot be edited or removed.
      </p>

      {error && (
        <div role="alert" className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700">
          {error}
        </div>
      )}

      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                <th className="py-3 px-4 whitespace-nowrap">Seq</th>
                <th className="py-3 px-4 whitespace-nowrap">Timestamp</th>
                <th className="py-3 px-4 whitespace-nowrap">Actor</th>
                <th className="py-3 px-4 whitespace-nowrap">Action</th>
                <th className="py-3 px-4 whitespace-nowrap">Document</th>
                <th className="py-3 px-4 whitespace-nowrap">Target / Permission</th>
                <th className="py-3 px-4 whitespace-nowrap">Entry SHA-256</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 text-xs">
              {loading ? (
                Array.from({ length: 5 }).map((_, i) => (
                  <tr key={i}>
                    <td colSpan={7} className="py-3.5 px-4">
                      <div className="h-4 bg-slate-100 rounded animate-pulse" />
                    </td>
                  </tr>
                ))
              ) : entries.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-10 px-4 text-center text-sm text-slate-500">
                    No matching audit events recorded yet.
                  </td>
                </tr>
              ) : (
                entries.map((entry) => (
                  <tr key={entry.id} className="hover:bg-slate-50/70 transition-colors">
                    <td className="py-3 px-4 font-mono tabular-nums text-slate-500 whitespace-nowrap">
                      #{entry.seq}
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums text-slate-600 whitespace-nowrap">
                      {formatTimestamp(entry.timestamp)}
                    </td>
                    <td className="py-3 px-4 text-slate-900 font-medium whitespace-nowrap">
                      {entry.actorEmail}
                    </td>
                    <td className={`py-3 px-4 font-mono whitespace-nowrap ${actionStyle(entry.action)}`}>
                      {entry.action}
                    </td>
                    <td className="py-3 px-4 text-slate-700 max-w-[220px] truncate">
                      {entry.documentName ? (
                        <span title={entry.documentId ?? undefined}>{entry.documentName}</span>
                      ) : (
                        <span className="text-slate-400">—</span>
                      )}
                    </td>
                    <td className="py-3 px-4 text-slate-600 whitespace-nowrap">
                      {entry.targetUserEmail ? (
                        <span>
                          {entry.targetUserEmail}
                          {entry.permission ? ` · ${entry.permission}` : ''}
                        </span>
                      ) : entry.permission ? (
                        <span>{entry.permission}</span>
                      ) : typeof entry.details?.reason === 'string' ? (
                        <span className="text-red-700">{entry.details.reason}</span>
                      ) : (
                        <span className="text-slate-400">—</span>
                      )}
                    </td>
                    <td
                      className="py-3 px-4 font-mono tabular-nums text-slate-500 whitespace-nowrap"
                      title={`Prev: ${entry.prevHash}\nHash: ${entry.entryHash}`}
                    >
                      {entry.entryHash.slice(0, 12)}...
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
