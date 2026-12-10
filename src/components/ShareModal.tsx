import React, { useEffect, useState } from 'react';
import { Check, Copy, Trash2, UserPlus, X } from 'lucide-react';
import { apiFetch, ApiError, formatTimestamp } from '../api.ts';
import type { OwnedDocument, ShareRecord } from '../types.ts';

interface ShareModalProps {
  document: OwnedDocument;
  onClose: () => void;
  onChanged: () => void;
}

interface UserSuggestion {
  id: string;
  email: string;
  fullName: string;
}

export function ShareModal({ document: doc, onClose, onChanged }: ShareModalProps) {
  const [shares, setShares] = useState<ShareRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [recipientEmail, setRecipientEmail] = useState('');
  const [suggestions, setSuggestions] = useState<UserSuggestion[]>([]);
  const [permission, setPermission] = useState<'view' | 'download'>('view');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  async function loadShares() {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{ shares: ShareRecord[] }>(`/api/documents/${doc.id}/shares`);
      setShares(res.shares);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load access list.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadShares();
  }, [doc.id]);

  useEffect(() => {
    const q = recipientEmail.trim();
    if (q.length < 2) {
      setSuggestions([]);
      return;
    }
    const timer = setTimeout(() => {
      apiFetch<{ users: UserSuggestion[] }>(`/api/users/search?q=${encodeURIComponent(q)}`)
        .then((res) => setSuggestions(res.users))
        .catch(() => setSuggestions([]));
    }, 180);
    return () => clearTimeout(timer);
  }, [recipientEmail]);

  async function handleGrantShare(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await apiFetch(`/api/documents/${doc.id}/shares`, {
        method: 'POST',
        body: JSON.stringify({ recipientEmail, permission }),
      });
      setRecipientEmail('');
      setSuggestions([]);
      await loadShares();
      onChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to grant access.');
    } finally {
      setSubmitting(false);
    }
  }

  async function handlePermissionChange(shareId: string, nextPermission: 'view' | 'download') {
    setError(null);
    try {
      await apiFetch(`/api/documents/${doc.id}/shares/${shareId}`, {
        method: 'PATCH',
        body: JSON.stringify({ permission: nextPermission }),
      });
      await loadShares();
      onChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to update permission.');
    }
  }

  async function handleRevoke(shareId: string) {
    setError(null);
    try {
      await apiFetch(`/api/documents/${doc.id}/shares/${shareId}`, {
        method: 'DELETE',
      });
      await loadShares();
      onChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to revoke access.');
    }
  }

  function handleCopyLink(share: ShareRecord) {
    if (!share.shareToken) return;
    const url = `${window.location.origin}/?shareToken=${share.shareToken}`;
    navigator.clipboard.writeText(url).then(() => {
      setCopiedId(share.id);
      setTimeout(() => setCopiedId(null), 1800);
    });
  }

  const activeShares = shares.filter((s) => !s.revokedAt);
  const revokedShares = shares.filter((s) => Boolean(s.revokedAt));

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-[1px] flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="share-modal-title"
    >
      <div className="bg-white border border-slate-200 rounded-xl w-full max-w-2xl max-h-[90vh] flex flex-col shadow-lg">
        <div className="flex items-start justify-between gap-4 px-6 py-5 border-b border-slate-200">
          <div className="min-w-0">
            <h2 id="share-modal-title" className="text-lg font-semibold text-slate-900 truncate">
              Manage Access — {doc.originalName}
            </h2>
            <p className="mt-1 text-xs text-slate-500 font-mono tabular-nums truncate">
              Document ID: {doc.id}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close share dialog"
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 hover:bg-slate-100 transition-colors shrink-0"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-6 overflow-y-auto space-y-6">
          {error && (
            <div role="alert" className="rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-700">
              {error}
            </div>
          )}

          <form onSubmit={handleGrantShare} className="space-y-3">
            <label htmlFor="share-recipient-email" className="block text-sm font-medium text-slate-900">
              Share with a colleague
            </label>
            <div className="flex flex-col sm:flex-row gap-2.5">
              <div className="relative flex-1">
                <input
                  id="share-recipient-email"
                  type="email"
                  required
                  value={recipientEmail}
                  onChange={(e) => setRecipientEmail(e.target.value)}
                  placeholder="colleague@company.com"
                  className="w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600 focus:border-blue-600"
                />
                {suggestions.length > 0 && (
                  <div className="absolute left-0 right-0 top-full mt-1 z-20 bg-white border border-slate-200 rounded-lg shadow-md divide-y divide-slate-100">
                    {suggestions.map((u) => (
                      <button
                        key={u.id}
                        type="button"
                        onClick={() => {
                          setRecipientEmail(u.email);
                          setSuggestions([]);
                        }}
                        className="w-full text-left px-3.5 py-2 text-sm hover:bg-slate-50 flex items-center justify-between gap-2"
                      >
                        <span className="font-medium text-slate-900 truncate">{u.fullName}</span>
                        <span className="text-xs text-slate-500 font-mono truncate">{u.email}</span>
                      </button>
                    ))}
                  </div>
                )}
              </div>

              <select
                aria-label="Permission level"
                value={permission}
                onChange={(e) => setPermission(e.target.value as 'view' | 'download')}
                className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600"
              >
                <option value="view">View Only</option>
                <option value="download">View & Download</option>
              </select>

              <button
                type="submit"
                disabled={submitting}
                className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-sm font-medium text-white bg-blue-700 rounded-lg hover:bg-blue-800 disabled:opacity-60 transition-colors whitespace-nowrap shrink-0"
              >
                <UserPlus className="w-4 h-4" />
                {submitting ? 'Granting...' : 'Grant Access'}
              </button>
            </div>
            <p className="text-xs text-slate-500">
              View Only prevents downloading via both the interface and direct API endpoints. Revoking takes effect immediately.
            </p>
          </form>

          <div className="border-t border-slate-200 pt-5">
            <h3 className="text-sm font-semibold text-slate-900 mb-3">
              Active Recipients ({activeShares.length})
            </h3>
            {loading ? (
              <div className="space-y-2">
                <div className="h-12 bg-slate-100 rounded-lg animate-pulse" />
                <div className="h-12 bg-slate-100 rounded-lg animate-pulse" />
              </div>
            ) : activeShares.length === 0 ? (
              <p className="text-sm text-slate-500 py-4 border border-slate-200 rounded-lg px-4 bg-slate-50">
                Private — only you can access this document right now.
              </p>
            ) : (
              <div className="divide-y divide-slate-200 border border-slate-200 rounded-lg">
                {activeShares.map((s) => (
                  <div
                    key={s.id}
                    className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-4 py-3"
                  >
                    <div className="min-w-0">
                      <p className="text-sm font-medium text-slate-900 truncate">{s.recipientName}</p>
                      <p className="text-xs text-slate-500 truncate">
                        {s.recipientEmail} · Shared {formatTimestamp(s.createdAt)}
                      </p>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <select
                        aria-label={`Permission for ${s.recipientEmail}`}
                        value={s.permission}
                        onChange={(e) =>
                          handlePermissionChange(s.id, e.target.value as 'view' | 'download')
                        }
                        className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-800 focus:outline-none focus:ring-2 focus:ring-blue-600"
                      >
                        <option value="view">View Only</option>
                        <option value="download">View & Download</option>
                      </select>

                      <button
                        type="button"
                        onClick={() => handleCopyLink(s)}
                        title="Copy authenticated share link"
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
                      >
                        {copiedId === s.id ? (
                          <>
                            <Check className="w-3.5 h-3.5 text-emerald-600" />
                            Copied
                          </>
                        ) : (
                          <>
                            <Copy className="w-3.5 h-3.5" />
                            Copy Link
                          </>
                        )}
                      </button>

                      <button
                        type="button"
                        onClick={() => handleRevoke(s.id)}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-red-700 bg-white border border-red-200 rounded-md hover:bg-red-50 transition-colors whitespace-nowrap shrink-0"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                        Revoke
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {revokedShares.length > 0 && (
            <div className="border-t border-slate-200 pt-5">
              <h3 className="text-sm font-semibold text-slate-900 mb-3">
                Revoked History ({revokedShares.length})
              </h3>
              <div className="divide-y divide-slate-200 border border-slate-200 rounded-lg bg-slate-50">
                {revokedShares.map((s) => (
                  <div key={s.id} className="flex items-center justify-between gap-3 px-4 py-2.5 text-xs">
                    <div className="min-w-0">
                      <span className="font-medium text-slate-700">{s.recipientEmail}</span>
                      <span className="text-slate-400 mx-1.5">·</span>
                      <span className="text-slate-500">
                        Previously {s.permission === 'download' ? 'View & Download' : 'View Only'}
                      </span>
                    </div>
                    <span className="text-red-700 font-mono tabular-nums shrink-0">
                      Revoked {s.revokedAt ? formatTimestamp(s.revokedAt) : ''}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
