import React, { useEffect, useMemo, useState } from 'react';
import {
  Download,
  Eye,
  FileText,
  FolderLock,
  History,
  LogOut,
  Menu,
  Plus,
  Search,
  Share2,
  ShieldCheck,
  Trash2,
  Users,
  X,
} from 'lucide-react';
import { apiFetch, ApiError, formatBytes, formatTimestamp } from './api.ts';
import { AuditTrailView } from './components/AuditTrailView.tsx';
import { AuthScreen } from './components/AuthScreen.tsx';
import { DocumentViewerModal } from './components/DocumentViewerModal.tsx';
import { ShareModal } from './components/ShareModal.tsx';
import { UploadModal } from './components/UploadModal.tsx';
import type { OwnedDocument, SharedDocument, User } from './types.ts';

type NavTab = 'owned' | 'shared' | 'audit';

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [authChecked, setAuthChecked] = useState(false);

  const [activeTab, setActiveTab] = useState<NavTab>('owned');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [ownedDocs, setOwnedDocs] = useState<OwnedDocument[]>([]);
  const [sharedDocs, setSharedDocs] = useState<SharedDocument[]>([]);
  const [docsLoading, setDocsLoading] = useState(false);
  const [docsError, setDocsError] = useState<string | null>(null);

  const [searchQuery, setSearchQuery] = useState('');
  const [sharedFilter, setSharedFilter] = useState<'all' | 'view' | 'download'>('all');
  const [directLookupInput, setDirectLookupInput] = useState('');

  const [uploadOpen, setUploadOpen] = useState(false);
  const [shareTarget, setShareTarget] = useState<OwnedDocument | null>(null);
  const [viewerTarget, setViewerTarget] = useState<{
    documentId?: string;
    shareToken?: string;
  } | null>(null);

  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [auditRefreshSignal, setAuditRefreshSignal] = useState(0);
  const [pendingShareToken, setPendingShareToken] = useState<string | null>(() => {
    const params = new URLSearchParams(window.location.search);
    return params.get('shareToken');
  });

  useEffect(() => {
    apiFetch<{ user: User }>('/api/auth/me')
      .then((res) => setUser(res.user))
      .catch(() => setUser(null))
      .finally(() => setAuthChecked(true));
  }, []);

  async function loadDocuments() {
    if (!user) return;
    setDocsLoading(true);
    setDocsError(null);
    try {
      const res = await apiFetch<{ owned: OwnedDocument[]; sharedWithMe: SharedDocument[] }>(
        '/api/documents',
      );
      setOwnedDocs(res.owned);
      setSharedDocs(res.sharedWithMe);
    } catch (err) {
      setDocsError(err instanceof ApiError ? err.message : 'Unable to load documents.');
    } finally {
      setDocsLoading(false);
    }
  }

  useEffect(() => {
    if (user) {
      loadDocuments();
      if (pendingShareToken) {
        setViewerTarget({ shareToken: pendingShareToken });
        setPendingShareToken(null);
        const url = new URL(window.location.href);
        url.searchParams.delete('shareToken');
        window.history.replaceState({}, '', url.toString());
      }
    }
  }, [user]);

  async function handleLogout() {
    try {
      await apiFetch('/api/auth/logout', { method: 'POST' });
    } catch {
      // Clear local state regardless
    }
    setUser(null);
    setOwnedDocs([]);
    setSharedDocs([]);
    setViewerTarget(null);
    setShareTarget(null);
  }

  async function handleDownloadDocument(docId: string, originalName: string) {
    setDocsError(null);
    try {
      const res = await fetch(`/api/documents/${encodeURIComponent(docId)}/download`, {
        credentials: 'include',
        headers: { 'X-Requested-With': 'TrustVault' },
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as { error?: string };
        setDocsError(body.error || `Download refused (${res.status})`);
        return;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = originalName;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setAuditRefreshSignal((n) => n + 1);
    } catch {
      setDocsError('Download request failed.');
    }
  }

  async function handleDeleteDocument(docId: string) {
    setDocsError(null);
    try {
      await apiFetch(`/api/documents/${encodeURIComponent(docId)}`, { method: 'DELETE' });
      setConfirmDeleteId(null);
      await loadDocuments();
      setAuditRefreshSignal((n) => n + 1);
    } catch (err) {
      setDocsError(err instanceof ApiError ? err.message : 'Unable to delete document.');
    }
  }

  function handleOpenDirectLookup(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = directLookupInput.trim();
    if (!trimmed) return;

    // Support pasting full URL with ?shareToken=... or raw token / UUID document ID
    try {
      if (trimmed.startsWith('http://') || trimmed.startsWith('https://')) {
        const parsed = new URL(trimmed);
        const token = parsed.searchParams.get('shareToken');
        if (token) {
          setViewerTarget({ shareToken: token });
          return;
        }
      }
    } catch {
      // Fall through to raw check
    }

    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(trimmed)) {
      setViewerTarget({ documentId: trimmed });
    } else {
      setViewerTarget({ shareToken: trimmed });
    }
  }

  const filteredOwned = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return ownedDocs;
    return ownedDocs.filter(
      (d) => d.originalName.toLowerCase().includes(q) || d.id.toLowerCase().includes(q),
    );
  }, [ownedDocs, searchQuery]);

  const filteredShared = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return sharedDocs.filter((d) => {
      if (sharedFilter !== 'all' && d.permission !== sharedFilter) return false;
      if (!q) return true;
      return (
        d.originalName.toLowerCase().includes(q) ||
        d.ownerEmail.toLowerCase().includes(q) ||
        d.id.toLowerCase().includes(q)
      );
    });
  }, [sharedDocs, sharedFilter, searchQuery]);

  if (!authChecked) {
    return (
      <div className="min-h-screen bg-slate-50 flex items-center justify-center text-sm text-slate-500">
        Verifying session...
      </div>
    );
  }

  if (!user) {
    return (
      <AuthScreen
        onAuthenticated={(loggedInUser) => {
          setUser(loggedInUser);
        }}
      />
    );
  }

  const sectionTitle =
    activeTab === 'owned'
      ? 'My Documents'
      : activeTab === 'shared'
        ? 'Shared With Me'
        : 'Audit Trail';

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex">
      {/* Mobile Sidebar Backdrop */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 z-30 bg-slate-900/40 lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-[248px] bg-white border-r border-slate-200 flex flex-col transition-transform duration-200 lg:static lg:translate-x-0 ${
          mobileMenuOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="h-16 px-5 border-b border-slate-200 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-slate-900 text-white flex items-center justify-center shrink-0">
              <ShieldCheck className="w-4 h-4" />
            </div>
            <span className="text-base font-bold tracking-tight text-slate-900 whitespace-nowrap">
              TrustVault
            </span>
          </div>
          <button
            type="button"
            onClick={() => setMobileMenuOpen(false)}
            aria-label="Close navigation menu"
            className="lg:hidden p-1.5 rounded-lg text-slate-500 hover:bg-slate-100"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav className="flex-1 p-3 space-y-1">
          <button
            type="button"
            onClick={() => {
              setActiveTab('owned');
              setMobileMenuOpen(false);
            }}
            className={`w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-sm font-medium transition-colors whitespace-nowrap ${
              activeTab === 'owned'
                ? 'bg-slate-900 text-white'
                : 'text-slate-700 hover:bg-slate-100 hover:text-slate-900'
            }`}
          >
            <span className="flex items-center gap-2.5">
              <FolderLock className="w-4 h-4 shrink-0" />
              My Documents
            </span>
            <span
              className={`font-mono tabular-nums text-xs ${
                activeTab === 'owned' ? 'text-slate-300' : 'text-slate-500'
              }`}
            >
              {ownedDocs.length}
            </span>
          </button>

          <button
            type="button"
            onClick={() => {
              setActiveTab('shared');
              setMobileMenuOpen(false);
            }}
            className={`w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-sm font-medium transition-colors whitespace-nowrap ${
              activeTab === 'shared'
                ? 'bg-slate-900 text-white'
                : 'text-slate-700 hover:bg-slate-100 hover:text-slate-900'
            }`}
          >
            <span className="flex items-center gap-2.5">
              <Users className="w-4 h-4 shrink-0" />
              Shared With Me
            </span>
            <span
              className={`font-mono tabular-nums text-xs ${
                activeTab === 'shared' ? 'text-slate-300' : 'text-slate-500'
              }`}
            >
              {sharedDocs.length}
            </span>
          </button>

          <button
            type="button"
            onClick={() => {
              setActiveTab('audit');
              setMobileMenuOpen(false);
            }}
            className={`w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-sm font-medium transition-colors whitespace-nowrap ${
              activeTab === 'audit'
                ? 'bg-slate-900 text-white'
                : 'text-slate-700 hover:bg-slate-100 hover:text-slate-900'
            }`}
          >
            <span className="flex items-center gap-2.5">
              <History className="w-4 h-4 shrink-0" />
              Audit Trail
            </span>
          </button>
        </nav>

        <div className="p-4 border-t border-slate-200 space-y-3">
          <div className="min-w-0">
            <p className="text-sm font-semibold text-slate-900 truncate">{user.fullName}</p>
            <p className="text-xs text-slate-500 truncate">
              {user.email} · {user.role === 'admin' ? 'Admin' : 'Member'}
            </p>
          </div>
          <button
            type="button"
            onClick={handleLogout}
            className="w-full flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 transition-colors whitespace-nowrap"
          >
            <LogOut className="w-3.5 h-3.5" />
            Sign Out
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-16 bg-white border-b border-slate-200 px-6 flex items-center justify-between gap-8">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-2 -ml-2 rounded-lg text-slate-600 hover:bg-slate-100"
            >
              <Menu className="w-5 h-5" />
            </button>
            <h1 className="text-lg font-semibold text-slate-900 truncate">{sectionTitle}</h1>
          </div>

          <button
            type="button"
            onClick={() => setUploadOpen(true)}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-blue-700 rounded-lg hover:bg-blue-800 transition-colors whitespace-nowrap shrink-0"
          >
            <Plus className="w-4 h-4" />
            Upload Document
          </button>
        </header>

        <main className="flex-1 p-6 max-w-6xl w-full mx-auto">
          {docsError && (
            <div
              role="alert"
              className="mb-5 flex items-center justify-between gap-3 rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700"
            >
              <span>{docsError}</span>
              <button
                type="button"
                onClick={() => setDocsError(null)}
                className="text-xs font-medium underline shrink-0"
              >
                Dismiss
              </button>
            </div>
          )}

          {activeTab === 'owned' && (
            <div className="space-y-5">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="relative w-full sm:max-w-xs">
                  <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <input
                    type="search"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Filter owned documents or ID..."
                    className="w-full rounded-lg border border-slate-300 bg-white pl-9 pr-3.5 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>
                <p className="text-xs text-slate-500 font-mono tabular-nums">
                  {filteredOwned.length} {filteredOwned.length === 1 ? 'document' : 'documents'} · Private by default
                </p>
              </div>

              <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                        <th className="py-3 px-4 whitespace-nowrap">Document</th>
                        <th className="py-3 px-4 whitespace-nowrap">Size</th>
                        <th className="py-3 px-4 whitespace-nowrap">Uploaded</th>
                        <th className="py-3 px-4 whitespace-nowrap">Sharing</th>
                        <th className="py-3 px-4 text-right whitespace-nowrap">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 text-sm">
                      {docsLoading ? (
                        Array.from({ length: 4 }).map((_, i) => (
                          <tr key={i}>
                            <td colSpan={5} className="py-4 px-4">
                              <div className="h-4 bg-slate-100 rounded animate-pulse" />
                            </td>
                          </tr>
                        ))
                      ) : filteredOwned.length === 0 ? (
                        <tr>
                          <td colSpan={5} className="py-12 px-4 text-center">
                            <FileText className="w-8 h-8 text-slate-300 mx-auto mb-2.5" />
                            <p className="text-sm font-medium text-slate-900">
                              {searchQuery ? 'No matching owned documents' : 'No confidential documents yet'}
                            </p>
                            <p className="mt-1 text-xs text-slate-500">
                              {searchQuery
                                ? 'Try clearing your search filter.'
                                : 'Upload a file to store it privately and control exactly who can view or download it.'}
                            </p>
                            {!searchQuery && (
                              <button
                                type="button"
                                onClick={() => setUploadOpen(true)}
                                className="mt-4 inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-blue-700 rounded-lg hover:bg-blue-800 transition-colors"
                              >
                                <Plus className="w-3.5 h-3.5" />
                                Upload First Document
                              </button>
                            )}
                          </td>
                        </tr>
                      ) : (
                        filteredOwned.map((doc) => (
                          <tr key={doc.id} className="hover:bg-slate-50/70 transition-colors">
                            <td className="py-3.5 px-4 min-w-[240px]">
                              <p className="font-medium text-slate-900 truncate max-w-xs">
                                {doc.originalName}
                              </p>
                              <p className="text-xs text-slate-500 font-mono tabular-nums truncate max-w-xs">
                                {doc.id} · {doc.mimeType}
                              </p>
                            </td>
                            <td className="py-3.5 px-4 text-xs font-mono tabular-nums text-slate-600 whitespace-nowrap">
                              {formatBytes(doc.sizeBytes)}
                            </td>
                            <td className="py-3.5 px-4 text-xs font-mono tabular-nums text-slate-600 whitespace-nowrap">
                              {formatTimestamp(doc.createdAt)}
                            </td>
                            <td className="py-3.5 px-4 text-xs whitespace-nowrap">
                              {doc.activeSharesCount === 0 ? (
                                <span className="text-slate-600">Private (Owner Only)</span>
                              ) : (
                                <span className="text-emerald-700 font-medium font-mono tabular-nums">
                                  Shared with {doc.activeSharesCount}{' '}
                                  {doc.activeSharesCount === 1 ? 'person' : 'people'}
                                </span>
                              )}
                            </td>
                            <td className="py-3.5 px-4 text-right whitespace-nowrap">
                              <div className="inline-flex items-center justify-end gap-1.5">
                                <button
                                  type="button"
                                  onClick={() => setViewerTarget({ documentId: doc.id })}
                                  className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
                                >
                                  <Eye className="w-3.5 h-3.5" />
                                  View
                                </button>
                                <button
                                  type="button"
                                  onClick={() => handleDownloadDocument(doc.id, doc.originalName)}
                                  className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
                                >
                                  <Download className="w-3.5 h-3.5" />
                                  Download
                                </button>
                                <button
                                  type="button"
                                  onClick={() => setShareTarget(doc)}
                                  className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-blue-700 bg-white border border-blue-200 rounded-md hover:bg-blue-50 transition-colors whitespace-nowrap shrink-0"
                                >
                                  <Share2 className="w-3.5 h-3.5" />
                                  Manage Access
                                </button>
                                {confirmDeleteId === doc.id ? (
                                  <div className="inline-flex items-center gap-1">
                                    <button
                                      type="button"
                                      onClick={() => handleDeleteDocument(doc.id)}
                                      className="px-2.5 py-1.5 text-xs font-medium text-white bg-red-600 rounded-md hover:bg-red-700 transition-colors whitespace-nowrap shrink-0"
                                    >
                                      Confirm
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => setConfirmDeleteId(null)}
                                      className="px-2 py-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 whitespace-nowrap shrink-0"
                                    >
                                      Cancel
                                    </button>
                                  </div>
                                ) : (
                                  <button
                                    type="button"
                                    onClick={() => setConfirmDeleteId(doc.id)}
                                    aria-label={`Delete ${doc.originalName}`}
                                    className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-red-700 bg-white border border-red-200 rounded-md hover:bg-red-50 transition-colors whitespace-nowrap shrink-0"
                                  >
                                    <Trash2 className="w-3.5 h-3.5" />
                                    Delete
                                  </button>
                                )}
                              </div>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {activeTab === 'shared' && (
            <div className="space-y-5">
              <form
                onSubmit={handleOpenDirectLookup}
                className="bg-white border border-slate-200 rounded-xl p-4 flex flex-col sm:flex-row sm:items-center gap-3"
              >
                <div className="flex-1">
                  <label htmlFor="direct-open-input" className="sr-only">
                    Open by share link, token, or document ID
                  </label>
                  <input
                    id="direct-open-input"
                    type="text"
                    value={directLookupInput}
                    onChange={(e) => setDirectLookupInput(e.target.value)}
                    placeholder="Paste a share link, share token, or document ID to open via server check..."
                    className="w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>
                <button
                  type="submit"
                  className="px-4 py-2 text-xs font-medium text-slate-800 bg-slate-100 border border-slate-300 rounded-lg hover:bg-slate-200 transition-colors whitespace-nowrap shrink-0"
                >
                  Open Document
                </button>
              </form>

              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="relative w-full sm:max-w-xs">
                  <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <input
                    type="search"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Filter shared files or owner..."
                    className="w-full rounded-lg border border-slate-300 bg-white pl-9 pr-3.5 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>

                <div className="flex items-center gap-1 p-1 bg-slate-200/70 rounded-lg self-start">
                  {(['all', 'view', 'download'] as const).map((level) => (
                    <button
                      key={level}
                      type="button"
                      onClick={() => setSharedFilter(level)}
                      className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                        sharedFilter === level
                          ? 'bg-white text-slate-900 shadow-xs'
                          : 'text-slate-600 hover:text-slate-900'
                      }`}
                    >
                      {level === 'all' ? 'All Shared' : level === 'view' ? 'View Only' : 'Downloadable'}
                    </button>
                  ))}
                </div>
              </div>

              <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                        <th className="py-3 px-4 whitespace-nowrap">Document</th>
                        <th className="py-3 px-4 whitespace-nowrap">Owner</th>
                        <th className="py-3 px-4 whitespace-nowrap">Permission</th>
                        <th className="py-3 px-4 whitespace-nowrap">Shared On</th>
                        <th className="py-3 px-4 text-right whitespace-nowrap">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 text-sm">
                      {docsLoading ? (
                        Array.from({ length: 3 }).map((_, i) => (
                          <tr key={i}>
                            <td colSpan={5} className="py-4 px-4">
                              <div className="h-4 bg-slate-100 rounded animate-pulse" />
                            </td>
                          </tr>
                        ))
                      ) : filteredShared.length === 0 ? (
                        <tr>
                          <td colSpan={5} className="py-12 px-4 text-center">
                            <Users className="w-8 h-8 text-slate-300 mx-auto mb-2.5" />
                            <p className="text-sm font-medium text-slate-900">
                              No documents shared with you
                            </p>
                            <p className="mt-1 text-xs text-slate-500">
                              Documents colleagues share with your email will appear here immediately, and vanish the moment access is revoked.
                            </p>
                          </td>
                        </tr>
                      ) : (
                        filteredShared.map((doc) => (
                          <tr key={doc.shareId} className="hover:bg-slate-50/70 transition-colors">
                            <td className="py-3.5 px-4 min-w-[240px]">
                              <p className="font-medium text-slate-900 truncate max-w-xs">
                                {doc.originalName}
                              </p>
                              <p className="text-xs text-slate-500 font-mono tabular-nums">
                                {formatBytes(doc.sizeBytes)} · {doc.mimeType}
                              </p>
                            </td>
                            <td className="py-3.5 px-4 text-xs text-slate-700 whitespace-nowrap">
                              <span className="font-medium text-slate-900 block">{doc.ownerName}</span>
                              <span className="text-slate-500">{doc.ownerEmail}</span>
                            </td>
                            <td className="py-3.5 px-4 text-xs whitespace-nowrap">
                              <span
                                className={
                                  doc.permission === 'download'
                                    ? 'text-emerald-700 font-medium'
                                    : 'text-amber-700 font-medium'
                                }
                              >
                                {doc.permission === 'download' ? 'View & Download' : 'View Only'}
                              </span>
                            </td>
                            <td className="py-3.5 px-4 text-xs font-mono tabular-nums text-slate-600 whitespace-nowrap">
                              {formatTimestamp(doc.shareUpdatedAt)}
                            </td>
                            <td className="py-3.5 px-4 text-right whitespace-nowrap">
                              <div className="inline-flex items-center justify-end gap-1.5">
                                <button
                                  type="button"
                                  onClick={() => setViewerTarget({ documentId: doc.id })}
                                  className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
                                >
                                  <Eye className="w-3.5 h-3.5" />
                                  View
                                </button>
                                {doc.permission === 'download' && (
                                  <button
                                    type="button"
                                    onClick={() => handleDownloadDocument(doc.id, doc.originalName)}
                                    className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-white bg-blue-700 rounded-md hover:bg-blue-800 transition-colors whitespace-nowrap shrink-0"
                                  >
                                    <Download className="w-3.5 h-3.5" />
                                    Download
                                  </button>
                                )}
                              </div>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {activeTab === 'audit' && (
            <AuditTrailView userRole={user.role} refreshSignal={auditRefreshSignal} />
          )}
        </main>
      </div>

      {uploadOpen && (
        <UploadModal
          onClose={() => setUploadOpen(false)}
          onUploaded={() => {
            setUploadOpen(false);
            setActiveTab('owned');
            loadDocuments();
            setAuditRefreshSignal((n) => n + 1);
          }}
        />
      )}

      {shareTarget && (
        <ShareModal
          document={shareTarget}
          onClose={() => setShareTarget(null)}
          onChanged={() => {
            loadDocuments();
            setAuditRefreshSignal((n) => n + 1);
          }}
        />
      )}

      {viewerTarget && (
        <DocumentViewerModal
          documentId={viewerTarget.documentId}
          shareToken={viewerTarget.shareToken}
          onClose={() => {
            setViewerTarget(null);
            loadDocuments();
          }}
          onAccessChanged={() => setAuditRefreshSignal((n) => n + 1)}
        />
      )}
    </div>
  );
}
