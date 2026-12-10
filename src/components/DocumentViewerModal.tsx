import React, { useEffect, useState } from 'react';
import { Download, EyeOff, Lock, X } from 'lucide-react';
import { apiFetch, ApiError, formatBytes, formatTimestamp } from '../api.ts';
import type { DocumentDetail } from '../types.ts';

interface DocumentViewerModalProps {
  documentId?: string;
  shareToken?: string;
  onClose: () => void;
  onAccessChanged?: () => void;
}

export function DocumentViewerModal({
  documentId,
  shareToken,
  onClose,
  onAccessChanged,
}: DocumentViewerModalProps) {
  const [detail, setDetail] = useState<DocumentDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const [previewType, setPreviewType] = useState<'text' | 'image' | 'pdf' | 'binary' | null>(null);
  const [textContent, setTextContent] = useState<string>('');
  const [blobUrl, setBlobUrl] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    let currentBlobUrl: string | null = null;

    async function load() {
      setLoading(true);
      setError(null);
      setDownloadError(null);

      try {
        const metaUrl = shareToken
          ? `/api/shares/token/${encodeURIComponent(shareToken)}`
          : `/api/documents/${encodeURIComponent(documentId!)}`;
        const metaRes = await apiFetch<{ document: DocumentDetail }>(metaUrl);
        if (!active) return;
        setDetail(metaRes.document);

        const viewUrl = shareToken
          ? `/api/shares/token/${encodeURIComponent(shareToken)}/view`
          : `/api/documents/${encodeURIComponent(documentId!)}/view`;

        const viewRes = await fetch(viewUrl, {
          credentials: 'include',
          headers: { 'X-Requested-With': 'TrustVault' },
        });

        if (!viewRes.ok) {
          let errMsg = `Access refused (${viewRes.status})`;
          try {
            const body = (await viewRes.json()) as { error?: string };
            if (body.error) errMsg = body.error;
          } catch {
            // Keep generic message
          }
          throw new ApiError(viewRes.status, errMsg);
        }

        const contentType = (viewRes.headers.get('content-type') || '').toLowerCase();
        if (
          contentType.startsWith('text/') ||
          contentType.includes('json') ||
          contentType.includes('csv') ||
          contentType.includes('markdown')
        ) {
          const text = await viewRes.text();
          if (!active) return;
          setTextContent(text);
          setPreviewType('text');
        } else if (contentType.startsWith('image/') && !contentType.includes('svg')) {
          const blob = await viewRes.blob();
          if (!active) return;
          currentBlobUrl = URL.createObjectURL(blob);
          setBlobUrl(currentBlobUrl);
          setPreviewType('image');
        } else if (contentType.includes('pdf')) {
          const blob = await viewRes.blob();
          if (!active) return;
          currentBlobUrl = URL.createObjectURL(blob);
          setBlobUrl(currentBlobUrl);
          setPreviewType('pdf');
        } else {
          setPreviewType('binary');
        }

        onAccessChanged?.();
      } catch (err) {
        if (!active) return;
        setError(err instanceof Error ? err.message : 'Unable to load document.');
      } finally {
        if (active) setLoading(false);
      }
    }

    load();

    return () => {
      active = false;
      if (currentBlobUrl) {
        URL.revokeObjectURL(currentBlobUrl);
      }
    };
  }, [documentId, shareToken]);

  async function handleDownload() {
    if (!detail) return;
    setDownloadError(null);

    const downloadUrl = shareToken
      ? `/api/shares/token/${encodeURIComponent(shareToken)}/download`
      : `/api/documents/${encodeURIComponent(detail.id)}/download`;

    try {
      const res = await fetch(downloadUrl, {
        credentials: 'include',
        headers: { 'X-Requested-With': 'TrustVault' },
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as { error?: string };
        setDownloadError(body.error || `Download refused (${res.status})`);
        return;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = detail.originalName;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      onAccessChanged?.();
    } catch {
      setDownloadError('Download request failed.');
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-900/50 backdrop-blur-[1px] flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="viewer-modal-title"
    >
      <div className="bg-white border border-slate-200 rounded-xl w-full max-w-4xl h-[85vh] flex flex-col shadow-xl">
        <div className="flex items-center justify-between gap-4 px-6 py-4 border-b border-slate-200">
          <div className="min-w-0">
            <h2 id="viewer-modal-title" className="text-base font-semibold text-slate-900 truncate">
              {detail ? detail.originalName : 'Document Viewer'}
            </h2>
            {detail && (
              <div className="mt-0.5 flex flex-wrap items-center gap-2 text-xs text-slate-500">
                <span>Owner: {detail.ownerEmail}</span>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums">{formatBytes(detail.sizeBytes)}</span>
                <span aria-hidden="true">·</span>
                <span
                  className={
                    detail.permission === 'view' ? 'text-amber-700 font-medium' : 'text-emerald-700 font-medium'
                  }
                >
                  {detail.permission === 'owner'
                    ? 'Owner (Full Access)'
                    : detail.permission === 'download'
                      ? 'View & Download'
                      : 'View Only'}
                </span>
              </div>
            )}
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {detail && detail.canDownload && (
              <button
                type="button"
                onClick={handleDownload}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-blue-700 rounded-lg hover:bg-blue-800 transition-colors whitespace-nowrap shrink-0"
              >
                <Download className="w-3.5 h-3.5" />
                Download
              </button>
            )}
            {detail && !detail.canDownload && (
              <span className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-amber-800 bg-amber-50 border border-amber-200 rounded-lg whitespace-nowrap shrink-0">
                <Lock className="w-3.5 h-3.5" />
                Download Disabled (View Only)
              </span>
            )}
            <button
              type="button"
              onClick={onClose}
              aria-label="Close document viewer"
              className="p-2 rounded-lg text-slate-400 hover:text-slate-700 hover:bg-slate-100 transition-colors"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {downloadError && (
          <div className="mx-6 mt-4 rounded-lg border border-red-200 bg-red-50 px-4 py-2.5 text-sm text-red-700">
            {downloadError}
          </div>
        )}

        <div className="flex-1 overflow-auto p-6 bg-slate-50">
          {loading ? (
            <div className="h-full flex items-center justify-center text-sm text-slate-500">
              Verifying server-side authorization and decrypting stream...
            </div>
          ) : error ? (
            <div className="h-full flex flex-col items-center justify-center text-center max-w-md mx-auto">
              <div className="w-11 h-11 rounded-full bg-red-100 text-red-700 flex items-center justify-center mb-3">
                <EyeOff className="w-5 h-5" />
              </div>
              <h3 className="text-base font-semibold text-slate-900">Access Refused</h3>
              <p className="mt-1.5 text-sm text-slate-600">{error}</p>
            </div>
          ) : previewType === 'text' ? (
            <pre className="bg-white border border-slate-200 rounded-lg p-5 text-xs font-mono text-slate-800 whitespace-pre-wrap break-words leading-relaxed select-text">
              {textContent}
            </pre>
          ) : previewType === 'image' && blobUrl ? (
            <div className="flex items-center justify-center h-full">
              <img
                src={blobUrl}
                alt={detail?.originalName ?? 'Confidential document'}
                referrerPolicy="no-referrer"
                onContextMenu={(e) => {
                  if (!detail?.canDownload) e.preventDefault();
                }}
                className="max-h-full max-w-full rounded-lg border border-slate-200 bg-white object-contain"
              />
            </div>
          ) : previewType === 'pdf' && blobUrl ? (
            <iframe
              src={detail?.canDownload ? blobUrl : `${blobUrl}#toolbar=0`}
              title={detail?.originalName ?? 'PDF Preview'}
              className="w-full h-full rounded-lg border border-slate-200 bg-white"
            />
          ) : (
            <div className="h-full flex flex-col items-center justify-center text-center max-w-md mx-auto bg-white border border-slate-200 rounded-xl p-8">
              <p className="text-sm font-semibold text-slate-900">{detail?.originalName}</p>
              <p className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
                {detail?.mimeType} · {detail ? formatBytes(detail.sizeBytes) : ''}
              </p>
              <p className="mt-3 text-xs text-slate-600">
                Inline preview is unavailable for this binary format.
              </p>
              {detail?.canDownload && (
                <button
                  type="button"
                  onClick={handleDownload}
                  className="mt-5 inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-blue-700 rounded-lg hover:bg-blue-800 transition-colors"
                >
                  <Download className="w-3.5 h-3.5" />
                  Download File
                </button>
              )}
            </div>
          )}
        </div>

        {detail && (
          <div className="px-6 py-3 border-t border-slate-200 bg-white flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
            <span className="font-mono truncate max-w-md">SHA-256: {detail.sha256}</span>
            <span className="font-mono tabular-nums">Uploaded {formatTimestamp(detail.createdAt)}</span>
          </div>
        )}
      </div>
    </div>
  );
}
