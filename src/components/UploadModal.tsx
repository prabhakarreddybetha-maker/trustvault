import React, { useRef, useState } from 'react';
import { FileUp, X } from 'lucide-react';
import { apiFetch, ApiError, formatBytes } from '../api.ts';
import type { OwnedDocument } from '../types.ts';

interface UploadModalProps {
  onClose: () => void;
  onUploaded: (doc: OwnedDocument) => void;
}

export function UploadModal({ onClose, onUploaded }: UploadModalProps) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function handleFileChoice(file: File | undefined) {
    if (!file) return;
    setError(null);
    if (file.size > 25 * 1024 * 1024) {
      setError('File exceeds the 25 MB limit.');
      return;
    }
    setSelectedFile(file);
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedFile) {
      setError('Please choose a file to upload.');
      return;
    }

    setUploading(true);
    setError(null);
    try {
      const formData = new FormData();
      formData.append('file', selectedFile);
      const res = await apiFetch<{ document: OwnedDocument }>('/api/documents', {
        method: 'POST',
        body: formData,
      });
      onUploaded(res.document);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        setError('Upload failed. Please try again.');
      }
    } finally {
      setUploading(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-900/40 backdrop-blur-[1px] flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="upload-modal-title"
    >
      <div className="bg-white border border-slate-200 rounded-xl w-full max-w-lg p-6 shadow-lg">
        <div className="flex items-start justify-between gap-4 mb-5">
          <div>
            <h2 id="upload-modal-title" className="text-lg font-semibold text-slate-900">
              Upload Confidential Document
            </h2>
            <p className="mt-1 text-sm text-slate-600">
              Files are private by default and unreachable by anyone else until explicitly shared.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close upload dialog"
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 hover:bg-slate-100 transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {error && (
          <div role="alert" className="mb-4 rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-700">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-5">
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragActive(false);
              handleFileChoice(e.dataTransfer.files?.[0]);
            }}
            onClick={() => inputRef.current?.click()}
            className={`cursor-pointer rounded-xl border border-dashed p-8 text-center transition-colors ${
              dragActive
                ? 'border-blue-600 bg-blue-50/50'
                : 'border-slate-300 bg-slate-50 hover:border-slate-400'
            }`}
          >
            <input
              ref={inputRef}
              type="file"
              className="hidden"
              onChange={(e) => handleFileChoice(e.target.files?.[0])}
            />
            <FileUp className="w-7 h-7 text-slate-500 mx-auto mb-3" />
            {selectedFile ? (
              <div>
                <p className="text-sm font-medium text-slate-900 truncate max-w-sm mx-auto">
                  {selectedFile.name}
                </p>
                <p className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
                  {formatBytes(selectedFile.size)} · {selectedFile.type || 'application/octet-stream'}
                </p>
              </div>
            ) : (
              <div>
                <p className="text-sm font-medium text-slate-900">
                  Choose a file or drag and drop here
                </p>
                <p className="mt-1 text-xs text-slate-500">
                  PDF, text, CSV, JSON, images, or office documents up to 25 MB
                </p>
              </div>
            )}
          </div>

          <div className="flex items-center justify-end gap-3 pt-2 border-t border-slate-100">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={!selectedFile || uploading}
              className="px-4 py-2 text-sm font-medium text-white bg-blue-700 rounded-lg hover:bg-blue-800 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
            >
              {uploading ? 'Encrypting & Uploading...' : 'Upload Document'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
