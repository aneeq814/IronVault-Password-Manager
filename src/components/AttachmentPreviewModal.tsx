import { useEffect, useState } from "react";
import {
  Copy,
  Download,
  FileText,
  Image as ImageIcon,
  Loader2,
  Paperclip,
  ShieldCheck,
  X,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import { api, getAttachmentPreviewUrl } from "../api";
import type { AttachmentMeta } from "../types";

interface AttachmentPreviewModalProps {
  itemId: string;
  attachment: AttachmentMeta;
  sessionToken: string | null;
  onExport: (att: AttachmentMeta) => void;
  onCopy: (secret: string, label: string) => Promise<void>;
  onClose: () => void;
}

function isImageMime(mime: string): boolean {
  return mime.startsWith("image/");
}

function isPdfMime(mime: string): boolean {
  return mime === "application/pdf";
}

function isTextLikeMime(mime: string, filename: string): boolean {
  if (
    mime.startsWith("text/") ||
    mime === "application/json" ||
    mime === "application/x-pem-file"
  ) {
    return true;
  }
  const ext = filename.split(".").pop()?.toLowerCase() ?? "";
  return ["txt", "md", "json", "csv", "pem", "crt", "cer", "pub", "key", "log", "env", "yaml", "yml", "toml"].includes(ext);
}

export function AttachmentPreviewModal({
  itemId,
  attachment,
  sessionToken,
  onExport,
  onCopy,
  onClose,
}: AttachmentPreviewModalProps) {
  const [zoom, setZoom] = useState(1);
  const [textContent, setTextContent] = useState<string | null>(null);
  const [textError, setTextError] = useState<string | null>(null);
  const [loadingText, setLoadingText] = useState(false);

  const isImg = isImageMime(attachment.mime_type);
  const isPdf = isPdfMime(attachment.mime_type);
  const isText = !isImg && !isPdf && isTextLikeMime(attachment.mime_type, attachment.filename);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  useEffect(() => {
    if (!isText) return;
    let cancelled = false;
    setLoadingText(true);
    setTextError(null);
    void api
      .previewTextAttachment(itemId, attachment.id)
      .then((txt) => {
        if (!cancelled) setTextContent(txt);
      })
      .catch((err) => {
        if (!cancelled) setTextError(String(err));
      })
      .finally(() => {
        if (!cancelled) setLoadingText(false);
      });
    return () => {
      cancelled = true;
    };
  }, [isText, itemId, attachment.id]);

  const previewUrl =
    sessionToken ? getAttachmentPreviewUrl(sessionToken, itemId, attachment.id) : null;

  return (
    <div
      className="fixed inset-0 z-50 flex flex-col bg-black/92 backdrop-blur-md"
      onClick={onClose}
    >
      {/* Top Bar */}
      <div
        className="flex h-13 shrink-0 items-center justify-between border-b border-zinc-800 bg-zinc-950/95 px-4"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-2.5 min-w-0">
          {isImg ? (
            <ImageIcon className="h-4 w-4 shrink-0 text-emerald-400" />
          ) : isPdf || isText ? (
            <FileText className="h-4 w-4 shrink-0 text-cyan-400" />
          ) : (
            <Paperclip className="h-4 w-4 shrink-0 text-zinc-400" />
          )}
          <div className="min-w-0">
            <div className="truncate text-sm font-semibold text-zinc-100">
              {attachment.filename}
            </div>
            <div className="flex items-center gap-2 text-[10px] text-zinc-400">
              <span className="inline-flex items-center gap-1 text-emerald-400">
                <ShieldCheck className="h-3 w-3" />
                Decrypted in RAM • Zero Temp Files
              </span>
              <span className="font-mono">• {attachment.mime_type}</span>
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2">
          {isImg && (
            <div className="flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-900 px-1.5 py-1">
              <button
                type="button"
                onClick={() => setZoom((z) => Math.max(0.5, +(z - 0.25).toFixed(2)))}
                className="p-1 text-zinc-400 hover:text-zinc-100 cursor-pointer"
              >
                <ZoomOut className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                onClick={() => setZoom(1)}
                className="min-w-[42px] text-center font-mono text-[11px] text-zinc-300 cursor-pointer"
              >
                {Math.round(zoom * 100)}%
              </button>
              <button
                type="button"
                onClick={() => setZoom((z) => Math.min(4, +(z + 0.25).toFixed(2)))}
                className="p-1 text-zinc-400 hover:text-zinc-100 cursor-pointer"
              >
                <ZoomIn className="h-3.5 w-3.5" />
              </button>
            </div>
          )}

          {isText && textContent !== null && (
            <button
              type="button"
              onClick={() => void onCopy(textContent, attachment.filename)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-xs text-zinc-200 hover:border-cyan-500/50 cursor-pointer"
            >
              <Copy className="h-3.5 w-3.5" /> Copy Text
            </button>
          )}

          <button
            type="button"
            onClick={() => onExport(attachment)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-xs text-zinc-200 hover:border-cyan-500/50 cursor-pointer"
          >
            <Download className="h-3.5 w-3.5" /> Save Copy
          </button>

          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-zinc-800 bg-zinc-900 p-2 text-zinc-400 hover:text-zinc-100 cursor-pointer"
            title="Close (Esc)"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      </div>

      {/* Content Stage */}
      <div
        className="flex flex-1 min-h-0 items-center justify-center overflow-auto p-6"
        onClick={(e) => e.stopPropagation()}
      >
        {isImg && previewUrl ? (
          <img
            src={previewUrl}
            alt={attachment.filename}
            crossOrigin="anonymous"
            onDoubleClick={() => setZoom((z) => (z === 1 ? 2 : 1))}
            style={{ transform: `scale(${zoom})`, transformOrigin: "center center" }}
            className="max-h-full max-w-full rounded-lg object-contain shadow-2xl transition-transform duration-150 select-none"
          />
        ) : isPdf && previewUrl ? (
          <iframe
            src={previewUrl}
            title={attachment.filename}
            className="h-full w-full max-w-5xl rounded-xl border border-zinc-800 bg-zinc-900 shadow-2xl"
          />
        ) : isText ? (
          <div className="h-full w-full max-w-4xl overflow-auto rounded-xl border border-zinc-800 bg-zinc-950 p-5 shadow-2xl">
            {loadingText ? (
              <div className="flex h-full items-center justify-center gap-2 text-xs text-zinc-400">
                <Loader2 className="h-4 w-4 animate-spin text-cyan-400" />
                Decrypting text attachment in RAM…
              </div>
            ) : textError ? (
              <div className="text-xs text-amber-300">{textError}</div>
            ) : (
              <pre className="whitespace-pre-wrap break-words font-mono text-xs leading-relaxed text-zinc-200 selectable">
                {textContent}
              </pre>
            )}
          </div>
        ) : (
          <div className="flex flex-col items-center justify-center rounded-2xl border border-zinc-800 bg-zinc-900/70 p-8 text-center max-w-md">
            <Paperclip className="h-10 w-10 text-zinc-500 mb-3" />
            <p className="text-sm font-semibold text-zinc-200">{attachment.filename}</p>
            <p className="mt-1 text-xs text-zinc-400">
              In-app preview is available for images, PDFs, and text/certificate files. Use{" "}
              <strong className="text-zinc-200">Save Copy</strong> to export this binary file securely.
            </p>
            <button
              type="button"
              onClick={() => onExport(attachment)}
              className="mt-4 inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 cursor-pointer"
            >
              <Download className="h-3.5 w-3.5" /> Export Decrypted Copy
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
