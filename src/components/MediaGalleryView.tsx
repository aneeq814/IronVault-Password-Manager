import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import {
  AlertTriangle,
  ChevronLeft,
  ChevronRight,
  Download,
  Film,
  Folder as FolderIcon,
  Image as ImageIcon,
  Images,
  Info,
  Loader2,
  Play,
  RotateCcw,
  Save,
  Search,
  ShieldCheck,
  Star,
  Tag,
  Trash2,
  Upload,
  X,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import { api, getMediaUrl } from "../api";
import type { Folder, MediaItem, ProgressEventDto } from "../types";

type MediaFilter = "all" | "image" | "video" | "favorites" | "trash";
type MediaSort = "newest" | "oldest" | "name" | "size";

interface MediaGalleryViewProps {
  mediaItems: MediaItem[];
  folders: Folder[];
  sessionToken: string | null;
  onRefreshAll: () => Promise<void>;
  onToast: (msg: string, tone?: "info" | "error") => void;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb.toFixed(1)} MB`;
  return `${(mb / 1024).toFixed(2)} GB`;
}

function formatDuration(ms: number | null): string | null {
  if (ms === null || !Number.isFinite(ms) || ms <= 0) return null;
  const totalSecs = Math.round(ms / 1000);
  const hrs = Math.floor(totalSecs / 3600);
  const mins = Math.floor((totalSecs % 3600) / 60);
  const secs = totalSecs % 60;
  if (hrs > 0) {
    return `${hrs}:${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
  }
  return `${mins}:${String(secs).padStart(2, "0")}`;
}

function formatDate(iso: string): string {
  try {
    return new Date(iso).toLocaleString(undefined, {
      year: "numeric",
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  } catch {
    return iso;
  }
}

async function generateThumbnailInMemory(
  url: string,
  kind: "image" | "video",
): Promise<{
  bytes: number[];
  width: number;
  height: number;
  durationMs: number | null;
} | null> {
  const MAX_DIM = 480;

  if (kind === "image") {
    return new Promise((resolve) => {
      const img = new Image();
      img.crossOrigin = "anonymous";
      let finished = false;
      const done = (
        val: {
          bytes: number[];
          width: number;
          height: number;
          durationMs: number | null;
        } | null,
      ) => {
        if (finished) return;
        finished = true;
        window.clearTimeout(timeout);
        resolve(val);
      };
      const timeout = window.setTimeout(() => done(null), 10000);
      img.onload = () => {
        try {
          const w = img.naturalWidth;
          const h = img.naturalHeight;
          if (!w || !h) {
            done(null);
            return;
          }
          const scale = Math.min(1, MAX_DIM / Math.max(w, h));
          const cw = Math.max(1, Math.round(w * scale));
          const ch = Math.max(1, Math.round(h * scale));
          const canvas = document.createElement("canvas");
          canvas.width = cw;
          canvas.height = ch;
          const ctx = canvas.getContext("2d");
          if (!ctx) {
            done(null);
            return;
          }
          ctx.drawImage(img, 0, 0, cw, ch);
          canvas.toBlob(
            async (blob) => {
              try {
                if (!blob) {
                  done(null);
                  return;
                }
                const ab = await blob.arrayBuffer();
                done({
                  bytes: Array.from(new Uint8Array(ab)),
                  width: w,
                  height: h,
                  durationMs: null,
                });
              } catch {
                done(null);
              }
            },
            "image/jpeg",
            0.82,
          );
        } catch {
          done(null);
        }
      };
      img.onerror = () => done(null);
      img.src = url;
    });
  }

  // Video frame extraction using offscreen <video> streaming encrypted chunks
  return new Promise((resolve) => {
    const video = document.createElement("video");
    video.crossOrigin = "anonymous";
    video.muted = true;
    video.playsInline = true;
    video.preload = "auto";

    let finished = false;
    const cleanup = () => {
      video.pause();
      video.removeAttribute("src");
      video.load();
    };
    const done = (
      val: {
        bytes: number[];
        width: number;
        height: number;
        durationMs: number | null;
      } | null,
    ) => {
      if (finished) return;
      finished = true;
      window.clearTimeout(timeout);
      cleanup();
      resolve(val);
    };

    const timeout = window.setTimeout(() => done(null), 12000);

    const captureFrame = () => {
      const w = video.videoWidth;
      const h = video.videoHeight;
      const durationMs =
        Number.isFinite(video.duration) && video.duration > 0
          ? Math.round(video.duration * 1000)
          : null;
      if (!w || !h) {
        done(null);
        return;
      }
      const scale = Math.min(1, MAX_DIM / Math.max(w, h));
      const cw = Math.max(1, Math.round(w * scale));
      const ch = Math.max(1, Math.round(h * scale));
      const canvas = document.createElement("canvas");
      canvas.width = cw;
      canvas.height = ch;
      const ctx = canvas.getContext("2d");
      if (!ctx) {
        done(null);
        return;
      }
      try {
        ctx.drawImage(video, 0, 0, cw, ch);
        canvas.toBlob(
          async (blob) => {
            try {
              if (!blob) {
                done(null);
                return;
              }
              const ab = await blob.arrayBuffer();
              done({
                bytes: Array.from(new Uint8Array(ab)),
                width: w,
                height: h,
                durationMs,
              });
            } catch {
              done(null);
            }
          },
          "image/jpeg",
          0.8,
        );
      } catch {
        done(null);
      }
    };

    let waitingForSeek = false;
    video.onloadedmetadata = () => {
      const dur = Number.isFinite(video.duration) && video.duration > 0 ? video.duration : 0;
      const seekTo = dur > 1.2 ? Math.min(0.8, dur * 0.1) : 0;
      if (seekTo > 0) {
        waitingForSeek = true;
        try {
          video.currentTime = seekTo;
        } catch {
          waitingForSeek = false;
          if (video.readyState >= 2) captureFrame();
        }
      } else if (video.readyState >= 2) {
        captureFrame();
      }
    };

    video.onloadeddata = () => {
      if (!waitingForSeek) {
        captureFrame();
      }
    };
    video.onseeked = captureFrame;
    video.onerror = () => done(null);
    video.src = url;
  });
}

export function MediaGalleryView({
  mediaItems,
  folders,
  sessionToken,
  onRefreshAll,
  onToast,
}: MediaGalleryViewProps) {
  const [filter, setFilter] = useState<MediaFilter>("all");
  const [folderFilter, setFolderFilter] = useState<string>("all");
  const [sortBy, setSortBy] = useState<MediaSort>("newest");
  const [search, setSearch] = useState("");
  const [deleteOriginals, setDeleteOriginals] = useState(false);
  const [importing, setImporting] = useState(false);
  const [importProgress, setImportProgress] = useState<ProgressEventDto | null>(null);
  const [isDragging, setIsDragging] = useState(false);

  useEffect(() => {
    const p = listen<ProgressEventDto>("media-import-progress", (e) => {
      setImportProgress(e.payload);
    });
    return () => {
      void p.then((fn) => fn());
    };
  }, []);

  // Lightbox state
  const [lightboxId, setLightboxId] = useState<string | null>(null);
  const [zoom, setZoom] = useState(1);
  const [infoOpen, setInfoOpen] = useState(false);
  const [savingMeta, setSavingMeta] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [pickingImport, setPickingImport] = useState(false);
  const [thumbTick, setThumbTick] = useState(0);

  // Editable metadata fields for the open lightbox item
  const [editTitle, setEditTitle] = useState("");
  const [editFolderId, setEditFolderId] = useState<string>("");
  const [editTagsText, setEditTagsText] = useState("");
  const [editNotes, setEditNotes] = useState("");

  // Track which items we've already attempted thumbnail generation for this mount
  const attemptedThumbsRef = useRef<Set<string>>(new Set());
  const thumbWorkerBusyRef = useRef(false);
  const thumbRunSeqRef = useRef(0);

  const folderMap = useMemo(() => {
    const m = new Map<string, string>();
    for (const f of folders) m.set(f.id, f.name);
    return m;
  }, [folders]);

  const activeMedia = useMemo(
    () => mediaItems.filter((m) => m.deleted_at === null),
    [mediaItems],
  );
  const trashedMedia = useMemo(
    () => mediaItems.filter((m) => m.deleted_at !== null),
    [mediaItems],
  );

  const totalBytes = useMemo(
    () => activeMedia.reduce((acc, m) => acc + m.size_bytes, 0),
    [activeMedia],
  );

  const filteredMedia = useMemo(() => {
    const base = filter === "trash" ? trashedMedia : activeMedia;
    const byKind = base.filter((m) => {
      if (filter === "image") return m.kind === "image";
      if (filter === "video") return m.kind === "video";
      if (filter === "favorites") return m.favorite;
      return true;
    });

    const byFolder =
      folderFilter === "all"
        ? byKind
        : folderFilter === "unfiled"
          ? byKind.filter((m) => !m.folder_id)
          : byKind.filter((m) => m.folder_id === folderFilter);

    const q = search.trim().toLowerCase();
    const bySearch = !q
      ? byFolder
      : byFolder.filter((m) => {
          if (m.title.toLowerCase().includes(q)) return true;
          if (m.original_filename.toLowerCase().includes(q)) return true;
          if (m.notes.toLowerCase().includes(q)) return true;
          if (m.tags.some((t) => t.toLowerCase().includes(q))) return true;
          return false;
        });

    return [...bySearch].sort((a, b) => {
      switch (sortBy) {
        case "oldest":
          return a.created_at.localeCompare(b.created_at);
        case "name":
          return a.title.localeCompare(b.title);
        case "size":
          return b.size_bytes - a.size_bytes;
        case "newest":
        default:
          return b.created_at.localeCompare(a.created_at);
      }
    });
  }, [activeMedia, trashedMedia, filter, folderFilter, search, sortBy]);

  const lightboxIndex = useMemo(() => {
    if (!lightboxId) return -1;
    return filteredMedia.findIndex((m) => m.id === lightboxId);
  }, [filteredMedia, lightboxId]);

  const lightboxItem = lightboxIndex >= 0 ? filteredMedia[lightboxIndex] : null;

  // Reset stale lightboxId if the open item is deleted or filtered out
  useEffect(() => {
    if (lightboxId !== null && lightboxIndex < 0) {
      setLightboxId(null);
    }
  }, [lightboxId, lightboxIndex]);

  // Reset folder filter if the chosen folder was deleted
  useEffect(() => {
    if (
      folderFilter !== "all" &&
      folderFilter !== "unfiled" &&
      !folders.some((f) => f.id === folderFilter)
    ) {
      setFolderFilter("all");
    }
  }, [folderFilter, folders]);

  // Reset zoom only when switching to a different media item
  useEffect(() => {
    setZoom(1);
  }, [lightboxItem?.id]);

  // Sync edit form whenever lightbox item or its saved metadata updates
  useEffect(() => {
    if (!lightboxItem) return;
    setEditTitle(lightboxItem.title);
    setEditFolderId(lightboxItem.folder_id ?? "");
    setEditTagsText(lightboxItem.tags.join(", "));
    setEditNotes(lightboxItem.notes);
  }, [lightboxItem?.id, lightboxItem?.updated_at]);

  // Background sequential encrypted thumbnail generator for active (non-trashed) media
  useEffect(() => {
    if (!sessionToken || thumbWorkerBusyRef.current) return;
    const pending = mediaItems.find(
      (m) =>
        m.deleted_at === null &&
        !m.has_thumbnail &&
        !attemptedThumbsRef.current.has(m.id),
    );
    if (!pending) return;

    let cancelled = false;
    const myRunSeq = ++thumbRunSeqRef.current;
    thumbWorkerBusyRef.current = true;
    attemptedThumbsRef.current.add(pending.id);

    const run = async () => {
      try {
        const blobUrl = getMediaUrl(sessionToken, "blob", pending.id);
        const extracted = await generateThumbnailInMemory(blobUrl, pending.kind);
        if (!cancelled && extracted && extracted.bytes.length > 0) {
          await api.saveMediaThumbnail(
            pending.id,
            extracted.bytes,
            extracted.width,
            extracted.height,
            extracted.durationMs,
          );
          if (!cancelled) {
            await onRefreshAll();
          }
        }
      } catch {
        // Non-fatal: item remains viewable directly via full encrypted stream
      } finally {
        if (thumbRunSeqRef.current === myRunSeq) {
          thumbWorkerBusyRef.current = false;
        }
        if (!cancelled) {
          setThumbTick((t) => t + 1);
        }
      }
    };

    void run();
    return () => {
      cancelled = true;
      if (thumbRunSeqRef.current === myRunSeq) {
        thumbWorkerBusyRef.current = false;
      }
    };
  }, [mediaItems, sessionToken, onRefreshAll, thumbTick]);

  const performImport = useCallback(
    async (paths: string[]) => {
      if (paths.length === 0 || importing) return;
      setImporting(true);
      try {
        const targetFolder =
          folderFilter !== "all" && folderFilter !== "unfiled"
            ? folderFilter
            : null;
        const summary = await api.importMediaFiles(
          paths,
          targetFolder,
          deleteOriginals,
        );
        await onRefreshAll();

        if (summary.imported.length > 0) {
          const delNote =
            summary.originals_deleted > 0
              ? ` (${summary.originals_deleted} original deleted)`
              : "";
          onToast(
            `Encrypted & imported ${summary.imported.length} file(s)${delNote}`,
          );
          if (filter === "trash") {
            setFilter("all");
          }
        }
        if (summary.failed.length > 0) {
          onToast(`Skipped ${summary.failed.length}: ${summary.failed[0]}`, "error");
        }
        if (summary.delete_errors.length > 0) {
          onToast(summary.delete_errors[0], "error");
        }
      } catch (e) {
        onToast(String(e), "error");
      } finally {
        setImporting(false);
        setImportProgress(null);
      }
    },
    [importing, folderFilter, deleteOriginals, onRefreshAll, onToast, filter],
  );

  const performImportRef = useRef(performImport);
  useEffect(() => {
    performImportRef.current = performImport;
  }, [performImport]);

  // Native Tauri drag-and-drop support directly from Windows Explorer (mounted once)
  useEffect(() => {
    let disposed = false;
    let unlisten: (() => void) | undefined;
    void getCurrentWebview()
      .onDragDropEvent((event) => {
        if (disposed) return;
        if (event.payload.type === "enter" || event.payload.type === "over") {
          setIsDragging(true);
        } else if (event.payload.type === "leave") {
          setIsDragging(false);
        } else if (event.payload.type === "drop") {
          setIsDragging(false);
          if (event.payload.paths && event.payload.paths.length > 0) {
            void performImportRef.current(event.payload.paths);
          }
        }
      })
      .then((fn) => {
        if (disposed) {
          fn();
        } else {
          unlisten = fn;
        }
      });
    return () => {
      disposed = true;
      if (unlisten) unlisten();
    };
  }, []);

  const handlePickImport = async () => {
    if (importing || pickingImport) return;
    setPickingImport(true);
    try {
      const paths = await api.pickOpenMediaFiles();
      if (paths.length > 0) {
        await performImport(paths);
      }
    } catch (e) {
      onToast(String(e), "error");
    } finally {
      setPickingImport(false);
    }
  };

  // Lightbox keyboard navigation
  useEffect(() => {
    if (!lightboxItem) return;
    const onKeyDown = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") {
        if (e.key === "Escape") {
          (e.target as HTMLElement).blur();
        }
        return;
      }

      if (e.key === "Escape") {
        setLightboxId(null);
      } else if (tag === "VIDEO" && (e.key === "ArrowLeft" || e.key === "ArrowRight")) {
        // Let the native <video> element handle left/right seek scrubbing
        return;
      } else if (e.key === "ArrowLeft" && lightboxIndex > 0) {
        setLightboxId(filteredMedia[lightboxIndex - 1].id);
      } else if (e.key === "ArrowRight" && lightboxIndex < filteredMedia.length - 1) {
        setLightboxId(filteredMedia[lightboxIndex + 1].id);
      } else if (lightboxItem.kind === "image") {
        if (e.key === "+" || e.key === "=") {
          setZoom((z) => Math.min(4, +(z + 0.25).toFixed(2)));
        } else if (e.key === "-") {
          setZoom((z) => Math.max(0.5, +(z - 0.25).toFixed(2)));
        } else if (e.key === "0") {
          setZoom(1);
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [lightboxItem, lightboxIndex, filteredMedia]);

  const handleSaveMeta = async () => {
    if (!lightboxItem || savingMeta) return;
    setSavingMeta(true);
    try {
      const parsedTags = Array.from(
        new Set(
          editTagsText
            .split(",")
            .map((t) => t.trim())
            .filter(Boolean),
        ),
      );
      await api.updateMediaItem(
        lightboxItem.id,
        editTitle.trim() || lightboxItem.title,
        editFolderId || null,
        parsedTags,
        editNotes,
        lightboxItem.favorite,
      );
      await onRefreshAll();
      onToast("Saved media details");
    } catch (e) {
      onToast(String(e), "error");
    } finally {
      setSavingMeta(false);
    }
  };

  const handleToggleFavorite = async (id: string) => {
    try {
      await api.toggleMediaFavorite(id);
      await onRefreshAll();
    } catch (e) {
      onToast(String(e), "error");
    }
  };

  const handleExport = async (item: MediaItem) => {
    if (exporting) return;
    setExporting(true);
    try {
      const ext = item.original_filename.includes(".")
        ? item.original_filename.split(".").pop() ?? ""
        : "";
      const dest = await api.pickSaveFile(
        "Export Decrypted Media File",
        item.original_filename,
        ext ? `${ext.toUpperCase()} File` : undefined,
        ext ? [ext] : undefined,
      );
      if (!dest) return;
      await api.exportMediaItem(item.id, dest);
      onToast(`Exported "${item.original_filename}"`);
    } catch (e) {
      onToast(String(e), "error");
    } finally {
      setExporting(false);
    }
  };

  const handleSoftDelete = async (id: string) => {
    try {
      await api.softDeleteMediaItem(id);
      if (lightboxId === id) setLightboxId(null);
      await onRefreshAll();
      onToast("Moved media to Trash (30-day retention)");
    } catch (e) {
      onToast(String(e), "error");
    }
  };

  const handleRestore = async (id: string) => {
    try {
      await api.restoreMediaItem(id);
      if (lightboxId === id) setLightboxId(null);
      await onRefreshAll();
      onToast("Restored media from Trash");
    } catch (e) {
      onToast(String(e), "error");
    }
  };

  const handlePurge = async (id: string) => {
    try {
      await api.purgeMediaItem(id);
      if (lightboxId === id) setLightboxId(null);
      await onRefreshAll();
      onToast("Encrypted media blob permanently deleted");
    } catch (e) {
      onToast(String(e), "error");
    }
  };

  const handleEmptyMediaTrash = async () => {
    try {
      const n = await api.emptyMediaTrash();
      setLightboxId(null);
      await onRefreshAll();
      onToast(`Permanently deleted ${n} media item(s) and their encrypted blobs`);
    } catch (e) {
      onToast(String(e), "error");
    }
  };

  const photoCount = activeMedia.filter((m) => m.kind === "image").length;
  const videoCount = activeMedia.filter((m) => m.kind === "video").length;
  const favCount = activeMedia.filter((m) => m.favorite).length;

  return (
    <div className="relative flex h-full w-full flex-col bg-zinc-950">
      {/* Drag & Drop Overlay */}
      {isDragging && (
        <div className="pointer-events-none absolute inset-3 z-40 flex flex-col items-center justify-center rounded-2xl border-2 border-dashed border-cyan-400 bg-zinc-950/90 backdrop-blur-sm">
          <Upload className="h-10 w-10 text-cyan-400 mb-3" />
          <p className="text-base font-semibold text-zinc-100">
            Drop Photos & Videos to Encrypt into IronVault
          </p>
          <p className="mt-1 text-xs text-zinc-400">
            {deleteOriginals
              ? "Originals will be deleted after verified AES-256-GCM encryption"
              : "Original files will be kept untouched on disk"}
          </p>
        </div>
      )}

      {/* Top Header & Import Bar */}
      <div className="shrink-0 border-b border-zinc-800/90 px-6 py-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2.5">
              <Images className="h-5 w-5 text-cyan-400" />
              <h1 className="text-base font-semibold text-zinc-100">
                Photos & Videos
              </h1>
              <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-medium text-emerald-300">
                <ShieldCheck className="h-3 w-3" />
                AES-256-GCM Chunked • Zero Temp Files
              </span>
            </div>
            <p className="mt-0.5 text-xs text-zinc-500">
              {activeMedia.length} encrypted file{activeMedia.length === 1 ? "" : "s"} ({formatBytes(totalBytes)}) • Drag & drop or click Import
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            {/* Optional delete original toggle */}
            <label
              className={`inline-flex items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs select-none cursor-pointer transition-colors ${
                deleteOriginals
                  ? "border-amber-500/50 bg-amber-500/10 text-amber-300"
                  : "border-zinc-800 bg-zinc-900 text-zinc-400 hover:text-zinc-200"
              }`}
              title="If checked, IronVault deletes the original unencrypted source file only after verifying the encrypted copy is saved."
            >
              <input
                type="checkbox"
                checked={deleteOriginals}
                onChange={(e) => setDeleteOriginals(e.target.checked)}
                className="h-3.5 w-3.5 accent-amber-500 cursor-pointer"
              />
              {deleteOriginals && <AlertTriangle className="h-3.5 w-3.5 text-amber-400" />}
              <span>Delete original after encrypting</span>
            </label>

            <button
              type="button"
              disabled={importing}
              onClick={() => void handlePickImport()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3.5 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
            >
              {importing ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Upload className="h-3.5 w-3.5" />
              )}
              {importing ? "Encrypting…" : "Import Photos / Videos"}
            </button>
          </div>
        </div>

        {/* Live Bulk Media Import Progress Bar */}
        {importing && importProgress && (
          <div className="rounded-xl border border-cyan-500/30 bg-cyan-500/5 px-3.5 py-2.5 space-y-1.5">
            <div className="flex items-center justify-between text-[11px]">
              <span className="text-cyan-200 font-medium">{importProgress.detail}</span>
              <span className="font-mono text-cyan-300">{importProgress.percent}%</span>
            </div>
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-zinc-800">
              <div
                className="h-full bg-cyan-400 transition-all duration-200"
                style={{ width: `${Math.max(4, importProgress.percent)}%` }}
              />
            </div>
          </div>
        )}

        {/* Filter Tabs + Folder + Search + Sort */}
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <div className="flex flex-wrap items-center gap-1.5">
            {(
              [
                ["all", "All", activeMedia.length],
                ["image", "Photos", photoCount],
                ["video", "Videos", videoCount],
                ["favorites", "Favorites", favCount],
                ["trash", "Trash", trashedMedia.length],
              ] as const
            ).map(([key, label, count]) => (
              <button
                key={key}
                type="button"
                onClick={() => setFilter(key)}
                className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                  filter === key
                    ? key === "trash"
                      ? "bg-red-500/15 text-red-300 border border-red-500/40"
                      : "bg-cyan-500/15 text-cyan-300 border border-cyan-500/40"
                    : "bg-zinc-900 text-zinc-400 border border-zinc-800 hover:text-zinc-200"
                }`}
              >
                <span>{label}</span>
                <span className="font-mono text-[10px] opacity-80">{count}</span>
              </button>
            ))}

            {filter === "trash" && trashedMedia.length > 0 && (
              <button
                type="button"
                onClick={() => void handleEmptyMediaTrash()}
                className="ml-1 inline-flex items-center gap-1 rounded-lg border border-red-900 bg-red-950/60 px-2.5 py-1 text-xs font-medium text-red-300 hover:bg-red-900/60 cursor-pointer"
              >
                <Trash2 className="h-3 w-3" />
                Empty Media Trash
              </button>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Folder filter */}
            <div className="relative flex items-center">
              <FolderIcon className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-zinc-500" />
              <select
                value={folderFilter}
                onChange={(e) => setFolderFilter(e.target.value)}
                className="rounded-lg border border-zinc-800 bg-zinc-900 py-1.5 pl-8 pr-6 text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none cursor-pointer"
              >
                <option value="all">All Folders</option>
                <option value="unfiled">No Folder</option>
                {folders.map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.name}
                  </option>
                ))}
              </select>
            </div>

            {/* Sort */}
            <select
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value as MediaSort)}
              className="rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none cursor-pointer"
            >
              <option value="newest">Newest First</option>
              <option value="oldest">Oldest First</option>
              <option value="name">Name (A-Z)</option>
              <option value="size">Largest First</option>
            </select>

            {/* Search */}
            <div className="relative w-56">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search media, tags…"
                className="w-full rounded-lg border border-zinc-800 bg-zinc-900 py-1.5 pl-8 pr-7 text-xs text-zinc-100 placeholder:text-zinc-500 focus:border-cyan-500 focus:outline-none"
              />
              {search && (
                <button
                  type="button"
                  onClick={() => setSearch("")}
                  className="absolute right-2 top-1/2 -translate-y-1/2 text-zinc-500 hover:text-zinc-300 cursor-pointer"
                >
                  <X className="h-3 w-3" />
                </button>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Gallery Grid Area */}
      <div className="flex-1 overflow-y-auto p-6">
        {filteredMedia.length === 0 ? (
          <div className="flex h-full min-h-[320px] flex-col items-center justify-center rounded-2xl border border-dashed border-zinc-800/90 bg-zinc-900/20 px-6 text-center">
            <div className="flex h-14 w-14 items-center justify-center rounded-2xl border border-zinc-800 bg-zinc-900 mb-4">
              {filter === "video" ? (
                <Film className="h-6 w-6 text-cyan-400" />
              ) : filter === "trash" ? (
                <Trash2 className="h-6 w-6 text-zinc-500" />
              ) : (
                <Images className="h-6 w-6 text-cyan-400" />
              )}
            </div>
            <h2 className="text-sm font-semibold text-zinc-200">
              {filter === "trash"
                ? "Media Trash is empty"
                : search || folderFilter !== "all"
                  ? "No matching photos or videos"
                  : "Your Encrypted Media Vault is empty"}
            </h2>
            <p className="mt-1.5 max-w-md text-xs text-zinc-500 leading-relaxed">
              {filter === "trash"
                ? "Deleted photos and videos stay here for 30 days before their encrypted blobs are permanently purged."
                : "Import photos (JPG, PNG, WebP, GIF, AVIF) or videos (MP4, WebM, MOV, MKV). Every file is chunk-encrypted with AES-256-GCM and streamed directly in RAM."}
            </p>
            {filter !== "trash" && !search && (
              <button
                type="button"
                disabled={importing}
                onClick={() => void handlePickImport()}
                className="mt-4 inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 cursor-pointer"
              >
                <Upload className="h-3.5 w-3.5" />
                Import Photos & Videos
              </button>
            )}
          </div>
        ) : (
          <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-4 xl:grid-cols-5">
            {filteredMedia.map((item) => {
              const thumbUrl =
                sessionToken && item.has_thumbnail
                  ? getMediaUrl(sessionToken, "thumb", item.id)
                  : sessionToken && item.kind === "image"
                    ? getMediaUrl(sessionToken, "blob", item.id)
                    : null;
              const dur = formatDuration(item.duration_ms);
              const folderName = item.folder_id ? folderMap.get(item.folder_id) : null;

              return (
                <div
                  key={item.id}
                  onClick={() => setLightboxId(item.id)}
                  className="group relative flex flex-col overflow-hidden rounded-xl border border-zinc-800/90 bg-zinc-900/60 transition-all hover:border-cyan-500/50 hover:bg-zinc-900 cursor-pointer"
                >
                  {/* Thumbnail Aspect Box */}
                  <div className="relative aspect-[4/3] w-full overflow-hidden bg-zinc-950 flex items-center justify-center">
                    {thumbUrl ? (
                      <img
                        src={thumbUrl}
                        alt={item.title}
                        loading="lazy"
                        crossOrigin="anonymous"
                        className="h-full w-full object-cover transition-transform duration-300 group-hover:scale-105"
                      />
                    ) : (
                      <div className="flex flex-col items-center gap-1.5 text-zinc-600">
                        {item.kind === "video" ? (
                          <Film className="h-8 w-8 text-zinc-600" />
                        ) : (
                          <ImageIcon className="h-8 w-8 text-zinc-600" />
                        )}
                        <span className="text-[10px] uppercase tracking-wider font-mono">
                          {item.kind === "video" ? "Video" : "Image"}
                        </span>
                      </div>
                    )}

                    {/* Video Play Badge */}
                    {item.kind === "video" && (
                      <>
                        <div className="pointer-events-none absolute inset-0 flex items-center justify-center bg-black/15 group-hover:bg-black/25 transition-colors">
                          <div className="flex h-10 w-10 items-center justify-center rounded-full border border-white/25 bg-black/60 backdrop-blur-sm text-white shadow-lg">
                            <Play className="h-4 w-4 fill-white ml-0.5" />
                          </div>
                        </div>
                        <span className="pointer-events-none absolute bottom-2 right-2 rounded bg-black/75 px-1.5 py-0.5 font-mono text-[10px] font-medium text-zinc-100">
                          {dur ?? "VIDEO"}
                        </span>
                      </>
                    )}

                    {/* Type Badge Top-Left */}
                    <span className="pointer-events-none absolute left-2 top-2 inline-flex items-center gap-1 rounded bg-black/65 px-1.5 py-0.5 text-[10px] font-medium text-zinc-200 backdrop-blur-sm">
                      {item.kind === "video" ? (
                        <Film className="h-2.5 w-2.5 text-cyan-400" />
                      ) : (
                        <ImageIcon className="h-2.5 w-2.5 text-emerald-400" />
                      )}
                      {item.kind === "video" ? "Video" : "Photo"}
                    </span>

                    {/* Favorite Star Top-Right */}
                    {filter !== "trash" && (
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          void handleToggleFavorite(item.id);
                        }}
                        className={`absolute right-2 top-2 rounded-full p-1.5 backdrop-blur-sm transition-opacity cursor-pointer ${
                          item.favorite
                            ? "bg-black/70 text-amber-400 opacity-100"
                            : "bg-black/55 text-zinc-300 opacity-0 group-hover:opacity-100 hover:text-amber-300"
                        }`}
                        title={item.favorite ? "Remove Favorite" : "Add to Favorites"}
                      >
                        <Star
                          className={`h-3.5 w-3.5 ${item.favorite ? "fill-amber-400" : ""}`}
                        />
                      </button>
                    )}
                  </div>

                  {/* Card Footer */}
                  <div className="flex flex-col gap-1 p-2.5">
                    <div className="truncate text-xs font-medium text-zinc-100">
                      {item.title}
                    </div>
                    <div className="flex items-center justify-between gap-1 text-[10px] text-zinc-500">
                      <span className="font-mono">{formatBytes(item.size_bytes)}</span>
                      {folderName && (
                        <span className="inline-flex items-center gap-1 truncate rounded bg-zinc-800/80 px-1.5 py-0.5 text-zinc-400">
                          <FolderIcon className="h-2.5 w-2.5 shrink-0" />
                          <span className="truncate max-w-[90px]">{folderName}</span>
                        </span>
                      )}
                    </div>

                    {filter === "trash" && (
                      <div
                        className="mt-1.5 flex items-center gap-1.5 pt-1.5 border-t border-zinc-800"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <button
                          type="button"
                          onClick={() => void handleRestore(item.id)}
                          className="flex-1 inline-flex items-center justify-center gap-1 rounded bg-zinc-800 py-1 text-[10px] font-medium text-zinc-200 hover:bg-zinc-700 cursor-pointer"
                        >
                          <RotateCcw className="h-3 w-3" />
                          Restore
                        </button>
                        <button
                          type="button"
                          onClick={() => void handlePurge(item.id)}
                          className="flex-1 inline-flex items-center justify-center gap-1 rounded bg-red-950/70 py-1 text-[10px] font-medium text-red-300 hover:bg-red-900/70 cursor-pointer"
                        >
                          <Trash2 className="h-3 w-3" />
                          Purge
                        </button>
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Fullscreen Lightbox Modal */}
      {lightboxItem && sessionToken && (
        <div
          className="fixed inset-0 z-50 flex flex-col bg-black/95 backdrop-blur-md"
          onClick={() => setLightboxId(null)}
        >
          {/* Lightbox Top Bar */}
          <div
            className="flex h-13 shrink-0 items-center justify-between border-b border-zinc-800/90 bg-zinc-950/90 px-4"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center gap-3 min-w-0">
              {lightboxItem.kind === "video" ? (
                <Film className="h-4 w-4 shrink-0 text-cyan-400" />
              ) : (
                <ImageIcon className="h-4 w-4 shrink-0 text-emerald-400" />
              )}
              <div className="min-w-0">
                <div className="truncate text-sm font-semibold text-zinc-100">
                  {lightboxItem.title}
                </div>
                <div className="flex items-center gap-2 text-[11px] font-mono text-zinc-400">
                  <span>{formatBytes(lightboxItem.size_bytes)}</span>
                  {lightboxItem.width && lightboxItem.height && (
                    <span>
                      • {lightboxItem.width}×{lightboxItem.height}
                    </span>
                  )}
                  {lightboxItem.duration_ms && (
                    <span>• {formatDuration(lightboxItem.duration_ms)}</span>
                  )}
                  <span>
                    • {lightboxIndex + 1} / {filteredMedia.length}
                  </span>
                </div>
              </div>
            </div>

            <div className="flex items-center gap-1.5">
              {/* Photo Zoom Controls */}
              {lightboxItem.kind === "image" && (
                <div className="mr-2 flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-900 px-1.5 py-1">
                  <button
                    type="button"
                    onClick={() => setZoom((z) => Math.max(0.5, +(z - 0.25).toFixed(2)))}
                    className="p-1 text-zinc-400 hover:text-zinc-100 cursor-pointer"
                    title="Zoom Out (-)"
                  >
                    <ZoomOut className="h-3.5 w-3.5" />
                  </button>
                  <button
                    type="button"
                    onClick={() => setZoom(1)}
                    className="min-w-[44px] text-center font-mono text-[11px] text-zinc-300 hover:text-cyan-300 cursor-pointer"
                    title="Reset Zoom (0)"
                  >
                    {Math.round(zoom * 100)}%
                  </button>
                  <button
                    type="button"
                    onClick={() => setZoom((z) => Math.min(4, +(z + 0.25).toFixed(2)))}
                    className="p-1 text-zinc-400 hover:text-zinc-100 cursor-pointer"
                    title="Zoom In (+)"
                  >
                    <ZoomIn className="h-3.5 w-3.5" />
                  </button>
                </div>
              )}

              {lightboxItem.deleted_at === null && (
                <button
                  type="button"
                  onClick={() => void handleToggleFavorite(lightboxItem.id)}
                  className={`rounded-lg border p-2 cursor-pointer ${
                    lightboxItem.favorite
                      ? "border-amber-500/40 bg-amber-500/15 text-amber-400"
                      : "border-zinc-800 bg-zinc-900 text-zinc-400 hover:text-zinc-100"
                  }`}
                  title="Toggle Favorite"
                >
                  <Star
                    className={`h-4 w-4 ${lightboxItem.favorite ? "fill-amber-400" : ""}`}
                  />
                </button>
              )}

              <button
                type="button"
                disabled={exporting}
                onClick={() => void handleExport(lightboxItem)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-xs text-zinc-300 hover:text-zinc-100 hover:border-zinc-700 cursor-pointer"
                title="Export Decrypted Copy"
              >
                {exporting ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Download className="h-3.5 w-3.5" />
                )}
                Export
              </button>

              <button
                type="button"
                onClick={() => setInfoOpen((v) => !v)}
                className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs cursor-pointer ${
                  infoOpen
                    ? "border-cyan-500/40 bg-cyan-500/15 text-cyan-300"
                    : "border-zinc-800 bg-zinc-900 text-zinc-300 hover:text-zinc-100"
                }`}
                title="Toggle Details & Edit Drawer"
              >
                <Info className="h-3.5 w-3.5" />
                Details
              </button>

              <button
                type="button"
                onClick={() => setLightboxId(null)}
                className="ml-1 rounded-lg border border-zinc-800 bg-zinc-900 p-2 text-zinc-400 hover:text-zinc-100 cursor-pointer"
                title="Close (Esc)"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
          </div>

          {/* Lightbox Stage + Optional Info Drawer */}
          <div className="flex flex-1 min-h-0 overflow-hidden">
            {/* Media Viewport */}
            <div
              className="relative flex flex-1 min-w-0 overflow-auto p-6"
              onClick={(e) => {
                if (e.target === e.currentTarget) {
                  setLightboxId(null);
                } else {
                  e.stopPropagation();
                }
              }}
            >
              {/* Prev Arrow */}
              {lightboxIndex > 0 && (
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    setLightboxId(filteredMedia[lightboxIndex - 1].id);
                  }}
                  className="fixed left-4 top-1/2 z-20 -translate-y-1/2 rounded-full border border-zinc-700/80 bg-black/70 p-2.5 text-zinc-200 hover:bg-zinc-900 hover:text-cyan-300 cursor-pointer"
                  title="Previous (Left Arrow)"
                >
                  <ChevronLeft className="h-5 w-5" />
                </button>
              )}

              {/* Next Arrow */}
              {lightboxIndex < filteredMedia.length - 1 && (
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    setLightboxId(filteredMedia[lightboxIndex + 1].id);
                  }}
                  className={`fixed ${infoOpen ? "right-[336px]" : "right-4"} top-1/2 z-20 -translate-y-1/2 rounded-full border border-zinc-700/80 bg-black/70 p-2.5 text-zinc-200 hover:bg-zinc-900 hover:text-cyan-300 cursor-pointer`}
                  title="Next (Right Arrow)"
                >
                  <ChevronRight className="h-5 w-5" />
                </button>
              )}

              {lightboxItem.kind === "image" ? (
                <img
                  key={lightboxItem.id}
                  src={getMediaUrl(sessionToken, "blob", lightboxItem.id)}
                  alt={lightboxItem.title}
                  crossOrigin="anonymous"
                  onClick={(e) => e.stopPropagation()}
                  onDoubleClick={() => setZoom((z) => (z === 1 ? 2 : 1))}
                  style={{
                    transform: `scale(${zoom})`,
                    transformOrigin: zoom > 1 ? "top left" : "center center",
                  }}
                  className="m-auto max-h-full max-w-full rounded-lg object-contain shadow-2xl transition-transform duration-150 select-none"
                />
              ) : (
                <video
                  key={lightboxItem.id}
                  src={getMediaUrl(sessionToken, "blob", lightboxItem.id)}
                  controls
                  autoPlay
                  playsInline
                  crossOrigin="anonymous"
                  onClick={(e) => e.stopPropagation()}
                  className="m-auto max-h-full max-w-full rounded-lg bg-black shadow-2xl outline-none"
                />
              )}
            </div>

            {/* Collapsible Right Info / Edit Drawer */}
            {infoOpen && (
              <aside
                className="flex w-80 shrink-0 flex-col border-l border-zinc-800/90 bg-zinc-950 p-4 overflow-y-auto"
                onClick={(e) => e.stopPropagation()}
              >
                <div className="flex items-center justify-between mb-4">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                    Media Details
                  </h3>
                  <button
                    type="button"
                    onClick={() => setInfoOpen(false)}
                    className="text-zinc-500 hover:text-zinc-200 cursor-pointer"
                  >
                    <X className="h-4 w-4" />
                  </button>
                </div>

                <div className="space-y-3.5">
                  <div>
                    <label className="block text-[11px] font-medium text-zinc-400 mb-1">
                      Title
                    </label>
                    <input
                      type="text"
                      value={editTitle}
                      onChange={(e) => setEditTitle(e.target.value)}
                      className="w-full rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-xs text-zinc-100 focus:border-cyan-500 focus:outline-none"
                    />
                  </div>

                  <div>
                    <label className="block text-[11px] font-medium text-zinc-400 mb-1">
                      Folder
                    </label>
                    <select
                      value={editFolderId}
                      onChange={(e) => setEditFolderId(e.target.value)}
                      className="w-full rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-xs text-zinc-100 focus:border-cyan-500 focus:outline-none"
                    >
                      <option value="">No Folder</option>
                      {folders.map((f) => (
                        <option key={f.id} value={f.id}>
                          {f.name}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div>
                    <label className="flex items-center gap-1 text-[11px] font-medium text-zinc-400 mb-1">
                      <Tag className="h-3 w-3" />
                      Tags (comma separated)
                    </label>
                    <input
                      type="text"
                      value={editTagsText}
                      onChange={(e) => setEditTagsText(e.target.value)}
                      placeholder="passport, personal, receipts"
                      className="w-full rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500 focus:outline-none"
                    />
                  </div>

                  <div>
                    <label className="block text-[11px] font-medium text-zinc-400 mb-1">
                      Notes
                    </label>
                    <textarea
                      rows={3}
                      value={editNotes}
                      onChange={(e) => setEditNotes(e.target.value)}
                      placeholder="Encrypted private notes…"
                      className="w-full rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500 focus:outline-none resize-none"
                    />
                  </div>

                  <button
                    type="button"
                    disabled={savingMeta}
                    onClick={() => void handleSaveMeta()}
                    className="w-full inline-flex items-center justify-center gap-1.5 rounded-lg bg-cyan-500 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
                  >
                    <Save className="h-3.5 w-3.5" />
                    {savingMeta ? "Saving…" : "Save Changes"}
                  </button>
                </div>

                {/* Metadata Readout */}
                <div className="mt-5 pt-4 border-t border-zinc-800/80 space-y-2 text-[11px]">
                  <div className="flex justify-between gap-2">
                    <span className="text-zinc-500">Original Name</span>
                    <span className="truncate font-mono text-zinc-300 max-w-[165px]" title={lightboxItem.original_filename}>
                      {lightboxItem.original_filename}
                    </span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-zinc-500">Format</span>
                    <span className="font-mono text-zinc-300">{lightboxItem.mime_type}</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-zinc-500">Size</span>
                    <span className="font-mono text-zinc-300">
                      {formatBytes(lightboxItem.size_bytes)}
                    </span>
                  </div>
                  {lightboxItem.width && lightboxItem.height && (
                    <div className="flex justify-between gap-2">
                      <span className="text-zinc-500">Resolution</span>
                      <span className="font-mono text-zinc-300">
                        {lightboxItem.width} × {lightboxItem.height}
                      </span>
                    </div>
                  )}
                  <div className="flex justify-between gap-2">
                    <span className="text-zinc-500">Added</span>
                    <span className="text-zinc-300">{formatDate(lightboxItem.created_at)}</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-zinc-500">Encryption</span>
                    <span className="text-emerald-400 font-medium">AES-256-GCM</span>
                  </div>
                </div>

                {/* Danger / Trash Actions */}
                <div className="mt-auto pt-5 space-y-2">
                  {lightboxItem.deleted_at === null ? (
                    <button
                      type="button"
                      onClick={() => void handleSoftDelete(lightboxItem.id)}
                      className="w-full inline-flex items-center justify-center gap-1.5 rounded-lg border border-red-900/70 bg-red-950/40 py-2 text-xs font-medium text-red-300 hover:bg-red-900/50 cursor-pointer"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      Move to Trash
                    </button>
                  ) : (
                    <>
                      <button
                        type="button"
                        onClick={() => void handleRestore(lightboxItem.id)}
                        className="w-full inline-flex items-center justify-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-900 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-800 cursor-pointer"
                      >
                        <RotateCcw className="h-3.5 w-3.5" />
                        Restore from Trash
                      </button>
                      <button
                        type="button"
                        onClick={() => void handlePurge(lightboxItem.id)}
                        className="w-full inline-flex items-center justify-center gap-1.5 rounded-lg border border-red-900 bg-red-950/70 py-2 text-xs font-medium text-red-300 hover:bg-red-900/70 cursor-pointer"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                        Delete Forever
                      </button>
                    </>
                  )}
                </div>
              </aside>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
