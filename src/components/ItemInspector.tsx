import { useEffect, useRef, useState } from "react";
import {
  Check,
  ClipboardPaste,
  Clock,
  Copy,
  CreditCard,
  Dice5,
  Download,
  Edit3,
  Eye,
  EyeOff,
  FileText,
  Image as ImageIcon,
  Keyboard,
  KeyRound,
  Lock,
  Paperclip,
  Plus,
  QrCode,
  RotateCcw,
  Save,
  Scan,
  Shield,
  Star,
  Trash2,
  Unlock,
  Upload,
  UserSquare2,
  X,
} from "lucide-react";
import { api } from "../api";
import type {
  AttachmentMeta,
  AutoTypeWindowRule,
  CustomField,
  CustomFieldType,
  Folder,
  VaultItem,
} from "../types";
import { AttachmentPreviewModal } from "./AttachmentPreviewModal";
import { ColorizedSecret } from "./ColorizedSecret";
import { TotpRing } from "./TotpRing";

function formatAttachmentBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

interface ItemInspectorProps {
  item: VaultItem | null;
  folders: Folder[];
  sessionToken: string | null;
  startInEdit?: boolean;
  onSave: (item: VaultItem) => Promise<void>;
  onToggleFavorite: (id: string) => Promise<void>;
  onSoftDelete: (id: string) => Promise<void>;
  onRestore: (id: string) => Promise<void>;
  onPurge: (id: string) => Promise<void>;
  onCopy: (secret: string, label: string) => Promise<void>;
  onRefreshAll: () => Promise<void>;
  onRequestReprompt: (
    itemId: string,
    title: string,
    actionLabel: string,
    onCleared: () => Promise<void> | void,
  ) => void;
  onDirectAutoType: (item: VaultItem) => Promise<void>;
  onToast: (msg: string, tone?: "info" | "error") => void;
  onClose: () => void;
  disableEscapeClose?: boolean;
  onCancelNew?: () => void;
}

export function ItemInspector({
  item,
  folders,
  sessionToken,
  startInEdit = false,
  onSave,
  onToggleFavorite,
  onSoftDelete,
  onRestore,
  onPurge,
  onCopy,
  onRefreshAll,
  onRequestReprompt,
  onDirectAutoType,
  onToast,
  onClose,
  disableEscapeClose = false,
  onCancelNew,
}: ItemInspectorProps) {
  const [editing, setEditing] = useState(startInEdit);
  const [draft, setDraft] = useState<VaultItem | null>(item);
  const [unlockedItem, setUnlockedItem] = useState<VaultItem | null>(null);
  const [grantExpiresAt, setGrantExpiresAt] = useState<number>(0);
  const [grantRemainingSecs, setGrantRemainingSecs] = useState<number>(0);
  const [tagsText, setTagsText] = useState("");
  const [patternsText, setPatternsText] = useState("");
  const [revealed, setRevealed] = useState<Record<string, boolean>>({});
  const [showHistory, setShowHistory] = useState(false);
  const [saving, setSaving] = useState(false);
  const [attBusy, setAttBusy] = useState(false);
  const [qrScanBusy, setQrScanBusy] = useState(false);
  const [previewAtt, setPreviewAtt] = useState<AttachmentMeta | null>(null);
  const [confirmDiscardClose, setConfirmDiscardClose] = useState(false);

  const currentItemIdRef = useRef<string | null>(item?.id ?? null);
  const editingRef = useRef(editing);
  const grantExpiresAtRef = useRef(grantExpiresAt);

  useEffect(() => {
    currentItemIdRef.current = item?.id ?? null;
  }, [item?.id]);

  useEffect(() => {
    editingRef.current = editing;
  }, [editing]);

  useEffect(() => {
    grantExpiresAtRef.current = grantExpiresAt;
  }, [grantExpiresAt]);

  const startGrantCountdown = (secs = 15) => {
    const exp = Date.now() + secs * 1000;
    grantExpiresAtRef.current = exp;
    setGrantExpiresAt(exp);
    setGrantRemainingSecs(secs);
  };

  useEffect(() => {
    setUnlockedItem(null);
    setGrantExpiresAt(0);
    setGrantRemainingSecs(0);
    setPreviewAtt(null);
    setConfirmDiscardClose(false);
    setDraft(item ? structuredClone(item) : null);
    setTagsText(item ? item.tags.join(", ") : "");
    setPatternsText(
      item && item.data.type === "login"
        ? (item.data.auto_type_window_patterns ?? []).join(", ")
        : "",
    );
    setEditing(startInEdit);
    setRevealed({});
    setShowHistory(false);
  }, [item?.id, item?.data.type, item?.created_at, startInEdit]);

  // Keep draft synced when unlockedItem loads or attachments/fields change on non-reprompt items
  useEffect(() => {
    if (!item || editing) return;
    if (unlockedItem && unlockedItem.id === item.id) {
      setDraft(structuredClone(unlockedItem));
      setTagsText(unlockedItem.tags.join(", "));
      if (unlockedItem.data.type === "login") {
        setPatternsText((unlockedItem.data.auto_type_window_patterns ?? []).join(", "));
      }
    } else if (!item.reprompt) {
      setDraft(structuredClone(item));
      setTagsText(item.tags.join(", "));
      if (item.data.type === "login") {
        setPatternsText((item.data.auto_type_window_patterns ?? []).join(", "));
      }
    }
  }, [item, unlockedItem, editing]);

  // Re-fetch unredacted item when an external vault update modifies an unlocked reprompt item
  useEffect(() => {
    if (!item || !item.id || !item.reprompt || editing) return;
    if (!unlockedItem || unlockedItem.id !== item.id) return;
    if (unlockedItem.updated_at === item.updated_at) return;
    if (grantExpiresAtRef.current <= Date.now()) return;
    let cancelled = false;
    void api
      .getItemUnredacted(item.id)
      .then((fresh) => {
        if (!cancelled && currentItemIdRef.current === item.id && !editingRef.current) {
          setUnlockedItem(fresh);
        }
      })
      .catch(() => {
        if (!cancelled && !editingRef.current) {
          setUnlockedItem(null);
          setGrantExpiresAt(0);
          setGrantRemainingSecs(0);
          setPreviewAtt(null);
          setRevealed({});
          setDraft(structuredClone(item));
        }
      });
    return () => {
      cancelled = true;
    };
  }, [item, unlockedItem, editing]);

  // Pure timestamp-based countdown timer for active 15s reprompt clearance
  useEffect(() => {
    if (grantExpiresAt <= 0) {
      setGrantRemainingSecs(0);
      return;
    }
    const tick = () => {
      const rem = Math.max(0, Math.ceil((grantExpiresAt - Date.now()) / 1000));
      setGrantRemainingSecs(rem);
      if (rem <= 0) {
        setGrantExpiresAt(0);
        if (!editingRef.current) {
          setUnlockedItem(null);
          setRevealed({});
          setPreviewAtt(null);
          if (item) {
            setDraft(structuredClone(item));
          }
        }
      }
    };
    tick();
    const t = window.setInterval(tick, 500);
    return () => window.clearInterval(t);
  }, [grantExpiresAt, item]);

  // Close item detail panel on Escape (only when not editing, no modal open, and focus not in a form input)
  useEffect(() => {
    if (!item || !draft) return;

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      if (confirmDiscardClose) {
        e.preventDefault();
        setConfirmDiscardClose(false);
        return;
      }
      if (editing || previewAtt || disableEscapeClose) return;

      const node = e.target as HTMLElement | null;
      if (node) {
        const tag = node.tagName;
        if (
          tag === "INPUT" ||
          tag === "TEXTAREA" ||
          tag === "SELECT" ||
          node.isContentEditable
        ) {
          return;
        }
      }

      e.preventDefault();
      setRevealed({});
      setUnlockedItem(null);
      setGrantExpiresAt(0);
      setGrantRemainingSecs(0);
      setShowHistory(false);
      setPreviewAtt(null);
      setEditing(false);
      setConfirmDiscardClose(false);
      setDraft(null);
      onClose();
    };

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [item, draft, editing, previewAtt, confirmDiscardClose, disableEscapeClose, onClose]);

  if (!item || !draft) {
    return (
      <div className="flex h-full flex-col items-center justify-center text-center p-8 text-zinc-500">
        <Shield className="h-12 w-12 text-zinc-800 mb-3" />
        <p className="text-sm font-medium text-zinc-400">Select an item to inspect</p>
        <p className="text-xs text-zinc-600 mt-1">
          Press <kbd className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-zinc-300">Ctrl+K</kbd> to search,{" "}
          <kbd className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-zinc-300">Ctrl+Alt+A</kbd> for Auto-Type, or{" "}
          <kbd className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-zinc-300">Ctrl+L</kbd> to lock.
        </p>
      </div>
    );
  }

  const isLockedByReprompt =
    !!item.id && item.reprompt && !unlockedItem && !editing;

  const ensureRepromptThen = (
    actionLabel: string,
    fn: (freshItem: VaultItem) => Promise<void> | void,
    options?: { forceFreshFetch?: boolean },
  ) => {
    const targetId = item.id;
    const runSafely = async (resolved: VaultItem) => {
      try {
        await fn(resolved);
      } catch (e) {
        onToast(String(e), "error");
      }
    };
    if (!item.reprompt || !targetId) {
      void runSafely(draft);
      return;
    }
    if (unlockedItem && unlockedItem.id === targetId && grantExpiresAtRef.current > Date.now()) {
      if (options?.forceFreshFetch) {
        void api
          .getItemUnredacted(targetId)
          .then((fresh) => {
            if (currentItemIdRef.current !== targetId) return;
            setUnlockedItem(fresh);
            if (!editingRef.current) {
              setDraft(structuredClone(fresh));
            }
            return runSafely(fresh);
          })
          .catch(() => {
            // Clearance expired on backend: re-prompt cleanly
            onRequestReprompt(targetId, item.title, actionLabel, async () => {
              const full = await api.getItemUnredacted(targetId);
              if (currentItemIdRef.current !== targetId) return;
              setUnlockedItem(full);
              if (!editingRef.current) {
                setDraft(structuredClone(full));
              }
              startGrantCountdown(15);
              await fn(full);
            });
          });
      } else {
        void runSafely(unlockedItem);
      }
      return;
    }
    onRequestReprompt(targetId, item.title, actionLabel, async () => {
      const full = await api.getItemUnredacted(targetId);
      if (currentItemIdRef.current !== targetId) return;
      setUnlockedItem(full);
      if (!editingRef.current) {
        setDraft(structuredClone(full));
      }
      startGrantCountdown(15);
      await fn(full);
    });
  };

  const toggleReveal = (key: string) =>
    setRevealed((prev) => ({ ...prev, [key]: !prev[key] }));

  const hasUnsavedEditChanges = (): boolean => {
    if (!editing) return false;
    const base = unlockedItem ?? item;
    const baseTags = base.tags.join(", ");
    if (tagsText !== baseTags) return true;
    if (base.data.type === "login") {
      const basePatterns = (base.data.auto_type_window_patterns ?? []).join(", ");
      if (patternsText !== basePatterns) return true;
    }
    return JSON.stringify(draft) !== JSON.stringify(base);
  };

  const performClose = () => {
    setRevealed({});
    setUnlockedItem(null);
    setGrantExpiresAt(0);
    setGrantRemainingSecs(0);
    setShowHistory(false);
    setPreviewAtt(null);
    setEditing(false);
    setConfirmDiscardClose(false);
    setDraft(null);
    onClose();
  };

  const handleCloseClick = () => {
    if (editing && hasUnsavedEditChanges()) {
      setConfirmDiscardClose(true);
      return;
    }
    performClose();
  };

  const isTrashed = item.deleted_at !== null;
  const folderName =
    folders.find((f) => f.id === item.folder_id)?.name ?? "No Folder";

  const handleSave = async () => {
    if (!draft.title.trim() || saving) return;
    setSaving(true);
    try {
      const cleanedTags = Array.from(
        new Set(
          tagsText
            .split(",")
            .map((t) => t.trim())
            .filter(Boolean),
        ),
      );
      let nextDraft: VaultItem = { ...draft, tags: cleanedTags };
      if (nextDraft.data.type === "login") {
        const cleanedPatterns = Array.from(
          new Set(
            patternsText
              .split(",")
              .map((p) => p.trim())
              .filter(Boolean),
          ),
        );
        const cleanedUrls = nextDraft.data.urls
          .map((u) => u.trim())
          .filter(Boolean);
        const cleanedRules = (nextDraft.data.auto_type_rules ?? []).filter(
          (r) => r.window_pattern.trim() || r.sequence.trim(),
        );
        nextDraft = {
          ...nextDraft,
          data: {
            ...nextDraft.data,
            urls: cleanedUrls,
            auto_type_window_patterns: cleanedPatterns,
            auto_type_rules: cleanedRules,
          },
        };
      }
      await onSave(nextDraft);
      setEditing(false);
      setUnlockedItem(null);
      setGrantExpiresAt(0);
      setGrantRemainingSecs(0);
      setRevealed({});
      setShowHistory(false);
      setPreviewAtt(null);
    } catch (e) {
      const msg = String(e);
      if (msg.toLowerCase().includes("re-verification")) {
        onRequestReprompt(item.id, item.title, "save edits", async () => {
          startGrantCountdown(15);
          await handleSave();
        });
      } else {
        onToast(msg, "error");
      }
    } finally {
      setSaving(false);
    }
  };

  const handleUploadAttachment = async () => {
    if (!item.id || attBusy) return;
    const targetItemId = item.id;
    let picked: string | null = null;
    try {
      picked = await api.pickOpenFile("Attach Encrypted Document (max 50 MB)");
    } catch (err) {
      onToast(String(err), "error");
      return;
    }
    if (!picked || currentItemIdRef.current !== targetItemId) return;
    const chosenPath = picked;

    const doUpload = async () => {
      setAttBusy(true);
      try {
        const updated = await api.addItemAttachment(targetItemId, chosenPath);
        if (currentItemIdRef.current === targetItemId) {
          setUnlockedItem((prev) =>
            item.reprompt ? (prev ? { ...prev, attachments: updated.attachments } : updated) : null,
          );
          setDraft((prev) =>
            editingRef.current && prev
              ? { ...prev, attachments: updated.attachments }
              : structuredClone(updated),
          );
        }
        await onRefreshAll();
        onToast("Attachment encrypted with AES-256-GCM and saved");
      } catch (err) {
        const msg = String(err);
        if (msg.toLowerCase().includes("re-verification") && currentItemIdRef.current === targetItemId) {
          onRequestReprompt(targetItemId, item.title, "attach an encrypted file", async () => {
            startGrantCountdown(15);
            await doUpload();
          });
        } else {
          onToast(msg, "error");
        }
      } finally {
        setAttBusy(false);
      }
    };

    ensureRepromptThen("attach an encrypted file", doUpload);
  };

  const handleExportAttachment = async (att: AttachmentMeta) => {
    if (!item.id || attBusy) return;
    const targetItemId = item.id;
    let dest: string | null = null;
    try {
      const ext = att.filename.includes(".") ? att.filename.split(".").pop() ?? "" : "";
      dest = await api.pickSaveFile(
        "Export Decrypted Attachment",
        att.filename,
        ext ? `${ext.toUpperCase()} File` : undefined,
        ext ? [ext] : undefined,
      );
    } catch (err) {
      onToast(String(err), "error");
      return;
    }
    if (!dest || currentItemIdRef.current !== targetItemId) return;
    const chosenDest = dest;

    const doExport = async () => {
      setAttBusy(true);
      try {
        await api.exportItemAttachment(targetItemId, att.id, chosenDest);
        onToast(`Exported "${att.filename}"`);
      } catch (err) {
        const msg = String(err);
        if (msg.toLowerCase().includes("re-verification") && currentItemIdRef.current === targetItemId) {
          onRequestReprompt(targetItemId, item.title, `export "${att.filename}"`, async () => {
            startGrantCountdown(15);
            await doExport();
          });
        } else {
          onToast(msg, "error");
        }
      } finally {
        setAttBusy(false);
      }
    };

    ensureRepromptThen(`export "${att.filename}"`, doExport);
  };

  const handleDeleteAttachment = (att: AttachmentMeta) => {
    if (!item.id || attBusy) return;
    const targetItemId = item.id;
    const doDelete = async () => {
      setAttBusy(true);
      try {
        const updated = await api.deleteItemAttachment(targetItemId, att.id);
        if (currentItemIdRef.current === targetItemId) {
          setUnlockedItem((prev) =>
            item.reprompt ? (prev ? { ...prev, attachments: updated.attachments } : updated) : null,
          );
          setDraft((prev) =>
            editingRef.current && prev
              ? { ...prev, attachments: updated.attachments }
              : structuredClone(updated),
          );
        }
        await onRefreshAll();
        onToast(`Removed attachment "${att.filename}" and wiped .ivatt blob`);
      } catch (err) {
        const msg = String(err);
        if (msg.toLowerCase().includes("re-verification") && currentItemIdRef.current === targetItemId) {
          onRequestReprompt(
            targetItemId,
            item.title,
            `delete attachment "${att.filename}"`,
            async () => {
              startGrantCountdown(15);
              await doDelete();
            },
          );
        } else {
          onToast(msg, "error");
        }
      } finally {
        setAttBusy(false);
      }
    };
    ensureRepromptThen(`delete attachment "${att.filename}"`, doDelete);
  };

  const handleScanTotpQr = async (source: "screen" | "clipboard" | "file") => {
    if (draft.data.type !== "login" || qrScanBusy) return;
    const targetItemId = item.id;
    setQrScanBusy(true);
    try {
      let accounts;
      if (source === "screen") {
        accounts = await api.scanTotpQrScreen();
      } else if (source === "clipboard") {
        accounts = await api.scanTotpQrClipboard();
      } else {
        const picked = await api.pickOpenFile(
          "Select 2FA QR Code Screenshot / Image",
          "Image Files",
          ["png", "jpg", "jpeg", "webp", "bmp", "gif"],
        );
        if (!picked) return;
        accounts = await api.scanTotpQrFile(picked);
      }
      if (currentItemIdRef.current !== targetItemId) return;
      if (!accounts || accounts.length === 0) {
        onToast("No valid 2FA TOTP account found in QR code", "error");
        return;
      }
      const first = accounts[0];
      setDraft((prev) => {
        if (!prev || prev.data.type !== "login") return prev;
        return {
          ...prev,
          title: prev.title.trim() ? prev.title : first.issuer,
          data: {
            ...prev.data,
            username: prev.data.username.trim() ? prev.data.username : first.account_name,
            totp_secret: first.secret_or_uri,
          },
        };
      });
      const rawCode = first.preview_code;
      const codeFmt =
        rawCode.length === 8
          ? `${rawCode.slice(0, 4)} ${rawCode.slice(4)}`
          : rawCode.length === 6
            ? `${rawCode.slice(0, 3)} ${rawCode.slice(3)}`
            : rawCode;
      onToast(
        `Scanned 2FA QR for ${first.issuer} — live code: ${codeFmt}${
          accounts.length > 1 ? ` (+${accounts.length - 1} more in QR; use Authenticator tab to bulk import all)` : ""
        }`,
      );
    } catch (err) {
      onToast(String(err), "error");
    } finally {
      setQrScanBusy(false);
    }
  };

  const handleQuickGenerate = async () => {
    if (draft.data.type !== "login") return;
    const targetItemId = item.id;
    try {
      const gen = await api.generateRandomPassword({
        length: 24,
        uppercase: true,
        lowercase: true,
        digits: true,
        symbols: true,
        exclude_ambiguous: true,
      });
      if (currentItemIdRef.current !== targetItemId) return;
      setDraft((prev) => {
        if (!prev || prev.data.type !== "login") return prev;
        return {
          ...prev,
          data: { ...prev.data, password: gen.value },
        };
      });
      setRevealed((p) => ({ ...p, password: true }));
    } catch (err) {
      onToast(String(err), "error");
    }
  };

  const renderTypeBadge = () => {
    switch (draft.data.type) {
      case "login":
        return (
          <span className="inline-flex items-center gap-1 rounded-md bg-cyan-500/10 border border-cyan-500/25 px-2 py-0.5 text-[11px] font-medium text-cyan-300">
            <KeyRound className="h-3 w-3" /> Login
          </span>
        );
      case "card":
        return (
          <span className="inline-flex items-center gap-1 rounded-md bg-emerald-500/10 border border-emerald-500/25 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
            <CreditCard className="h-3 w-3" /> Card
          </span>
        );
      case "secure_note":
        return (
          <span className="inline-flex items-center gap-1 rounded-md bg-violet-500/10 border border-violet-500/25 px-2 py-0.5 text-[11px] font-medium text-violet-300">
            <FileText className="h-3 w-3" /> Secure Note
          </span>
        );
      case "recovery_key":
        return (
          <span className="inline-flex items-center gap-1 rounded-md bg-amber-500/10 border border-amber-500/25 px-2 py-0.5 text-[11px] font-medium text-amber-300">
            <Shield className="h-3 w-3" /> Key / Seed
          </span>
        );
      case "identity":
        return (
          <span className="inline-flex items-center gap-1 rounded-md bg-sky-500/10 border border-sky-500/25 px-2 py-0.5 text-[11px] font-medium text-sky-300">
            <UserSquare2 className="h-3 w-3" /> Identity
          </span>
        );
    }
  };

  return (
    <div className="flex h-full flex-col bg-zinc-950">
      {/* Header Bar */}
      <div className="flex items-center justify-between gap-3 border-b border-zinc-800/90 px-6 py-4">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            {renderTypeBadge()}
            {draft.reprompt && (
              <span className="inline-flex items-center gap-1 rounded-md bg-amber-500/15 border border-amber-500/35 px-2 py-0.5 text-[11px] font-medium text-amber-300">
                <Lock className="h-3 w-3" />
                Re-prompt{grantRemainingSecs > 0 ? ` (${grantRemainingSecs}s)` : ""}
              </span>
            )}
            {!editing && (
              <span className="text-xs text-zinc-500">{folderName}</span>
            )}
            {isTrashed && (
              <span className="rounded bg-red-950/70 border border-red-900 px-2 py-0.5 text-[11px] text-red-300">
                In Trash (auto-purges after 30d)
              </span>
            )}
          </div>
          {editing ? (
            <input
              type="text"
              value={draft.title}
              onChange={(e) => setDraft({ ...draft, title: e.target.value })}
              placeholder="Item Title (e.g. GitHub, Chase Visa, Passport Identity)…"
              autoFocus
              className="mt-2 w-full rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-base font-semibold text-zinc-100 focus:border-cyan-500 focus:outline-none"
            />
          ) : (
            <h2 className="mt-1.5 truncate text-lg font-semibold text-zinc-100">
              {item.title}
            </h2>
          )}
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {isTrashed ? (
            <>
              <button
                type="button"
                onClick={() => void onRestore(item.id)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-700/60 bg-emerald-950/40 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-900/40 cursor-pointer"
              >
                <RotateCcw className="h-3.5 w-3.5" /> Restore
              </button>
              <button
                type="button"
                onClick={() =>
                  ensureRepromptThen("permanently purge this item", async () => {
                    await onPurge(item.id);
                  })
                }
                className="inline-flex items-center gap-1.5 rounded-lg border border-red-800 bg-red-950/60 px-3 py-1.5 text-xs font-medium text-red-300 hover:bg-red-900/60 cursor-pointer"
              >
                <Trash2 className="h-3.5 w-3.5" /> Purge Forever
              </button>
            </>
          ) : editing ? (
            <>
              <button
                type="button"
                onClick={() => {
                  if (!item.id && onCancelNew) {
                    onCancelNew();
                  } else {
                    setEditing(false);
                    setRevealed({});
                    setShowHistory(false);
                    const grantStillValid =
                      !item.reprompt || grantExpiresAtRef.current > Date.now();
                    if (!grantStillValid) {
                      setUnlockedItem(null);
                      setGrantExpiresAt(0);
                      setGrantRemainingSecs(0);
                      setPreviewAtt(null);
                      setDraft(structuredClone(item));
                      setTagsText(item.tags.join(", "));
                      if (item.data.type === "login") {
                        setPatternsText((item.data.auto_type_window_patterns ?? []).join(", "));
                      }
                    } else {
                      const base = unlockedItem ?? item;
                      setDraft(structuredClone(base));
                      setTagsText(base.tags.join(", "));
                      if (base.data.type === "login") {
                        setPatternsText((base.data.auto_type_window_patterns ?? []).join(", "));
                      }
                    }
                  }
                }}
                className="inline-flex items-center gap-1 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-300 hover:bg-zinc-800 cursor-pointer"
              >
                <X className="h-3.5 w-3.5" /> Cancel
              </button>
              <button
                type="button"
                disabled={saving || !draft.title.trim()}
                onClick={() => void handleSave()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3.5 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
              >
                <Save className="h-3.5 w-3.5" /> {saving ? "Encrypting…" : "Save"}
              </button>
            </>
          ) : (
            <>
              {item.data.type === "login" && (
                <button
                  type="button"
                  onClick={() =>
                    ensureRepromptThen("Auto-Type this login", async (fresh) => {
                      await onDirectAutoType(fresh);
                    })
                  }
                  className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/35 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20 cursor-pointer"
                  title="Auto-Type into previous external window (Ctrl+Shift+A)"
                >
                  <Keyboard className="h-3.5 w-3.5" /> Auto-Type
                </button>
              )}
              <button
                type="button"
                onClick={() => void onToggleFavorite(item.id)}
                className={`rounded-lg border p-2 transition-colors cursor-pointer ${
                  item.favorite
                    ? "border-amber-500/40 bg-amber-500/10 text-amber-400"
                    : "border-zinc-800 bg-zinc-900 text-zinc-400 hover:text-zinc-200"
                }`}
                title="Toggle Favorite"
              >
                <Star className={`h-4 w-4 ${item.favorite ? "fill-amber-400" : ""}`} />
              </button>
              <button
                type="button"
                onClick={() =>
                  ensureRepromptThen(
                    "edit this item",
                    (fresh) => {
                      setDraft(structuredClone(fresh));
                      setTagsText(fresh.tags.join(", "));
                      if (fresh.data.type === "login") {
                        setPatternsText((fresh.data.auto_type_window_patterns ?? []).join(", "));
                      }
                      setEditing(true);
                    },
                    { forceFreshFetch: true },
                  )
                }
                className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-800 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-700 cursor-pointer"
              >
                <Edit3 className="h-3.5 w-3.5" /> Edit
              </button>
              <button
                type="button"
                onClick={() =>
                  ensureRepromptThen("move this item to Trash", async () => {
                    await onSoftDelete(item.id);
                  })
                }
                className="rounded-lg border border-zinc-800 bg-zinc-900 p-2 text-zinc-400 hover:border-red-900/70 hover:text-red-400 cursor-pointer"
                title="Move to Trash"
              >
                <Trash2 className="h-4 w-4" />
              </button>
            </>
          )}
          <button
            type="button"
            onClick={handleCloseClick}
            className="rounded-lg border border-zinc-800 bg-zinc-900 p-2 text-zinc-400 transition-colors hover:border-zinc-700 hover:bg-zinc-800 hover:text-zinc-200 cursor-pointer"
            title="Close (Esc)"
            aria-label="Close item details"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      </div>

      {/* Body */}
      <div className="flex-1 overflow-y-auto px-6 py-5 space-y-5">
        {editing && (
          <div className="space-y-3 rounded-xl border border-zinc-800 bg-zinc-900/50 p-3.5">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-[11px] font-medium text-zinc-400 mb-1">
                  Folder
                </label>
                <select
                  value={draft.folder_id ?? ""}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      folder_id: e.target.value || null,
                    })
                  }
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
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
                <label className="block text-[11px] font-medium text-zinc-400 mb-1">
                  Tags (comma-separated)
                </label>
                <input
                  type="text"
                  value={tagsText}
                  onChange={(e) => setTagsText(e.target.value)}
                  placeholder="work, finance, critical"
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
                />
              </div>
            </div>

            <label className="flex items-center gap-2.5 pt-2 border-t border-zinc-800/80 text-xs text-zinc-300 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={draft.reprompt}
                onChange={(e) => setDraft({ ...draft, reprompt: e.target.checked })}
                className="h-3.5 w-3.5 accent-amber-500 cursor-pointer"
              />
              <Lock className="h-3.5 w-3.5 text-amber-400" />
              <span>
                Require Master Password to access this item{" "}
                <span className="text-zinc-500">(enforced strictly in Rust)</span>
              </span>
            </label>
          </div>
        )}

        {/* Per-Item Master Password Re-prompt Lock Screen */}
        {isLockedByReprompt ? (
          <div className="flex flex-col items-center justify-center rounded-2xl border border-amber-500/35 bg-amber-500/5 px-6 py-12 text-center">
            <div className="flex h-14 w-14 items-center justify-center rounded-2xl border border-amber-500/40 bg-amber-500/10 mb-4">
              <Lock className="h-7 w-7 text-amber-400" />
            </div>
            <h3 className="text-base font-semibold text-zinc-100">
              Protected by Master Password Re-prompt
            </h3>
            <p className="mt-1.5 max-w-md text-xs text-zinc-400 leading-relaxed">
              Secret fields, attachments, Auto-Type, and live 2FA codes for{" "}
              <span className="text-zinc-200 font-medium">{item.title}</span> stay redacted in
              Rust until you re-verify your Master Password.
            </p>
            <button
              type="button"
              onClick={() =>
                ensureRepromptThen("view and access this item", () => {})
              }
              className="mt-5 inline-flex items-center gap-2 rounded-lg bg-amber-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-amber-400 cursor-pointer"
            >
              <Unlock className="h-3.5 w-3.5" />
              Verify Master Password to Unlock Item
            </button>
          </div>
        ) : (
          <>

        {/* LOGIN */}
        {draft.data.type === "login" && (
          <div className="space-y-4">
            {/* Username */}
            <FieldCard
              label="Username / Email"
              editing={editing}
              value={draft.data.username}
              onCopy={
                draft.data.username
                  ? () => void onCopy(draft.data.type === "login" ? draft.data.username : "", "Username")
                  : undefined
              }
            >
              {editing ? (
                <input
                  type="text"
                  value={draft.data.username}
                  onChange={(e) =>
                    draft.data.type === "login" &&
                    setDraft({
                      ...draft,
                      data: { ...draft.data, username: e.target.value },
                    })
                  }
                  placeholder="name@domain.com"
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-sm text-zinc-100 focus:border-cyan-500 focus:outline-none"
                />
              ) : (
                <div className="font-mono text-sm text-zinc-100 selectable">
                  {draft.data.username || <span className="text-zinc-600">—</span>}
                </div>
              )}
            </FieldCard>

            {/* Password */}
            <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-3.5">
              <div className="flex items-center justify-between mb-1.5">
                <span className="text-[11px] font-medium text-zinc-400">Password</span>
                <div className="flex items-center gap-1.5">
                  {editing && (
                    <button
                      type="button"
                      onClick={() => void handleQuickGenerate()}
                      className="inline-flex items-center gap-1 rounded border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 text-[11px] text-cyan-300 hover:bg-cyan-500/20 cursor-pointer"
                    >
                      <Dice5 className="h-3 w-3" /> Generate
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => toggleReveal("password")}
                    className="rounded p-1 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200 cursor-pointer"
                    title={revealed.password ? "Hide" : "Reveal"}
                  >
                    {revealed.password ? (
                      <EyeOff className="h-3.5 w-3.5" />
                    ) : (
                      <Eye className="h-3.5 w-3.5" />
                    )}
                  </button>
                  {!editing && draft.data.password && (
                    <button
                      type="button"
                      onClick={() =>
                        draft.data.type === "login" &&
                        void onCopy(draft.data.password, "Password")
                      }
                      className="inline-flex items-center gap-1 rounded border border-zinc-700 bg-zinc-800 px-2 py-0.5 text-[11px] text-zinc-200 hover:border-cyan-500/50 cursor-pointer"
                    >
                      <Copy className="h-3 w-3" /> Copy
                    </button>
                  )}
                </div>
              </div>
              {editing ? (
                <input
                  type={revealed.password ? "text" : "password"}
                  value={draft.data.password}
                  onChange={(e) =>
                    draft.data.type === "login" &&
                    setDraft({
                      ...draft,
                      data: { ...draft.data, password: e.target.value },
                    })
                  }
                  placeholder="Enter or generate password…"
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-sm text-zinc-100 focus:border-cyan-500 focus:outline-none"
                />
              ) : (
                <div className="text-sm">
                  {draft.data.password ? (
                    <ColorizedSecret
                      value={draft.data.password}
                      masked={!revealed.password}
                    />
                  ) : (
                    <span className="text-zinc-600">—</span>
                  )}
                </div>
              )}
            </div>

            {/* Built-in Website TOTP Authenticator */}
            {!editing && draft.data.totp_secret && (
              <TotpRing
                secretOrUri={draft.data.totp_secret}
                onCopy={(code) => void onCopy(code, "2FA TOTP Code")}
              />
            )}

            {editing && (
              <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-3.5 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <label className="text-[11px] font-medium text-zinc-400 flex items-center gap-1.5">
                    <QrCode className="h-3.5 w-3.5 text-cyan-400" />
                    Website 2FA TOTP Secret (Base32 or otpauth:// URI)
                  </label>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <button
                      type="button"
                      disabled={qrScanBusy}
                      onClick={() => void handleScanTotpQr("screen")}
                      title="Hide IronVault briefly and scan a 2FA QR code currently visible on your screen"
                      className="inline-flex items-center gap-1 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-2 py-1 text-[11px] font-medium text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-50 cursor-pointer"
                    >
                      <Scan className="h-3 w-3" />
                      {qrScanBusy ? "Scanning…" : "Scan Screen"}
                    </button>
                    <button
                      type="button"
                      disabled={qrScanBusy}
                      onClick={() => void handleScanTotpQr("clipboard")}
                      title="Scan a QR screenshot copied with Win+Shift+S or PrintScreen"
                      className="inline-flex items-center gap-1 rounded-md border border-zinc-700 bg-zinc-800 px-2 py-1 text-[11px] font-medium text-zinc-200 hover:bg-zinc-700 disabled:opacity-50 cursor-pointer"
                    >
                      <ClipboardPaste className="h-3 w-3" />
                      Paste QR
                    </button>
                    <button
                      type="button"
                      disabled={qrScanBusy}
                      onClick={() => void handleScanTotpQr("file")}
                      title="Pick a saved QR screenshot image file (.png, .jpg, .webp, .bmp)"
                      className="inline-flex items-center gap-1 rounded-md border border-zinc-700 bg-zinc-800 px-2 py-1 text-[11px] font-medium text-zinc-200 hover:bg-zinc-700 disabled:opacity-50 cursor-pointer"
                    >
                      <ImageIcon className="h-3 w-3" />
                      QR Image…
                    </button>
                  </div>
                </div>
                <input
                  type="text"
                  value={draft.data.totp_secret ?? ""}
                  onChange={(e) =>
                    draft.data.type === "login" &&
                    setDraft({
                      ...draft,
                      data: {
                        ...draft.data,
                        totp_secret: e.target.value.trim() ? e.target.value : null,
                      },
                    })
                  }
                  placeholder="JBSWY3DPEHPK3PXP or otpauth://totp/…"
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100 focus:border-cyan-500 focus:outline-none"
                />
                <p className="text-[10px] text-zinc-500">
                  Tip: Open the website&apos;s 2FA QR code and click <strong>Scan Screen</strong>, or snip it with <kbd className="rounded bg-zinc-800 px-1 py-0.5 font-mono text-zinc-300">Win+Shift+S</kbd> and click <strong>Paste QR</strong> (100% offline, no temp files).
                </p>
              </div>
            )}

            {/* URLs */}
            <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-3.5">
              <div className="flex items-center justify-between mb-1.5">
                <span className="text-[11px] font-medium text-zinc-400">Website URLs</span>
                {editing && (
                  <button
                    type="button"
                    onClick={() =>
                      draft.data.type === "login" &&
                      setDraft({
                        ...draft,
                        data: { ...draft.data, urls: [...draft.data.urls, ""] },
                      })
                    }
                    className="inline-flex items-center gap-1 text-[11px] text-cyan-400 hover:text-cyan-300 cursor-pointer"
                  >
                    <Plus className="h-3 w-3" /> Add URL
                  </button>
                )}
              </div>
              {editing ? (
                <div className="space-y-2">
                  {draft.data.urls.map((u, idx) => (
                    <div key={idx} className="flex gap-2">
                      <input
                        type="text"
                        value={u}
                        onChange={(e) => {
                          if (draft.data.type !== "login") return;
                          const urls = [...draft.data.urls];
                          urls[idx] = e.target.value;
                          setDraft({ ...draft, data: { ...draft.data, urls } });
                        }}
                        placeholder="https://example.com"
                        className="flex-1 rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
                      />
                      <button
                        type="button"
                        onClick={() => {
                          if (draft.data.type !== "login") return;
                          const urls = draft.data.urls.filter((_, i) => i !== idx);
                          setDraft({ ...draft, data: { ...draft.data, urls } });
                        }}
                        className="rounded-lg border border-zinc-800 px-2 text-zinc-400 hover:text-red-400 cursor-pointer"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))}
                  {draft.data.urls.length === 0 && (
                    <p className="text-xs text-zinc-600">No URLs added</p>
                  )}
                </div>
              ) : draft.data.urls.length > 0 ? (
                <div className="space-y-1.5">
                  {draft.data.urls.map((u, idx) => (
                    <div
                      key={idx}
                      className="flex items-center justify-between gap-2 font-mono text-xs text-cyan-300"
                    >
                      <span className="truncate selectable">{u}</span>
                      <button
                        type="button"
                        onClick={() => void onCopy(u, "URL")}
                        className="shrink-0 rounded p-1 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200 cursor-pointer"
                      >
                        <Copy className="h-3 w-3" />
                      </button>
                    </div>
                  ))}
                </div>
              ) : (
                <span className="text-xs text-zinc-600">—</span>
              )}
            </div>

            {/* Custom Fields */}
            <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-3.5">
              <div className="flex items-center justify-between mb-2">
                <span className="text-[11px] font-medium text-zinc-400">Custom Fields</span>
                {editing && (
                  <button
                    type="button"
                    onClick={() => {
                      if (draft.data.type !== "login") return;
                      const cf: CustomField = { name: "", value: "", field_type: "text" };
                      setDraft({
                        ...draft,
                        data: {
                          ...draft.data,
                          custom_fields: [...draft.data.custom_fields, cf],
                        },
                      });
                    }}
                    className="inline-flex items-center gap-1 text-[11px] text-cyan-400 hover:text-cyan-300 cursor-pointer"
                  >
                    <Plus className="h-3 w-3" /> Add Field
                  </button>
                )}
              </div>
              {editing ? (
                <div className="space-y-2">
                  {draft.data.custom_fields.map((cf, idx) => (
                    <div key={idx} className="flex items-center gap-2">
                      <select
                        value={cf.field_type}
                        onChange={(e) => {
                          if (draft.data.type !== "login") return;
                          const list = [...draft.data.custom_fields];
                          list[idx] = {
                            ...cf,
                            field_type: e.target.value as CustomFieldType,
                            value: e.target.value === "boolean" ? "true" : cf.value,
                          };
                          setDraft({ ...draft, data: { ...draft.data, custom_fields: list } });
                        }}
                        className="rounded-lg border border-zinc-700 bg-zinc-950 px-2 py-1.5 text-xs text-zinc-300"
                      >
                        <option value="text">Text</option>
                        <option value="hidden">Hidden</option>
                        <option value="boolean">Boolean</option>
                      </select>
                      <input
                        type="text"
                        value={cf.name}
                        onChange={(e) => {
                          if (draft.data.type !== "login") return;
                          const list = [...draft.data.custom_fields];
                          list[idx] = { ...cf, name: e.target.value };
                          setDraft({ ...draft, data: { ...draft.data, custom_fields: list } });
                        }}
                        placeholder="Field name"
                        className="w-36 rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-200"
                      />
                      {cf.field_type === "boolean" ? (
                        <label className="flex flex-1 items-center gap-2 text-xs text-zinc-300">
                          <input
                            type="checkbox"
                            checked={cf.value === "true"}
                            onChange={(e) => {
                              if (draft.data.type !== "login") return;
                              const list = [...draft.data.custom_fields];
                              list[idx] = { ...cf, value: e.target.checked ? "true" : "false" };
                              setDraft({ ...draft, data: { ...draft.data, custom_fields: list } });
                            }}
                            className="accent-cyan-500"
                          />
                          {cf.value === "true" ? "Yes" : "No"}
                        </label>
                      ) : (
                        <input
                          type={cf.field_type === "hidden" ? "password" : "text"}
                          value={cf.value}
                          onChange={(e) => {
                            if (draft.data.type !== "login") return;
                            const list = [...draft.data.custom_fields];
                            list[idx] = { ...cf, value: e.target.value };
                            setDraft({ ...draft, data: { ...draft.data, custom_fields: list } });
                          }}
                          placeholder="Value"
                          className="flex-1 rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono text-xs text-zinc-200"
                        />
                      )}
                      <button
                        type="button"
                        onClick={() => {
                          if (draft.data.type !== "login") return;
                          const list = draft.data.custom_fields.filter((_, i) => i !== idx);
                          setDraft({ ...draft, data: { ...draft.data, custom_fields: list } });
                        }}
                        className="rounded p-1 text-zinc-500 hover:text-red-400 cursor-pointer"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))}
                  {draft.data.custom_fields.length === 0 && (
                    <p className="text-xs text-zinc-600">No custom fields</p>
                  )}
                </div>
              ) : draft.data.custom_fields.length > 0 ? (
                <div className="space-y-2">
                  {draft.data.custom_fields.map((cf, idx) => {
                    const rk = `cf-${cf.name}-${idx}`;
                    return (
                      <div
                        key={idx}
                        className="flex items-center justify-between gap-2 rounded-lg border border-zinc-800/80 bg-zinc-950/60 px-3 py-2"
                      >
                        <div className="min-w-0">
                          <div className="text-[11px] text-zinc-400">{cf.name}</div>
                          <div className="text-xs mt-0.5">
                            {cf.field_type === "boolean" ? (
                              <span className="inline-flex items-center gap-1 text-cyan-300">
                                <Check className="h-3 w-3" />{" "}
                                {cf.value === "true" ? "Enabled / True" : "Disabled / False"}
                              </span>
                            ) : cf.field_type === "hidden" ? (
                              <ColorizedSecret value={cf.value} masked={!revealed[rk]} />
                            ) : (
                              <span className="font-mono text-zinc-200 selectable">{cf.value}</span>
                            )}
                          </div>
                        </div>
                        <div className="flex items-center gap-1 shrink-0">
                          {cf.field_type === "hidden" && (
                            <button
                              type="button"
                              onClick={() => toggleReveal(rk)}
                              className="rounded p-1 text-zinc-400 hover:bg-zinc-800 cursor-pointer"
                            >
                              {revealed[rk] ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                            </button>
                          )}
                          {cf.field_type !== "boolean" && (
                            <button
                              type="button"
                              onClick={() => void onCopy(cf.value, cf.name || "Field")}
                              className="rounded p-1 text-zinc-400 hover:bg-zinc-800 cursor-pointer"
                            >
                              <Copy className="h-3.5 w-3.5" />
                            </button>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <span className="text-xs text-zinc-600">—</span>
              )}
            </div>

            {/* Auto-Type Configuration (Login Edit) */}
            {editing && (
              <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-3.5 space-y-2.5">
                <div className="flex items-center gap-1.5 text-[11px] font-medium text-cyan-300">
                  <Keyboard className="h-3.5 w-3.5" />
                  Auto-Type Sequence & Window Title Patterns (Optional)
                </div>
                <div>
                  <label className="block text-[10px] text-zinc-400 mb-1">
                    Sequence (default: {"{USERNAME}{TAB}{PASSWORD}{ENTER}"} — supports {"{TOTP}"}, {"{SPACE}"}, {"{DELAY 200}"})
                  </label>
                  <input
                    type="text"
                    value={draft.data.auto_type_sequence ?? ""}
                    onChange={(e) =>
                      draft.data.type === "login" &&
                      setDraft({
                        ...draft,
                        data: {
                          ...draft.data,
                          auto_type_sequence: e.target.value.trim() ? e.target.value : null,
                        },
                      })
                    }
                    placeholder="{USERNAME}{TAB}{PASSWORD}{ENTER}"
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-100 focus:border-cyan-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-[10px] text-zinc-400 mb-1">
                    Custom Window Title Match Patterns (comma-separated, supports * wildcard)
                  </label>
                  <input
                    type="text"
                    value={patternsText}
                    onChange={(e) => setPatternsText(e.target.value)}
                    placeholder="*Sign in to GitHub*, *AWS Console*"
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-100 focus:border-cyan-500 focus:outline-none"
                  />
                </div>

                <label className="flex items-center gap-2 pt-1 text-[11px] text-zinc-300 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={!!draft.data.auto_type_obfuscate}
                    onChange={(e) =>
                      draft.data.type === "login" &&
                      setDraft({
                        ...draft,
                        data: { ...draft.data, auto_type_obfuscate: e.target.checked },
                      })
                    }
                    className="accent-indigo-500 cursor-pointer"
                  />
                  <span>
                    Enable Two-Channel Auto-Type Obfuscation{" "}
                    <span className="text-zinc-500">(splits secret across SendInput + Win+V-excluded paste)</span>
                  </span>
                </label>

                <div className="pt-2 border-t border-zinc-800/80 space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-[10px] font-medium text-zinc-400">
                      Per-Window Sequence Overrides (e.g. *Two-factor* → {"{TOTP}{ENTER}"})
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        if (draft.data.type !== "login") return;
                        const nextRule: AutoTypeWindowRule = {
                          window_pattern: "",
                          sequence: "{TOTP}{ENTER}",
                        };
                        setDraft({
                          ...draft,
                          data: {
                            ...draft.data,
                            auto_type_rules: [...(draft.data.auto_type_rules ?? []), nextRule],
                          },
                        });
                      }}
                      className="inline-flex items-center gap-1 text-[11px] text-cyan-400 hover:text-cyan-300 cursor-pointer"
                    >
                      <Plus className="h-3 w-3" /> Add Rule
                    </button>
                  </div>
                  {(draft.data.auto_type_rules ?? []).map((rule, ridx) => (
                    <div key={ridx} className="flex items-center gap-2">
                      <input
                        type="text"
                        value={rule.window_pattern}
                        onChange={(e) => {
                          if (draft.data.type !== "login") return;
                          const rules = [...(draft.data.auto_type_rules ?? [])];
                          rules[ridx] = { ...rule, window_pattern: e.target.value };
                          setDraft({ ...draft, data: { ...draft.data, auto_type_rules: rules } });
                        }}
                        placeholder="*Two-factor*"
                        className="flex-1 rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1 font-mono text-[11px] text-zinc-200"
                      />
                      <input
                        type="text"
                        value={rule.sequence}
                        onChange={(e) => {
                          if (draft.data.type !== "login") return;
                          const rules = [...(draft.data.auto_type_rules ?? [])];
                          rules[ridx] = { ...rule, sequence: e.target.value };
                          setDraft({ ...draft, data: { ...draft.data, auto_type_rules: rules } });
                        }}
                        placeholder="{TOTP}{ENTER}"
                        className="flex-1 rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1 font-mono text-[11px] text-cyan-300"
                      />
                      <button
                        type="button"
                        onClick={() => {
                          if (draft.data.type !== "login") return;
                          const rules = (draft.data.auto_type_rules ?? []).filter((_, i) => i !== ridx);
                          setDraft({ ...draft, data: { ...draft.data, auto_type_rules: rules } });
                        }}
                        className="rounded p-1 text-zinc-500 hover:text-red-400 cursor-pointer"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Notes */}
            <NotesField
              editing={editing}
              value={draft.data.notes}
              onChange={(val) =>
                draft.data.type === "login" &&
                setDraft({ ...draft, data: { ...draft.data, notes: val } })
              }
            />

            {/* Password History */}
            {!editing && draft.data.password_history.length > 0 && (
              <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-3.5">
                <button
                  type="button"
                  onClick={() => setShowHistory((s) => !s)}
                  className="flex w-full items-center justify-between text-xs font-medium text-zinc-300 cursor-pointer"
                >
                  <span className="inline-flex items-center gap-1.5">
                    <Clock className="h-3.5 w-3.5 text-zinc-400" />
                    Password History ({draft.data.password_history.length})
                  </span>
                  <span className="text-[11px] text-cyan-400">
                    {showHistory ? "Hide" : "Show"}
                  </span>
                </button>
                {showHistory && (
                  <div className="mt-3 space-y-2 border-t border-zinc-800 pt-2.5">
                    {draft.data.password_history.map((h, i) => {
                      const hk = `hist-${h.changed_at}-${i}`;
                      return (
                        <div
                          key={i}
                          className="flex items-center justify-between gap-2 text-xs"
                        >
                          <div className="min-w-0">
                            <ColorizedSecret
                              value={h.password}
                              masked={!revealed[hk]}
                            />
                            <div className="text-[10px] text-zinc-500">
                              Changed {new Date(h.changed_at).toLocaleString()}
                            </div>
                          </div>
                          <div className="flex items-center gap-1">
                            <button
                              type="button"
                              onClick={() => toggleReveal(hk)}
                              className="rounded p-1 text-zinc-400 hover:bg-zinc-800 cursor-pointer"
                            >
                              {revealed[hk] ? <EyeOff className="h-3 w-3" /> : <Eye className="h-3 w-3" />}
                            </button>
                            <button
                              type="button"
                              onClick={() => void onCopy(h.password, "Historical Password")}
                              className="rounded p-1 text-zinc-400 hover:bg-zinc-800 cursor-pointer"
                            >
                              <Copy className="h-3 w-3" />
                            </button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {/* CREDIT / DEBIT CARD */}
        {draft.data.type === "card" && (
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-3">
              <FieldCard
                label="Cardholder Name"
                editing={editing}
                value={draft.data.cardholder}
                onCopy={
                  draft.data.cardholder
                    ? () => void onCopy(draft.data.type === "card" ? draft.data.cardholder : "", "Cardholder")
                    : undefined
                }
              >
                {editing ? (
                  <input
                    type="text"
                    value={draft.data.cardholder}
                    onChange={(e) =>
                      draft.data.type === "card" &&
                      setDraft({ ...draft, data: { ...draft.data, cardholder: e.target.value } })
                    }
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-sm text-zinc-100"
                  />
                ) : (
                  <span className="text-sm text-zinc-100 selectable">{draft.data.cardholder || "—"}</span>
                )}
              </FieldCard>

              <FieldCard label="Brand / Network" editing={editing} value={draft.data.brand}>
                {editing ? (
                  <input
                    type="text"
                    value={draft.data.brand}
                    onChange={(e) =>
                      draft.data.type === "card" &&
                      setDraft({ ...draft, data: { ...draft.data, brand: e.target.value } })
                    }
                    placeholder="Visa / Mastercard / Amex"
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-sm text-zinc-100"
                  />
                ) : (
                  <span className="text-sm text-zinc-100">{draft.data.brand || "—"}</span>
                )}
              </FieldCard>
            </div>

            <FieldCard
              label="Card Number"
              editing={editing}
              value={draft.data.number}
              onCopy={
                draft.data.number
                  ? () => void onCopy(draft.data.type === "card" ? draft.data.number : "", "Card Number")
                  : undefined
              }
            >
              {editing ? (
                <input
                  type="text"
                  value={draft.data.number}
                  onChange={(e) =>
                    draft.data.type === "card" &&
                    setDraft({ ...draft, data: { ...draft.data, number: e.target.value } })
                  }
                  placeholder="4532 •••• •••• 1234"
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-sm text-zinc-100"
                />
              ) : (
                <ColorizedSecret
                  value={draft.data.number}
                  masked={!revealed.cardnum}
                />
              )}
              {!editing && draft.data.number && (
                <button
                  type="button"
                  onClick={() => toggleReveal("cardnum")}
                  className="ml-2 text-xs text-cyan-400 hover:underline cursor-pointer"
                >
                  {revealed.cardnum ? "Hide" : "Reveal"}
                </button>
              )}
            </FieldCard>

            <div className="grid grid-cols-3 gap-3">
              <FieldCard label="Expiry (MM / YYYY)" editing={editing} value={`${draft.data.expiry_month}/${draft.data.expiry_year}`}>
                {editing ? (
                  <div className="flex gap-1.5">
                    <input
                      type="text"
                      value={draft.data.expiry_month}
                      onChange={(e) =>
                        draft.data.type === "card" &&
                        setDraft({ ...draft, data: { ...draft.data, expiry_month: e.target.value } })
                      }
                      placeholder="MM"
                      className="w-16 rounded-lg border border-zinc-700 bg-zinc-950 px-2 py-1.5 font-mono text-xs text-zinc-100"
                    />
                    <input
                      type="text"
                      value={draft.data.expiry_year}
                      onChange={(e) =>
                        draft.data.type === "card" &&
                        setDraft({ ...draft, data: { ...draft.data, expiry_year: e.target.value } })
                      }
                      placeholder="YYYY"
                      className="flex-1 rounded-lg border border-zinc-700 bg-zinc-950 px-2 py-1.5 font-mono text-xs text-zinc-100"
                    />
                  </div>
                ) : (
                  <span className="font-mono text-sm text-zinc-100">
                    {draft.data.expiry_month || "--"} / {draft.data.expiry_year || "----"}
                  </span>
                )}
              </FieldCard>

              <SecretInlineField
                label="CVV"
                editing={editing}
                value={draft.data.cvv}
                revealed={!!revealed.cvv}
                onToggleReveal={() => toggleReveal("cvv")}
                onChange={(v) =>
                  draft.data.type === "card" &&
                  setDraft({ ...draft, data: { ...draft.data, cvv: v } })
                }
                onCopy={() => draft.data.type === "card" && void onCopy(draft.data.cvv, "CVV")}
              />

              <SecretInlineField
                label="PIN"
                editing={editing}
                value={draft.data.pin}
                revealed={!!revealed.pin}
                onToggleReveal={() => toggleReveal("pin")}
                onChange={(v) =>
                  draft.data.type === "card" &&
                  setDraft({ ...draft, data: { ...draft.data, pin: v } })
                }
                onCopy={() => draft.data.type === "card" && void onCopy(draft.data.pin, "PIN")}
              />
            </div>

            <CustomFieldsSection
              editing={editing}
              fields={draft.data.custom_fields ?? []}
              revealed={revealed}
              keyPrefix="card-cf"
              onToggleReveal={toggleReveal}
              onCopy={onCopy}
              onChange={(fields) =>
                draft.data.type === "card" &&
                setDraft({ ...draft, data: { ...draft.data, custom_fields: fields } })
              }
            />

            <NotesField
              editing={editing}
              value={draft.data.notes}
              onChange={(val) =>
                draft.data.type === "card" &&
                setDraft({ ...draft, data: { ...draft.data, notes: val } })
              }
            />
          </div>
        )}

        {/* SECURE NOTE */}
        {draft.data.type === "secure_note" && (
          <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-4">
            <div className="flex items-center justify-between mb-2">
              <span className="text-[11px] font-medium text-zinc-400">
                Encrypted Markdown Note
              </span>
              {!editing && draft.data.content && (
                <button
                  type="button"
                  onClick={() =>
                    draft.data.type === "secure_note" &&
                    void onCopy(draft.data.content, "Secure Note")
                  }
                  className="inline-flex items-center gap-1 rounded border border-zinc-700 bg-zinc-800 px-2 py-0.5 text-[11px] text-zinc-200 hover:border-cyan-500/50 cursor-pointer"
                >
                  <Copy className="h-3 w-3" /> Copy
                </button>
              )}
            </div>
            {editing ? (
              <textarea
                rows={14}
                value={draft.data.content}
                onChange={(e) =>
                  draft.data.type === "secure_note" &&
                  setDraft({ ...draft, data: { ...draft.data, content: e.target.value } })
                }
                placeholder="Write encrypted Markdown notes here…"
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 p-3 font-mono text-xs leading-relaxed text-zinc-100 focus:border-cyan-500 focus:outline-none"
              />
            ) : (
              <pre className="whitespace-pre-wrap font-mono text-xs leading-relaxed text-zinc-200 selectable">
                {draft.data.content || "Empty note"}
              </pre>
            )}
          </div>
        )}

        {/* RECOVERY / SSH / API KEY */}
        {draft.data.type === "recovery_key" && (
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-3">
              <FieldCard label="Key Type" editing={editing} value={draft.data.key_type}>
                {editing ? (
                  <select
                    value={draft.data.key_type}
                    onChange={(e) =>
                      draft.data.type === "recovery_key" &&
                      setDraft({ ...draft, data: { ...draft.data, key_type: e.target.value } })
                    }
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-xs text-zinc-100"
                  >
                    <option value="SSH Private Key">SSH Private Key</option>
                    <option value="API Token">API Token</option>
                    <option value="Seed Phrase">Seed Phrase</option>
                    <option value="Recovery Key">Recovery Key</option>
                  </select>
                ) : (
                  <span className="text-sm font-medium text-amber-300">{draft.data.key_type}</span>
                )}
              </FieldCard>

              <FieldCard
                label="Identifier / Public Key / Key ID"
                editing={editing}
                value={draft.data.identifier}
                onCopy={
                  draft.data.identifier
                    ? () =>
                        draft.data.type === "recovery_key" &&
                        void onCopy(draft.data.identifier, "Identifier")
                    : undefined
                }
              >
                {editing ? (
                  <input
                    type="text"
                    value={draft.data.identifier}
                    onChange={(e) =>
                      draft.data.type === "recovery_key" &&
                      setDraft({ ...draft, data: { ...draft.data, identifier: e.target.value } })
                    }
                    placeholder="id_ed25519 / AKIA… / Wallet name"
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100"
                  />
                ) : (
                  <span className="font-mono text-xs text-zinc-200 selectable">
                    {draft.data.identifier || "—"}
                  </span>
                )}
              </FieldCard>
            </div>

            <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-3.5">
              <div className="flex items-center justify-between mb-1.5">
                <span className="text-[11px] font-medium text-zinc-400">
                  Private Key / Token / Seed Phrase
                </span>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => toggleReveal("key_secret")}
                    className="rounded p-1 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200 cursor-pointer"
                  >
                    {revealed.key_secret ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                  </button>
                  {!editing && draft.data.secret_value && (
                    <button
                      type="button"
                      onClick={() =>
                        draft.data.type === "recovery_key" &&
                        void onCopy(draft.data.secret_value, "Secret Key")
                      }
                      className="inline-flex items-center gap-1 rounded border border-zinc-700 bg-zinc-800 px-2 py-0.5 text-[11px] text-zinc-200 hover:border-cyan-500/50 cursor-pointer"
                    >
                      <Copy className="h-3 w-3" /> Copy
                    </button>
                  )}
                </div>
              </div>
              {editing ? (
                <textarea
                  rows={6}
                  value={draft.data.secret_value}
                  onChange={(e) =>
                    draft.data.type === "recovery_key" &&
                    setDraft({ ...draft, data: { ...draft.data, secret_value: e.target.value } })
                  }
                  placeholder="-----BEGIN OPENSSH PRIVATE KEY----- or 24-word seed phrase…"
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 p-3 font-mono text-xs text-zinc-100 focus:border-cyan-500 focus:outline-none"
                />
              ) : (
                <pre className="whitespace-pre-wrap break-all font-mono text-xs text-zinc-200">
                  {revealed.key_secret ? (
                    <ColorizedSecret value={draft.data.secret_value} />
                  ) : (
                    <span className="text-zinc-500 tracking-widest">
                      ••••••••••••••••••••••••••••••••
                    </span>
                  )}
                </pre>
              )}
            </div>

            <SecretInlineField
              label="Key Passphrase (Optional)"
              editing={editing}
              value={draft.data.passphrase}
              revealed={!!revealed.key_pass}
              onToggleReveal={() => toggleReveal("key_pass")}
              onChange={(v) =>
                draft.data.type === "recovery_key" &&
                setDraft({ ...draft, data: { ...draft.data, passphrase: v } })
              }
              onCopy={() =>
                draft.data.type === "recovery_key" &&
                void onCopy(draft.data.passphrase, "Key Passphrase")
              }
            />

            <CustomFieldsSection
              editing={editing}
              fields={draft.data.custom_fields ?? []}
              revealed={revealed}
              keyPrefix="key-cf"
              onToggleReveal={toggleReveal}
              onCopy={onCopy}
              onChange={(fields) =>
                draft.data.type === "recovery_key" &&
                setDraft({ ...draft, data: { ...draft.data, custom_fields: fields } })
              }
            />

            <NotesField
              editing={editing}
              value={draft.data.notes}
              onChange={(val) =>
                draft.data.type === "recovery_key" &&
                setDraft({ ...draft, data: { ...draft.data, notes: val } })
              }
            />
          </div>
        )}

        {/* IDENTITY */}
        {draft.data.type === "identity" && (
          <div className="space-y-4">
            <div className="grid grid-cols-3 gap-3">
              <IdentityTextField
                label="Prefix / Title"
                editing={editing}
                value={draft.data.prefix}
                placeholder="Mr. / Ms. / Dr."
                onCopy={() => draft.data.type === "identity" && void onCopy(draft.data.prefix, "Prefix")}
                onChange={(v) =>
                  draft.data.type === "identity" &&
                  setDraft({ ...draft, data: { ...draft.data, prefix: v } })
                }
              />
              <div className="col-span-2">
                <IdentityTextField
                  label="Full Name"
                  editing={editing}
                  value={draft.data.full_name}
                  placeholder="Full legal name"
                  onCopy={() => draft.data.type === "identity" && void onCopy(draft.data.full_name, "Full Name")}
                  onChange={(v) =>
                    draft.data.type === "identity" &&
                    setDraft({ ...draft, data: { ...draft.data, full_name: v } })
                  }
                />
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <IdentityTextField
                label="Email"
                editing={editing}
                value={draft.data.email}
                placeholder="name@domain.com"
                onCopy={() => draft.data.type === "identity" && void onCopy(draft.data.email, "Email")}
                onChange={(v) =>
                  draft.data.type === "identity" &&
                  setDraft({ ...draft, data: { ...draft.data, email: v } })
                }
              />
              <IdentityTextField
                label="Phone"
                editing={editing}
                value={draft.data.phone}
                placeholder="+1 555 0100"
                onCopy={() => draft.data.type === "identity" && void onCopy(draft.data.phone, "Phone")}
                onChange={(v) =>
                  draft.data.type === "identity" &&
                  setDraft({ ...draft, data: { ...draft.data, phone: v } })
                }
              />
              <IdentityTextField
                label="Username"
                editing={editing}
                value={draft.data.username}
                placeholder="Preferred username"
                onCopy={() => draft.data.type === "identity" && void onCopy(draft.data.username, "Username")}
                onChange={(v) =>
                  draft.data.type === "identity" &&
                  setDraft({ ...draft, data: { ...draft.data, username: v } })
                }
              />
              <IdentityTextField
                label="Company"
                editing={editing}
                value={draft.data.company}
                placeholder="Organization / Company"
                onCopy={() => draft.data.type === "identity" && void onCopy(draft.data.company, "Company")}
                onChange={(v) =>
                  draft.data.type === "identity" &&
                  setDraft({ ...draft, data: { ...draft.data, company: v } })
                }
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <IdentityTextField
                label="Street Address 1"
                editing={editing}
                value={draft.data.address1}
                onCopy={() => draft.data.type === "identity" && void onCopy(draft.data.address1, "Address 1")}
                onChange={(v) =>
                  draft.data.type === "identity" &&
                  setDraft({ ...draft, data: { ...draft.data, address1: v } })
                }
              />
              <IdentityTextField
                label="Street Address 2"
                editing={editing}
                value={draft.data.address2}
                onCopy={() => draft.data.type === "identity" && void onCopy(draft.data.address2, "Address 2")}
                onChange={(v) =>
                  draft.data.type === "identity" &&
                  setDraft({ ...draft, data: { ...draft.data, address2: v } })
                }
              />
              <IdentityTextField
                label="City"
                editing={editing}
                value={draft.data.city}
                onCopy={() => draft.data.type === "identity" && void onCopy(draft.data.city, "City")}
                onChange={(v) =>
                  draft.data.type === "identity" &&
                  setDraft({ ...draft, data: { ...draft.data, city: v } })
                }
              />
              <IdentityTextField
                label="State / Province"
                editing={editing}
                value={draft.data.state}
                onCopy={() => draft.data.type === "identity" && void onCopy(draft.data.state, "State")}
                onChange={(v) =>
                  draft.data.type === "identity" &&
                  setDraft({ ...draft, data: { ...draft.data, state: v } })
                }
              />
              <IdentityTextField
                label="Postal Code"
                editing={editing}
                value={draft.data.postal_code}
                onCopy={() => draft.data.type === "identity" && void onCopy(draft.data.postal_code, "Postal Code")}
                onChange={(v) =>
                  draft.data.type === "identity" &&
                  setDraft({ ...draft, data: { ...draft.data, postal_code: v } })
                }
              />
              <IdentityTextField
                label="Country"
                editing={editing}
                value={draft.data.country}
                onCopy={() => draft.data.type === "identity" && void onCopy(draft.data.country, "Country")}
                onChange={(v) =>
                  draft.data.type === "identity" &&
                  setDraft({ ...draft, data: { ...draft.data, country: v } })
                }
              />
            </div>

            {/* Masked Government IDs */}
            <div className="grid grid-cols-2 gap-3">
              <SecretInlineField
                label="National ID / CNIC"
                editing={editing}
                value={draft.data.national_id}
                revealed={!!revealed.id_nat}
                onToggleReveal={() => toggleReveal("id_nat")}
                onChange={(v) =>
                  draft.data.type === "identity" &&
                  setDraft({ ...draft, data: { ...draft.data, national_id: v } })
                }
                onCopy={() =>
                  draft.data.type === "identity" &&
                  void onCopy(draft.data.national_id, "National ID / CNIC")
                }
              />
              <SecretInlineField
                label="Passport Number"
                editing={editing}
                value={draft.data.passport_number}
                revealed={!!revealed.id_pass}
                onToggleReveal={() => toggleReveal("id_pass")}
                onChange={(v) =>
                  draft.data.type === "identity" &&
                  setDraft({ ...draft, data: { ...draft.data, passport_number: v } })
                }
                onCopy={() =>
                  draft.data.type === "identity" &&
                  void onCopy(draft.data.passport_number, "Passport Number")
                }
              />
              <SecretInlineField
                label="Driver's License"
                editing={editing}
                value={draft.data.drivers_license}
                revealed={!!revealed.id_dl}
                onToggleReveal={() => toggleReveal("id_dl")}
                onChange={(v) =>
                  draft.data.type === "identity" &&
                  setDraft({ ...draft, data: { ...draft.data, drivers_license: v } })
                }
                onCopy={() =>
                  draft.data.type === "identity" &&
                  void onCopy(draft.data.drivers_license, "Driver's License")
                }
              />
              <SecretInlineField
                label="Tax ID / SSN"
                editing={editing}
                value={draft.data.tax_id}
                revealed={!!revealed.id_tax}
                onToggleReveal={() => toggleReveal("id_tax")}
                onChange={(v) =>
                  draft.data.type === "identity" &&
                  setDraft({ ...draft, data: { ...draft.data, tax_id: v } })
                }
                onCopy={() =>
                  draft.data.type === "identity" &&
                  void onCopy(draft.data.tax_id, "Tax ID / SSN")
                }
              />
            </div>

            <CustomFieldsSection
              editing={editing}
              fields={draft.data.custom_fields ?? []}
              revealed={revealed}
              keyPrefix="id-cf"
              onToggleReveal={toggleReveal}
              onCopy={onCopy}
              onChange={(fields) =>
                draft.data.type === "identity" &&
                setDraft({ ...draft, data: { ...draft.data, custom_fields: fields } })
              }
            />

            <NotesField
              editing={editing}
              value={draft.data.notes}
              onChange={(val) =>
                draft.data.type === "identity" &&
                setDraft({ ...draft, data: { ...draft.data, notes: val } })
              }
            />
          </div>
        )}

        {/* Encrypted Document Attachments (Available on any saved item) */}
        {!!item.id && !isTrashed && (
          <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-zinc-200">
                <Paperclip className="h-3.5 w-3.5 text-cyan-400" />
                Encrypted Attachments ({draft.attachments.length})
                <span className="text-[10px] font-normal text-zinc-500">
                  AES-256-GCM • max 50 MB
                </span>
              </div>
              <button
                type="button"
                disabled={attBusy}
                onClick={handleUploadAttachment}
                className="inline-flex items-center gap-1 rounded-lg border border-cyan-500/35 bg-cyan-500/10 px-2.5 py-1 text-[11px] font-medium text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-50 cursor-pointer"
              >
                <Upload className="h-3 w-3" />
                {attBusy ? "Working…" : "Attach File…"}
              </button>
            </div>

            {draft.attachments.length === 0 ? (
              <p className="text-xs text-zinc-500">
                No files attached. Attach PDFs, ID scans, `.pem`/`.p12` certificates, or recovery documents.
              </p>
            ) : (
              <div className="space-y-2">
                {draft.attachments.map((att) => (
                  <div
                    key={att.id}
                    className="flex items-center justify-between gap-3 rounded-lg border border-zinc-800 bg-zinc-950/70 px-3 py-2"
                  >
                    <div className="min-w-0">
                      <div className="truncate text-xs font-medium text-zinc-200">
                        {att.filename}
                      </div>
                      <div className="flex items-center gap-2 font-mono text-[10px] text-zinc-500">
                        <span>{formatAttachmentBytes(att.size_bytes)}</span>
                        <span>• {att.mime_type}</span>
                        <span>• sha256:{att.sha256.slice(0, 10)}…</span>
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <button
                        type="button"
                        disabled={attBusy}
                        onClick={() =>
                          ensureRepromptThen(`preview "${att.filename}"`, () => {
                            setPreviewAtt(att);
                          })
                        }
                        className="inline-flex items-center gap-1 rounded-md border border-cyan-500/35 bg-cyan-500/10 px-2 py-1 text-[11px] text-cyan-200 hover:bg-cyan-500/20 cursor-pointer"
                        title="Preview In-Memory (Zero Temp Files)"
                      >
                        <Eye className="h-3 w-3" /> Preview
                      </button>
                      <button
                        type="button"
                        disabled={attBusy}
                        onClick={() => handleExportAttachment(att)}
                        className="inline-flex items-center gap-1 rounded-md border border-zinc-700 bg-zinc-900 px-2 py-1 text-[11px] text-zinc-200 hover:border-cyan-500/50 cursor-pointer"
                        title="Decrypt & Save Copy"
                      >
                        <Download className="h-3 w-3" /> Save
                      </button>
                      <button
                        type="button"
                        disabled={attBusy}
                        onClick={() => handleDeleteAttachment(att)}
                        className="rounded-md border border-zinc-800 bg-zinc-900 p-1 text-zinc-400 hover:border-red-900/70 hover:text-red-400 cursor-pointer"
                        title="Delete Attachment"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
          </>
        )}

        {/* Tags & Metadata */}
        {!editing && (
          <div className="border-t border-zinc-800/80 pt-4 text-[11px] text-zinc-500 space-y-2">
            {item.tags.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {item.tags.map((t) => (
                  <span
                    key={t}
                    className="rounded-md border border-zinc-800 bg-zinc-900 px-2 py-0.5 text-zinc-400"
                  >
                    #{t}
                  </span>
                ))}
              </div>
            )}
            <div className="flex gap-4">
              <span>Created: {new Date(item.created_at).toLocaleString()}</span>
              <span>Updated: {new Date(item.updated_at).toLocaleString()}</span>
            </div>
          </div>
        )}
      </div>

      {/* In-App Encrypted Attachment Preview Modal */}
      {previewAtt && item.id && (
        <AttachmentPreviewModal
          itemId={item.id}
          attachment={previewAtt}
          sessionToken={sessionToken}
          disableEscape={disableEscapeClose}
          onExport={(att) => void handleExportAttachment(att)}
          onCopy={onCopy}
          onRequestReprompt={
            item.reprompt
              ? () => {
                  const att = previewAtt;
                  setPreviewAtt(null);
                  ensureRepromptThen(`preview "${att.filename}"`, () => {
                    setPreviewAtt(att);
                  });
                }
              : undefined
          }
          onClose={() => setPreviewAtt(null)}
        />
      )}

      {/* Unsaved Edit Changes Confirmation Modal */}
      {confirmDiscardClose && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
          <div className="w-full max-w-sm rounded-2xl border border-zinc-700 bg-zinc-900 p-5 space-y-4 shadow-2xl">
            <div className="text-sm font-semibold text-zinc-100">
              Discard unsaved changes?
            </div>
            <p className="text-xs text-zinc-400">
              You have unsaved edits on this item. Closing now will discard those changes and hide any revealed fields.
            </p>
            <div className="flex justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={() => setConfirmDiscardClose(false)}
                className="rounded-lg border border-zinc-700 bg-zinc-800 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-700 cursor-pointer"
              >
                Keep Editing
              </button>
              <button
                type="button"
                onClick={performClose}
                className="rounded-lg border border-red-800 bg-red-950/70 px-3.5 py-1.5 text-xs font-semibold text-red-200 hover:bg-red-900/70 cursor-pointer"
              >
                Discard &amp; Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function CustomFieldsSection({
  editing,
  fields,
  revealed,
  keyPrefix,
  onToggleReveal,
  onCopy,
  onChange,
}: {
  editing: boolean;
  fields: CustomField[];
  revealed: Record<string, boolean>;
  keyPrefix: string;
  onToggleReveal: (key: string) => void;
  onCopy: (secret: string, label: string) => Promise<void>;
  onChange: (next: CustomField[]) => void;
}) {
  return (
    <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-3.5">
      <div className="flex items-center justify-between mb-2">
        <span className="text-[11px] font-medium text-zinc-400">Custom Fields</span>
        {editing && (
          <button
            type="button"
            onClick={() =>
              onChange([...fields, { name: "", value: "", field_type: "text" }])
            }
            className="inline-flex items-center gap-1 text-[11px] text-cyan-400 hover:text-cyan-300 cursor-pointer"
          >
            <Plus className="h-3 w-3" /> Add Field
          </button>
        )}
      </div>
      {editing ? (
        <div className="space-y-2">
          {fields.map((cf, idx) => (
            <div key={idx} className="flex items-center gap-2">
              <select
                value={cf.field_type}
                onChange={(e) => {
                  const list = [...fields];
                  list[idx] = {
                    ...cf,
                    field_type: e.target.value as CustomFieldType,
                    value: e.target.value === "boolean" ? "true" : cf.value,
                  };
                  onChange(list);
                }}
                className="rounded-lg border border-zinc-700 bg-zinc-950 px-2 py-1.5 text-xs text-zinc-300"
              >
                <option value="text">Text</option>
                <option value="hidden">Hidden</option>
                <option value="boolean">Boolean</option>
              </select>
              <input
                type="text"
                value={cf.name}
                onChange={(e) => {
                  const list = [...fields];
                  list[idx] = { ...cf, name: e.target.value };
                  onChange(list);
                }}
                placeholder="Field name"
                className="w-36 rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-200"
              />
              {cf.field_type === "boolean" ? (
                <label className="flex flex-1 items-center gap-2 text-xs text-zinc-300">
                  <input
                    type="checkbox"
                    checked={cf.value === "true"}
                    onChange={(e) => {
                      const list = [...fields];
                      list[idx] = { ...cf, value: e.target.checked ? "true" : "false" };
                      onChange(list);
                    }}
                    className="accent-cyan-500"
                  />
                  {cf.value === "true" ? "Yes" : "No"}
                </label>
              ) : (
                <input
                  type={cf.field_type === "hidden" ? "password" : "text"}
                  value={cf.value}
                  onChange={(e) => {
                    const list = [...fields];
                    list[idx] = { ...cf, value: e.target.value };
                    onChange(list);
                  }}
                  placeholder="Value"
                  className="flex-1 rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono text-xs text-zinc-200"
                />
              )}
              <button
                type="button"
                onClick={() => onChange(fields.filter((_, i) => i !== idx))}
                className="rounded p-1 text-zinc-500 hover:text-red-400 cursor-pointer"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          ))}
          {fields.length === 0 && (
            <p className="text-xs text-zinc-600">No custom fields</p>
          )}
        </div>
      ) : fields.length > 0 ? (
        <div className="space-y-2">
          {fields.map((cf, idx) => {
            const rk = `${keyPrefix}-${cf.name}-${idx}`;
            return (
              <div
                key={idx}
                className="flex items-center justify-between gap-2 rounded-lg border border-zinc-800/80 bg-zinc-950/60 px-3 py-2"
              >
                <div className="min-w-0">
                  <div className="text-[11px] text-zinc-400">{cf.name}</div>
                  <div className="text-xs mt-0.5">
                    {cf.field_type === "boolean" ? (
                      <span className="inline-flex items-center gap-1 text-cyan-300">
                        <Check className="h-3 w-3" />{" "}
                        {cf.value === "true" ? "Enabled / True" : "Disabled / False"}
                      </span>
                    ) : cf.field_type === "hidden" ? (
                      <ColorizedSecret value={cf.value} masked={!revealed[rk]} />
                    ) : (
                      <span className="font-mono text-zinc-200 selectable">{cf.value}</span>
                    )}
                  </div>
                </div>
                <div className="flex items-center gap-1 shrink-0">
                  {cf.field_type === "hidden" && (
                    <button
                      type="button"
                      onClick={() => onToggleReveal(rk)}
                      className="rounded p-1 text-zinc-400 hover:bg-zinc-800 cursor-pointer"
                    >
                      {revealed[rk] ? (
                        <EyeOff className="h-3.5 w-3.5" />
                      ) : (
                        <Eye className="h-3.5 w-3.5" />
                      )}
                    </button>
                  )}
                  {cf.field_type !== "boolean" && (
                    <button
                      type="button"
                      onClick={() => void onCopy(cf.value, cf.name || "Field")}
                      className="rounded p-1 text-zinc-400 hover:bg-zinc-800 cursor-pointer"
                    >
                      <Copy className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      ) : (
        <span className="text-xs text-zinc-600">—</span>
      )}
    </div>
  );
}

function FieldCard({
  label,
  editing,
  value,
  onCopy,
  children,
}: {
  label: string;
  editing: boolean;
  value: string;
  onCopy?: () => void;
  children: React.ReactNode;
}) {
  return (
    <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-3.5">
      <div className="flex items-center justify-between mb-1.5">
        <span className="text-[11px] font-medium text-zinc-400">{label}</span>
        {!editing && value && onCopy && (
          <button
            type="button"
            onClick={onCopy}
            className="inline-flex items-center gap-1 rounded border border-zinc-700 bg-zinc-800 px-2 py-0.5 text-[11px] text-zinc-200 hover:border-cyan-500/50 cursor-pointer"
          >
            <Copy className="h-3 w-3" /> Copy
          </button>
        )}
      </div>
      {children}
    </div>
  );
}

function SecretInlineField({
  label,
  editing,
  value,
  revealed,
  onToggleReveal,
  onChange,
  onCopy,
}: {
  label: string;
  editing: boolean;
  value: string;
  revealed: boolean;
  onToggleReveal: () => void;
  onChange: (v: string) => void;
  onCopy: () => void;
}) {
  return (
    <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-3.5">
      <div className="flex items-center justify-between mb-1.5">
        <span className="text-[11px] font-medium text-zinc-400">{label}</span>
        <div className="flex items-center gap-1">
          <button
            type="button"
            onClick={onToggleReveal}
            className="rounded p-1 text-zinc-400 hover:bg-zinc-800 cursor-pointer"
          >
            {revealed ? <EyeOff className="h-3 w-3" /> : <Eye className="h-3 w-3" />}
          </button>
          {!editing && value && (
            <button
              type="button"
              onClick={onCopy}
              className="rounded p-1 text-zinc-400 hover:bg-zinc-800 cursor-pointer"
            >
              <Copy className="h-3 w-3" />
            </button>
          )}
        </div>
      </div>
      {editing ? (
        <input
          type={revealed ? "text" : "password"}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono text-xs text-zinc-100"
        />
      ) : value ? (
        <ColorizedSecret value={value} masked={!revealed} className="text-sm" />
      ) : (
        <span className="text-xs text-zinc-600">—</span>
      )}
    </div>
  );
}

function IdentityTextField({
  label,
  editing,
  value,
  placeholder,
  onChange,
  onCopy,
}: {
  label: string;
  editing: boolean;
  value: string;
  placeholder?: string;
  onChange: (v: string) => void;
  onCopy: () => void;
}) {
  return (
    <FieldCard label={label} editing={editing} value={value} onCopy={value ? onCopy : undefined}>
      {editing ? (
        <input
          type="text"
          value={value}
          onChange={(e) => onChange(e.target.value)}
          placeholder={placeholder}
          className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100 focus:border-cyan-500 focus:outline-none"
        />
      ) : (
        <span className="text-xs text-zinc-200 selectable">
          {value || <span className="text-zinc-600">—</span>}
        </span>
      )}
    </FieldCard>
  );
}

function NotesField({
  editing,
  value,
  onChange,
}: {
  editing: boolean;
  value: string;
  onChange: (v: string) => void;
}) {
  return (
    <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-3.5">
      <span className="block text-[11px] font-medium text-zinc-400 mb-1.5">Notes</span>
      {editing ? (
        <textarea
          rows={4}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          placeholder="Optional encrypted notes…"
          className="w-full rounded-lg border border-zinc-700 bg-zinc-950 p-2.5 text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
        />
      ) : (
        <p className="whitespace-pre-wrap text-xs text-zinc-300 selectable">
          {value || <span className="text-zinc-600">—</span>}
        </p>
      )}
    </div>
  );
}
