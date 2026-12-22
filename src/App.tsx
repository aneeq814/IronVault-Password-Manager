import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import {
  Activity,
  CreditCard,
  Dice5,
  EyeOff,
  FileText,
  Folder as FolderIcon,
  FolderPlus,
  Images,
  KeyRound,
  Layers,
  Lock,
  Minus,
  Paperclip,
  Plus,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Star,
  Trash2,
  UserSquare2,
  WifiOff,
  X,
} from "lucide-react";
import { api } from "./api";
import { AuthenticatorView } from "./components/AuthenticatorView";
import { AutoTypePickerModal } from "./components/AutoTypePickerModal";
import { GeneratorView } from "./components/GeneratorView";
import { HealthAuditView } from "./components/HealthAuditView";
import { ItemInspector } from "./components/ItemInspector";
import { MediaGalleryView } from "./components/MediaGalleryView";
import { RepromptModal } from "./components/RepromptModal";
import { SettingsView } from "./components/SettingsView";
import { SetupWizard } from "./components/SetupWizard";
import { UnlockScreen } from "./components/UnlockScreen";
import type {
  CapturedWindow,
  Folder,
  ItemData,
  MediaItem,
  PendingPairRequestDto,
  VaultItem,
  VaultStatusDto,
} from "./types";

type NavSection =
  | { kind: "all" }
  | { kind: "favorites" }
  | { kind: "type"; itemType: ItemData["type"] }
  | { kind: "folder"; folderId: string }
  | { kind: "media" }
  | { kind: "authenticator" }
  | { kind: "trash" }
  | { kind: "audit" }
  | { kind: "generator" }
  | { kind: "settings" };

interface RepromptRequestState {
  itemId: string;
  title: string;
  actionLabel: string;
  onCleared: () => Promise<void> | void;
}

interface ToastMsg {
  id: number;
  text: string;
  tone: "info" | "error";
}

function makeBlankItem(type: ItemData["type"], folderId: string | null): VaultItem {
  const now = new Date().toISOString();
  let data: ItemData;
  switch (type) {
    case "login":
      data = {
        type: "login",
        username: "",
        password: "",
        urls: [],
        totp_secret: null,
        notes: "",
        custom_fields: [],
        password_history: [],
        password_updated_at: now,
        auto_type_sequence: null,
        auto_type_window_patterns: [],
        auto_type_rules: [],
        auto_type_obfuscate: false,
      };
      break;
    case "card":
      data = {
        type: "card",
        cardholder: "",
        number: "",
        expiry_month: "",
        expiry_year: "",
        cvv: "",
        pin: "",
        brand: "",
        custom_fields: [],
        notes: "",
      };
      break;
    case "secure_note":
      data = { type: "secure_note", content: "" };
      break;
    case "recovery_key":
      data = {
        type: "recovery_key",
        key_type: "SSH Private Key",
        identifier: "",
        secret_value: "",
        passphrase: "",
        custom_fields: [],
        notes: "",
      };
      break;
    case "identity":
      data = {
        type: "identity",
        full_name: "",
        prefix: "",
        username: "",
        email: "",
        phone: "",
        company: "",
        address1: "",
        address2: "",
        city: "",
        state: "",
        postal_code: "",
        country: "",
        national_id: "",
        passport_number: "",
        drivers_license: "",
        tax_id: "",
        custom_fields: [],
        notes: "",
      };
      break;
  }
  return {
    id: "",
    title: "",
    favorite: false,
    folder_id: folderId,
    tags: [],
    data,
    reprompt: false,
    attachments: [],
    created_at: now,
    updated_at: now,
    deleted_at: null,
  };
}

export default function App() {
  const [status, setStatus] = useState<VaultStatusDto | null>(null);
  const [items, setItems] = useState<VaultItem[]>([]);
  const [mediaItems, setMediaItems] = useState<MediaItem[]>([]);
  const [folders, setFolders] = useState<Folder[]>([]);
  const [nav, setNav] = useState<NavSection>({ kind: "all" });
  const [search, setSearch] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [draftNewItem, setDraftNewItem] = useState<VaultItem | null>(null);
  const [newMenuOpen, setNewMenuOpen] = useState(false);
  const [addingFolder, setAddingFolder] = useState(false);
  const [newFolderName, setNewFolderName] = useState("");
  const [toast, setToast] = useState<ToastMsg | null>(null);
  const [repromptReq, setRepromptReq] = useState<RepromptRequestState | null>(null);
  const [autotypeOpen, setAutotypeOpen] = useState(false);
  const [autotypeTarget, setAutotypeTarget] = useState<CapturedWindow | null>(null);
  const [queuedAutotypeTarget, setQueuedAutotypeTarget] = useState<CapturedWindow | null>(null);
  const [hasQueuedAutotype, setHasQueuedAutotype] = useState(false);
  const [pendingPairReq, setPendingPairReq] = useState<PendingPairRequestDto | null>(null);
  const [pairCountdown, setPairCountdown] = useState(0);
  const [pairDecisionBusy, setPairDecisionBusy] = useState(false);
  const [oneTimeRecoveryModal, setOneTimeRecoveryModal] = useState<{
    title: string;
    codes: string[];
  } | null>(null);
  const [oneTimeRecoveryConfirmed, setOneTimeRecoveryConfirmed] = useState(false);
  const [folderBusy, setFolderBusy] = useState(false);
  const [trashBusy, setTrashBusy] = useState(false);

  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const newMenuContainerRef = useRef<HTMLDivElement | null>(null);
  const toastTimerRef = useRef<number | null>(null);
  const refreshSeqRef = useRef(0);
  const modalOpenRef = useRef(false);

  useEffect(() => {
    modalOpenRef.current = !!(
      repromptReq ||
      autotypeOpen ||
      pendingPairReq ||
      oneTimeRecoveryModal
    );
  }, [repromptReq, autotypeOpen, pendingPairReq, oneTimeRecoveryModal]);

  const navigateTo = useCallback((nextNav: NavSection) => {
    setDraftNewItem(null);
    setNewMenuOpen(false);
    setNav(nextNav);
  }, []);

  const showToast = useCallback((text: string, tone: "info" | "error" = "info") => {
    if (toastTimerRef.current) {
      window.clearTimeout(toastTimerRef.current);
    }
    setToast({ id: Date.now(), text, tone });
    toastTimerRef.current = window.setTimeout(() => {
      setToast(null);
    }, 3800);
  }, []);

  const wipeUiSecrets = useCallback(() => {
    refreshSeqRef.current++;
    setItems([]);
    setMediaItems([]);
    setFolders([]);
    setNav({ kind: "all" });
    setSelectedId(null);
    setDraftNewItem(null);
    setSearch("");
    setNewMenuOpen(false);
    setAddingFolder(false);
    setNewFolderName("");
    setRepromptReq(null);
    setAutotypeOpen(false);
    setAutotypeTarget(null);
    setQueuedAutotypeTarget(null);
    setHasQueuedAutotype(false);
    setPendingPairReq(null);
    setPairCountdown(0);
    setOneTimeRecoveryModal(null);
    void api.clearPendingAutotype().catch(() => {});
  }, []);

  const requestReprompt = useCallback(
    (
      itemId: string,
      title: string,
      actionLabel: string,
      onCleared: () => Promise<void> | void,
    ) => {
      setRepromptReq({ itemId, title, actionLabel, onCleared });
    },
    [],
  );

  const loadNextPendingPair = useCallback(async () => {
    try {
      const list = await api.getPendingBrowserPairRequests();
      if (list.length > 0) {
        setPendingPairReq(list[0]);
        setPairCountdown(Math.max(1, list[0].expires_in_secs));
      } else {
        setPendingPairReq(null);
        setPairCountdown(0);
      }
    } catch {
      setPendingPairReq(null);
      setPairCountdown(0);
    }
  }, []);

  const refreshAll = useCallback(async () => {
    const seq = ++refreshSeqRef.current;
    try {
      const st = await api.getVaultStatus();
      if (seq !== refreshSeqRef.current) return;
      setStatus(st);
      if (st.state === "unlocked") {
        const [loadedItems, loadedMedia, loadedFolders] = await Promise.all([
          api.getItems(),
          api.getMediaItems(),
          api.getFolders(),
        ]);
        if (seq !== refreshSeqRef.current) return;
        setItems(loadedItems);
        setMediaItems(loadedMedia);
        setFolders(loadedFolders);
      } else {
        wipeUiSecrets();
      }
    } catch (e) {
      if (seq === refreshSeqRef.current) {
        showToast(String(e), "error");
      }
    }
  }, [wipeUiSecrets, showToast]);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  // Listen for Rust auto-lock & global hotkey summon events
  useEffect(() => {
    const unlistenLockPromise = listen<string>("vault-locked", (event) => {
      wipeUiSecrets();
      void api.getVaultStatus().then(setStatus);
      const reason = event.payload;
      if (reason === "idle_timeout") {
        showToast("Vault auto-locked after idle timeout");
      } else if (reason === "windows_session_lock") {
        showToast("Vault auto-locked on Windows session lock");
      } else if (reason === "windows_power_suspend") {
        showToast("Vault auto-locked on system sleep/hibernate");
      } else if (reason === "backup_restored") {
        showToast("Backup restored — unlock fresh with your Master Password");
      }
    });

    const unlistenSummonPromise = listen("summon-search", () => {
      // Do not tear down active security modals or one-time recovery code displays
      if (modalOpenRef.current) return;
      setNav((prev) =>
        prev.kind === "audit" ||
        prev.kind === "generator" ||
        prev.kind === "settings" ||
        prev.kind === "media" ||
        prev.kind === "authenticator"
          ? { kind: "all" }
          : prev,
      );
      window.setTimeout(() => {
        searchInputRef.current?.focus();
        searchInputRef.current?.select();
      }, 50);
    });

    const unlistenWokenPromise = listen("window-woken", () => {
      // Tray / single-instance wake: preserve the active view and any open one-time dialogs
    });

    const unlistenAutotypePromise = listen<CapturedWindow | null>(
      "autotype-triggered",
      (event) => {
        const cap = event.payload ?? null;
        void api.getVaultStatus().then((st) => {
          if (st.state === "unlocked") {
            setAutotypeTarget(cap);
            setAutotypeOpen(true);
          } else {
            setQueuedAutotypeTarget(cap);
            setHasQueuedAutotype(true);
            showToast("Unlock KeyAnvil to complete Global Auto-Type");
          }
        });
      },
    );

    const unlistenPairPromise = listen<PendingPairRequestDto>(
      "browser-pair-request",
      (event) => {
        if (event.payload) {
          setPendingPairReq(event.payload);
          setPairCountdown(Math.max(1, event.payload.expires_in_secs));
        }
      },
    );

    const unlistenVaultUpdatedPromise = listen("vault-updated", () => {
      void refreshAll();
    });

    return () => {
      void unlistenLockPromise.then((fn) => fn());
      void unlistenSummonPromise.then((fn) => fn());
      void unlistenWokenPromise.then((fn) => fn());
      void unlistenAutotypePromise.then((fn) => fn());
      void unlistenPairPromise.then((fn) => fn());
      void unlistenVaultUpdatedPromise.then((fn) => fn());
    };
  }, [wipeUiSecrets, showToast, refreshAll]);

  // Surface any queued browser pairing requests as soon as the vault unlocks
  useEffect(() => {
    if (status?.state === "unlocked") {
      void loadNextPendingPair();
    }
  }, [status?.state, loadNextPendingPair]);

  // Countdown timer & Escape dismissal for the Browser Extension Pairing modal
  const hasPendingPair = !!pendingPairReq;
  useEffect(() => {
    if (!hasPendingPair) return;
    const t = window.setInterval(() => {
      setPairCountdown((prev) => {
        if (prev <= 1) {
          window.clearInterval(t);
          void loadNextPendingPair();
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => window.clearInterval(t);
  }, [hasPendingPair, pendingPairReq?.pending_id, loadNextPendingPair]);

  useEffect(() => {
    if (!pendingPairReq) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !pairDecisionBusy) {
        e.preventDefault();
        e.stopPropagation();
        setPendingPairReq(null);
      }
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [pendingPairReq, pairDecisionBusy]);

  // Close `+ New` dropdown on outside click or Escape
  useEffect(() => {
    if (!newMenuOpen) return;
    const onPointerDown = (e: MouseEvent) => {
      if (
        newMenuContainerRef.current &&
        !newMenuContainerRef.current.contains(e.target as Node)
      ) {
        setNewMenuOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setNewMenuOpen(false);
      }
    };
    window.addEventListener("mousedown", onPointerDown);
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("mousedown", onPointerDown);
      window.removeEventListener("keydown", onKey);
    };
  }, [newMenuOpen]);

  // If Global Auto-Type was triggered while locked, open picker immediately once unlocked
  useEffect(() => {
    if (status?.state === "unlocked" && hasQueuedAutotype) {
      setAutotypeTarget(queuedAutotypeTarget);
      setAutotypeOpen(true);
      setHasQueuedAutotype(false);
      setQueuedAutotypeTarget(null);
    }
  }, [status?.state, hasQueuedAutotype, queuedAutotypeTarget]);

  // Report explicit in-app user interaction (throttled) so Rust enforces true IronVault inactivity auto-lock
  useEffect(() => {
    if (!status || status.state === "locked") return;
    let lastSent = Date.now();
    const record = () => {
      const now = Date.now();
      if (now - lastSent < 4000) return;
      lastSent = now;
      void api.recordVaultActivity().catch(() => {});
    };
    const onMouseMove = () => {
      if (document.hasFocus()) {
        record();
      }
    };
    window.addEventListener("pointerdown", record, true);
    window.addEventListener("keydown", record, true);
    window.addEventListener("wheel", record, { capture: true, passive: true });
    window.addEventListener("mousemove", onMouseMove, { capture: true, passive: true });
    return () => {
      window.removeEventListener("pointerdown", record, true);
      window.removeEventListener("keydown", record, true);
      window.removeEventListener("wheel", record, true);
      window.removeEventListener("mousemove", onMouseMove, true);
    };
  }, [status?.state]);

  // Global in-app keyboard shortcuts are handled below once filteredItems & selectedItem are computed.

  const handleProtectedCopy = useCallback(
    async (secret: string, label: string) => {
      try {
        const secs = await api.copySecret(secret);
        showToast(`Copied ${label} (hidden from Win+V, clears in ${secs}s)`);
      } catch (e) {
        showToast(String(e), "error");
      }
    },
    [showToast],
  );

  const handleLockNow = async () => {
    try {
      await api.lockVault();
      wipeUiSecrets();
      setStatus(await api.getVaultStatus());
      showToast("Vault locked and memory zeroized");
    } catch (e) {
      showToast(String(e), "error");
    }
  };

  const activeItems = useMemo(
    () => items.filter((i) => i.deleted_at === null),
    [items],
  );
  const trashedItems = useMemo(
    () => items.filter((i) => i.deleted_at !== null),
    [items],
  );

  const filteredItems = useMemo(() => {
    const base = nav.kind === "trash" ? trashedItems : activeItems;
    const byNav = base.filter((it) => {
      switch (nav.kind) {
        case "all":
        case "trash":
          return true;
        case "favorites":
          return it.favorite;
        case "type":
          return it.data.type === nav.itemType;
        case "folder":
          return it.folder_id === nav.folderId;
        default:
          return true;
      }
    });

    const q = search.trim().toLowerCase();
    if (!q) {
      return [...byNav].sort((a, b) => {
        if (a.favorite !== b.favorite) return a.favorite ? -1 : 1;
        return a.title.localeCompare(b.title);
      });
    }

    const matched = byNav.filter((it) => {
      if (it.title.toLowerCase().includes(q)) return true;
      if (it.tags.some((t) => t.toLowerCase().includes(q))) return true;
      if (it.data.type === "login") {
        if (it.data.username.toLowerCase().includes(q)) return true;
        if (it.data.urls.some((u) => u.toLowerCase().includes(q))) return true;
      } else if (it.data.type === "card") {
        if (it.data.cardholder.toLowerCase().includes(q)) return true;
        if (it.data.brand.toLowerCase().includes(q)) return true;
      } else if (it.data.type === "recovery_key") {
        if (it.data.identifier.toLowerCase().includes(q)) return true;
        if (it.data.key_type.toLowerCase().includes(q)) return true;
      } else if (it.data.type === "identity") {
        if (it.data.full_name.toLowerCase().includes(q)) return true;
        if (it.data.email.toLowerCase().includes(q)) return true;
        if (it.data.company.toLowerCase().includes(q)) return true;
        if (it.data.username.toLowerCase().includes(q)) return true;
        if (it.data.phone.toLowerCase().includes(q)) return true;
      }
      return false;
    });
    return matched.sort((a, b) => {
      if (a.favorite !== b.favorite) return a.favorite ? -1 : 1;
      return a.title.localeCompare(b.title);
    });
  }, [activeItems, trashedItems, nav, search]);

  const selectedItem = useMemo(() => {
    if (draftNewItem) return draftNewItem;
    if (!selectedId) return null;
    return items.find((i) => i.id === selectedId) ?? null;
  }, [draftNewItem, items, selectedId]);

  const activeMediaCount = useMemo(
    () => mediaItems.filter((m) => m.deleted_at === null).length,
    [mediaItems],
  );

  const authenticatorCount = useMemo(
    () =>
      activeItems.filter(
        (i) => i.data.type === "login" && !!i.data.totp_secret?.trim(),
      ).length,
    [activeItems],
  );

  const handleDirectAutoType = useCallback(
    async (item: VaultItem) => {
      try {
        await api.executeAutoType(item.id, null);
        showToast(`Auto-Typed "${item.title}"`);
      } catch (e) {
        const msg = String(e);
        if (msg.toLowerCase().includes("re-verification")) {
          requestReprompt(item.id, item.title, "Auto-Type this login", async () => {
            await api.executeAutoType(item.id, null);
            showToast(`Auto-Typed "${item.title}"`);
          });
        } else {
          showToast(msg, "error");
        }
      }
    },
    [showToast, requestReprompt],
  );

  const handleShortcutCopyField = useCallback(
    async (item: VaultItem, field: "username" | "password" | "totp") => {
      try {
        const [label, secs] = await api.copyItemField(item.id, field);
        showToast(`Copied ${label} (hidden from Win+V, clears in ${secs}s)`);
      } catch (e) {
        const msg = String(e);
        if (msg.toLowerCase().includes("re-verification")) {
          requestReprompt(item.id, item.title, `copy ${field}`, async () => {
            const [label, secs] = await api.copyItemField(item.id, field);
            showToast(`Copied ${label} (hidden from Win+V, clears in ${secs}s)`);
          });
        } else {
          showToast(msg, "error");
        }
      }
    },
    [showToast, requestReprompt],
  );

  // Global in-app keyboard shortcuts (Ctrl+K, Ctrl+L, ArrowUp/Down, Ctrl+Shift+U/P/T/A)
  useEffect(() => {
    const isEditableTarget = (el: EventTarget | null): boolean => {
      const node = el as HTMLElement | null;
      if (!node) return false;
      const tag = node.tagName;
      return (
        tag === "INPUT" ||
        tag === "TEXTAREA" ||
        tag === "SELECT" ||
        node.isContentEditable
      );
    };

    const onKeyDown = (e: KeyboardEvent) => {
      const key = e.key.toLowerCase();

      if ((e.ctrlKey || e.metaKey) && !e.shiftKey && key === "k") {
        e.preventDefault();
        if (status?.state === "unlocked" && !modalOpenRef.current) {
          setNav((prev) =>
            prev.kind === "audit" ||
            prev.kind === "generator" ||
            prev.kind === "settings" ||
            prev.kind === "media" ||
            prev.kind === "authenticator"
              ? { kind: "all" }
              : prev,
          );
          window.setTimeout(() => {
            searchInputRef.current?.focus();
            searchInputRef.current?.select();
          }, 20);
        }
        return;
      }

      if ((e.ctrlKey || e.metaKey) && !e.shiftKey && key === "l") {
        e.preventDefault();
        if (status?.state === "unlocked" || status?.state === "pending_totp") {
          void api
            .lockVault()
            .then(() => {
              wipeUiSecrets();
              return api.getVaultStatus().then(setStatus);
            })
            .catch((err) => showToast(String(err), "error"));
        }
        return;
      }

      if (
        status?.state !== "unlocked" ||
        repromptReq ||
        autotypeOpen ||
        pendingPairReq ||
        oneTimeRecoveryModal
      ) {
        return;
      }
      if (isEditableTarget(e.target)) return;

      const inItemList =
        nav.kind !== "audit" &&
        nav.kind !== "generator" &&
        nav.kind !== "settings" &&
        nav.kind !== "media" &&
        nav.kind !== "authenticator";

      if (inItemList && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
        if (filteredItems.length === 0) return;
        e.preventDefault();
        const curIdx = filteredItems.findIndex((i) => i.id === selectedId);
        const nextIdx =
          e.key === "ArrowDown"
            ? curIdx < 0
              ? 0
              : Math.min(filteredItems.length - 1, curIdx + 1)
            : curIdx <= 0
              ? 0
              : curIdx - 1;
        setDraftNewItem(null);
        setSelectedId(filteredItems[nextIdx].id);
        return;
      }

      if (
        inItemList &&
        nav.kind !== "trash" &&
        (e.ctrlKey || e.metaKey) &&
        e.shiftKey &&
        selectedItem &&
        selectedItem.id &&
        selectedItem.deleted_at === null
      ) {
        if (key === "u") {
          e.preventDefault();
          void handleShortcutCopyField(selectedItem, "username");
        } else if (key === "p") {
          e.preventDefault();
          void handleShortcutCopyField(selectedItem, "password");
        } else if (key === "t") {
          e.preventDefault();
          void handleShortcutCopyField(selectedItem, "totp");
        } else if (key === "a" && selectedItem.data.type === "login") {
          e.preventDefault();
          void handleDirectAutoType(selectedItem);
        }
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [
    status?.state,
    wipeUiSecrets,
    showToast,
    repromptReq,
    autotypeOpen,
    pendingPairReq,
    oneTimeRecoveryModal,
    nav.kind,
    filteredItems,
    selectedId,
    selectedItem,
    handleShortcutCopyField,
    handleDirectAutoType,
  ]);

  const handleSaveItem = async (item: VaultItem) => {
    const saved = await api.upsertItem(item);
    setDraftNewItem(null);
    await refreshAll();
    setSelectedId(saved.id);
    showToast(`Saved "${saved.title}"`);
  };

  const handleCreateFolder = async () => {
    const name = newFolderName.trim();
    if (!name || folderBusy) return;
    setFolderBusy(true);
    try {
      const f = await api.createFolder(name);
      setNewFolderName("");
      setAddingFolder(false);
      await refreshAll();
      navigateTo({ kind: "folder", folderId: f.id });
      showToast(`Folder "${f.name}" created`);
    } catch (e) {
      showToast(String(e), "error");
    } finally {
      setFolderBusy(false);
    }
  };

  if (!status) {
    return (
      <div className="flex h-screen w-screen items-center justify-center bg-zinc-950 text-zinc-400 text-sm">
        Initializing KeyAnvil…
      </div>
    );
  }

  const screenShieldOn = status.settings?.screen_shield_enabled ?? true;
  const isVaultToolView =
    nav.kind === "media" ||
    nav.kind === "authenticator" ||
    nav.kind === "audit" ||
    nav.kind === "generator" ||
    nav.kind === "settings";

  return (
    <div className="flex h-screen w-screen flex-col overflow-hidden bg-zinc-950 text-zinc-100">
      {/* Top Security Status Bar */}
      <header className="flex h-11 shrink-0 items-center justify-between border-b border-zinc-800/90 bg-zinc-950 px-4">
        <div className="flex items-center gap-2.5">
          <Shield className="h-4 w-4 text-cyan-400" />
          <span className="text-sm font-semibold tracking-tight text-zinc-100">
            KeyAnvil
          </span>
          <span className="text-zinc-700">|</span>

          {/* Security Status Badges */}
          <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
            <WifiOff className="h-3 w-3" />
            Offline Mode
          </span>

          {status.vault_exists && (
            <button
              type="button"
              onClick={() => status.state === "unlocked" && setNav({ kind: "settings" })}
              className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-medium ${
                status.totp_required
                  ? "border-cyan-500/30 bg-cyan-500/10 text-cyan-300"
                  : "border-zinc-700 bg-zinc-900 text-zinc-400 hover:text-zinc-200"
              } ${status.state === "unlocked" ? "cursor-pointer" : "cursor-default"}`}
              title={
                status.totp_required
                  ? "Google Authenticator 2FA is active"
                  : "Enable Google Authenticator 2FA in Settings"
              }
            >
              <Smartphone className="h-3 w-3" />
              {status.totp_required ? "2FA Active" : "2FA Off"}
            </button>
          )}

          <span
            className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-medium ${
              screenShieldOn
                ? "border-indigo-500/30 bg-indigo-500/10 text-indigo-300"
                : "border-amber-500/40 bg-amber-500/10 text-amber-300"
            }`}
          >
            {screenShieldOn ? (
              <EyeOff className="h-3 w-3" />
            ) : (
              <ShieldAlert className="h-3 w-3" />
            )}
            {screenShieldOn ? "Screen Shield On" : "Screen Shield Off"}
          </span>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void api.minimizeToTray()}
            className="inline-flex items-center gap-1 rounded-md border border-zinc-800 bg-zinc-900 px-2 py-1 text-[11px] text-zinc-400 hover:text-zinc-200 cursor-pointer"
            title="Hide to Windows System Tray"
          >
            <Minus className="h-3 w-3" />
            Tray
          </button>

          {status.state !== "locked" && (
            <button
              type="button"
              onClick={() => void handleLockNow()}
              className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-1 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20 cursor-pointer"
              title="Lock Vault Now (Ctrl+L)"
            >
              <Lock className="h-3.5 w-3.5" />
              Lock
            </button>
          )}
        </div>
      </header>

      {/* Main Content */}
      <main className="flex-1 min-h-0 overflow-hidden">
        {!status.vault_exists ? (
          <SetupWizard
            status={status}
            onVaultReady={() => {
              void refreshAll();
            }}
            onToast={showToast}
          />
        ) : status.state !== "unlocked" ? (
          <UnlockScreen
            status={status}
            onStatusChanged={refreshAll}
            onToast={showToast}
          />
        ) : (
          <div className="flex h-full w-full">
            {/* Pane 1: Compact Left Navigation Rail */}
            <aside className="flex w-56 shrink-0 flex-col border-r border-zinc-800/90 bg-zinc-950/90 p-3 overflow-y-auto">
              <div className="space-y-0.5">
                <NavButton
                  active={nav.kind === "all"}
                  onClick={() => navigateTo({ kind: "all" })}
                  icon={<Layers className="h-4 w-4" />}
                  label="All Items"
                  badge={activeItems.length}
                />
                <NavButton
                  active={nav.kind === "favorites"}
                  onClick={() => navigateTo({ kind: "favorites" })}
                  icon={<Star className="h-4 w-4 text-amber-400" />}
                  label="Favorites"
                  badge={activeItems.filter((i) => i.favorite).length}
                />
              </div>

              <div className="mt-4 mb-1 px-2 text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
                Types
              </div>
              <div className="space-y-0.5">
                <NavButton
                  active={nav.kind === "type" && nav.itemType === "login"}
                  onClick={() => navigateTo({ kind: "type", itemType: "login" })}
                  icon={<KeyRound className="h-4 w-4 text-cyan-400" />}
                  label="Logins"
                  badge={activeItems.filter((i) => i.data.type === "login").length}
                />
                <NavButton
                  active={nav.kind === "type" && nav.itemType === "card"}
                  onClick={() => navigateTo({ kind: "type", itemType: "card" })}
                  icon={<CreditCard className="h-4 w-4 text-emerald-400" />}
                  label="Cards"
                  badge={activeItems.filter((i) => i.data.type === "card").length}
                />
                <NavButton
                  active={nav.kind === "type" && nav.itemType === "secure_note"}
                  onClick={() => navigateTo({ kind: "type", itemType: "secure_note" })}
                  icon={<FileText className="h-4 w-4 text-violet-400" />}
                  label="Secure Notes"
                  badge={activeItems.filter((i) => i.data.type === "secure_note").length}
                />
                <NavButton
                  active={nav.kind === "type" && nav.itemType === "recovery_key"}
                  onClick={() => navigateTo({ kind: "type", itemType: "recovery_key" })}
                  icon={<Shield className="h-4 w-4 text-amber-400" />}
                  label="Keys & Seeds"
                  badge={activeItems.filter((i) => i.data.type === "recovery_key").length}
                />
                <NavButton
                  active={nav.kind === "type" && nav.itemType === "identity"}
                  onClick={() => navigateTo({ kind: "type", itemType: "identity" })}
                  icon={<UserSquare2 className="h-4 w-4 text-sky-400" />}
                  label="Identities"
                  badge={activeItems.filter((i) => i.data.type === "identity").length}
                />
              </div>

              <div className="mt-4 mb-1 px-2 text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
                Dedicated Vaults
              </div>
              <div className="space-y-0.5">
                <NavButton
                  active={nav.kind === "authenticator"}
                  onClick={() => navigateTo({ kind: "authenticator" })}
                  icon={<Smartphone className="h-4 w-4 text-cyan-400" />}
                  label="Authenticator"
                  badge={authenticatorCount}
                />
                <NavButton
                  active={nav.kind === "media"}
                  onClick={() => navigateTo({ kind: "media" })}
                  icon={<Images className="h-4 w-4 text-pink-400" />}
                  label="Photos & Videos"
                  badge={activeMediaCount}
                />
              </div>

              <div className="mt-4 mb-1 flex items-center justify-between px-2">
                <span className="text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
                  Folders
                </span>
                <button
                  type="button"
                  onClick={() => setAddingFolder((v) => !v)}
                  className="text-zinc-500 hover:text-cyan-400 cursor-pointer"
                  title="New Folder"
                >
                  <FolderPlus className="h-3.5 w-3.5" />
                </button>
              </div>

              {addingFolder && (
                <div className="mb-2 flex gap-1 px-1">
                  <input
                    type="text"
                    value={newFolderName}
                    onChange={(e) => setNewFolderName(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") void handleCreateFolder();
                      if (e.key === "Escape") setAddingFolder(false);
                    }}
                    placeholder="Folder name…"
                    autoFocus
                    className="w-full rounded border border-zinc-700 bg-zinc-900 px-2 py-1 text-xs text-zinc-100 focus:border-cyan-500 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => void handleCreateFolder()}
                    className="rounded bg-cyan-500 px-2 text-xs font-semibold text-zinc-950 cursor-pointer"
                  >
                    +
                  </button>
                </div>
              )}

              <div className="space-y-0.5">
                {folders.map((f) => (
                  <div key={f.id} className="group flex items-center">
                    <div className="flex-1 min-w-0">
                      <NavButton
                        active={nav.kind === "folder" && nav.folderId === f.id}
                        onClick={() => navigateTo({ kind: "folder", folderId: f.id })}
                        icon={<FolderIcon className="h-3.5 w-3.5 text-zinc-400" />}
                        label={f.name}
                        badge={activeItems.filter((i) => i.folder_id === f.id).length}
                      />
                    </div>
                    <button
                      type="button"
                      disabled={folderBusy}
                      onClick={async () => {
                        if (folderBusy) return;
                        setFolderBusy(true);
                        try {
                          await api.deleteFolder(f.id);
                          setDraftNewItem((prev) =>
                            prev && prev.folder_id === f.id ? { ...prev, folder_id: null } : prev,
                          );
                          if (nav.kind === "folder" && nav.folderId === f.id) {
                            navigateTo({ kind: "all" });
                          }
                          await refreshAll();
                        } catch (e) {
                          showToast(String(e), "error");
                        } finally {
                          setFolderBusy(false);
                        }
                      }}
                      className="hidden group-hover:block p-1 text-zinc-600 hover:text-red-400 cursor-pointer"
                      title="Delete Folder"
                    >
                      <X className="h-3 w-3" />
                    </button>
                  </div>
                ))}
              </div>

              <div className="mt-auto pt-4 border-t border-zinc-800/80 space-y-0.5">
                <NavButton
                  active={nav.kind === "audit"}
                  onClick={() => navigateTo({ kind: "audit" })}
                  icon={<Activity className="h-4 w-4 text-emerald-400" />}
                  label="Vault Health Audit"
                />
                <NavButton
                  active={nav.kind === "generator"}
                  onClick={() => navigateTo({ kind: "generator" })}
                  icon={<Dice5 className="h-4 w-4 text-cyan-400" />}
                  label="Password Generator"
                />
                <NavButton
                  active={nav.kind === "trash"}
                  onClick={() => navigateTo({ kind: "trash" })}
                  icon={<Trash2 className="h-4 w-4 text-zinc-400" />}
                  label="Trash"
                  badge={trashedItems.length}
                />
                <NavButton
                  active={nav.kind === "settings"}
                  onClick={() => navigateTo({ kind: "settings" })}
                  icon={<Settings className="h-4 w-4 text-zinc-400" />}
                  label="Settings"
                />
                <div className="pt-2.5 px-2 text-[10px] leading-relaxed text-zinc-500">
                  <div className="font-medium text-zinc-400">KeyAnvil v1.2.0</div>
                  <div>Made by Muhammad Aneeq Khan</div>
                </div>
              </div>
            </aside>

            {/* Pane 2 & 3: Either Full-Pane Tool View OR Searchable List + Inspector */}
            {isVaultToolView ? (
              <div className="flex-1 min-w-0">
                {nav.kind === "authenticator" && (
                  <AuthenticatorView
                    onRequestReprompt={requestReprompt}
                    onRefreshAll={refreshAll}
                    onToast={showToast}
                  />
                )}
                {nav.kind === "media" && (
                  <MediaGalleryView
                    mediaItems={mediaItems}
                    folders={folders}
                    sessionToken={status.media_session_token}
                    onRefreshAll={refreshAll}
                    onToast={showToast}
                  />
                )}
                {nav.kind === "generator" && (
                  <GeneratorView onCopy={handleProtectedCopy} />
                )}
                {nav.kind === "audit" && (
                  <HealthAuditView
                    onSelectItem={(itemId) => {
                      setDraftNewItem(null);
                      setSelectedId(itemId);
                      setNav({ kind: "all" });
                    }}
                    onRequestReprompt={requestReprompt}
                    onRefreshAll={refreshAll}
                    onToast={showToast}
                  />
                )}
                {nav.kind === "settings" && (
                  <SettingsView
                    status={status}
                    onRefreshAll={refreshAll}
                    onCopy={handleProtectedCopy}
                    onToast={showToast}
                    onShowRecoveryCodes={(codes, title) => {
                      setOneTimeRecoveryConfirmed(false);
                      setOneTimeRecoveryModal({ codes, title });
                    }}
                  />
                )}
              </div>
            ) : (
              <>
                {/* Pane 2: Searchable Item List */}
                <section className="flex w-80 shrink-0 flex-col border-r border-zinc-800/90 bg-zinc-950">
                  <div className="flex items-center gap-2 border-b border-zinc-800/90 p-3">
                    <div className="relative flex-1">
                      <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
                      <input
                        ref={searchInputRef}
                        type="text"
                        value={search}
                        onChange={(e) => setSearch(e.target.value)}
                        placeholder="Search vault… (Ctrl+K)"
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

                    {nav.kind === "trash" ? (
                      trashedItems.length > 0 && (
                        <button
                          type="button"
                          disabled={trashBusy}
                          onClick={async () => {
                            if (trashBusy) return;
                            setTrashBusy(true);
                            try {
                              const n = await api.emptyTrash();
                              setSelectedId(null);
                              await refreshAll();
                              showToast(`Permanently purged ${n} item(s)`);
                            } catch (e) {
                              showToast(String(e), "error");
                            } finally {
                              setTrashBusy(false);
                            }
                          }}
                          className="shrink-0 rounded-lg border border-red-900 bg-red-950/60 px-2.5 py-1.5 text-xs font-medium text-red-300 hover:bg-red-900/60 disabled:opacity-50 cursor-pointer"
                        >
                          Empty
                        </button>
                      )
                    ) : (
                      <div className="relative" ref={newMenuContainerRef}>
                        <button
                          type="button"
                          onClick={() => setNewMenuOpen((o) => !o)}
                          className="inline-flex items-center gap-1 rounded-lg bg-cyan-500 px-2.5 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 cursor-pointer"
                        >
                          <Plus className="h-3.5 w-3.5" />
                          New
                        </button>
                        {newMenuOpen && (
                          <div className="absolute right-0 top-9 z-30 w-44 rounded-xl border border-zinc-700 bg-zinc-900 p-1.5 shadow-2xl">
                            {(
                              [
                                ["login", "Login", KeyRound, "text-cyan-400"],
                                ["card", "Credit / Debit Card", CreditCard, "text-emerald-400"],
                                ["identity", "Identity / IDs", UserSquare2, "text-sky-400"],
                                ["secure_note", "Secure Note", FileText, "text-violet-400"],
                                ["recovery_key", "Recovery / SSH Key", Shield, "text-amber-400"],
                              ] as const
                            ).map(([t, label, Icon, color]) => (
                              <button
                                key={t}
                                type="button"
                                onClick={() => {
                                  const fid = nav.kind === "folder" ? nav.folderId : null;
                                  setDraftNewItem(makeBlankItem(t, fid));
                                  setSelectedId(null);
                                  setNewMenuOpen(false);
                                }}
                                className="flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-left text-xs text-zinc-200 hover:bg-zinc-800 cursor-pointer"
                              >
                                <Icon className={`h-3.5 w-3.5 ${color}`} />
                                {label}
                              </button>
                            ))}
                          </div>
                        )}
                      </div>
                    )}
                  </div>

                  <div className="flex-1 overflow-y-auto p-2 space-y-1">
                    {filteredItems.length === 0 ? (
                      <div className="py-12 text-center text-xs text-zinc-500">
                        {nav.kind === "trash"
                          ? "Trash is empty"
                          : search
                            ? "No matching items"
                            : "No items yet — click + New"}
                      </div>
                    ) : (
                      filteredItems.map((it) => {
                        const isSelected = !draftNewItem && selectedId === it.id;
                        const subtitle =
                          it.data.type === "login"
                            ? it.data.username || it.data.urls[0] || "Login"
                            : it.data.type === "card"
                              ? `${it.data.brand || "Card"} •••• ${it.data.number.slice(-4)}`
                              : it.data.type === "recovery_key"
                                ? it.data.key_type
                                : it.data.type === "identity"
                                  ? it.data.full_name || it.data.email || "Identity"
                                  : "Secure Note";
                        const hasTotp =
                          it.data.type === "login" && !!it.data.totp_secret;

                        return (
                          <button
                            key={it.id}
                            type="button"
                            onClick={() => {
                              setDraftNewItem(null);
                              setSelectedId(it.id);
                            }}
                            className={`flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-left transition-colors cursor-pointer ${
                              isSelected
                                ? "bg-zinc-800/90 border border-cyan-500/40"
                                : "border border-transparent hover:bg-zinc-900"
                            }`}
                          >
                            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-zinc-800 bg-zinc-900">
                              {it.data.type === "login" && (
                                <KeyRound className="h-4 w-4 text-cyan-400" />
                              )}
                              {it.data.type === "card" && (
                                <CreditCard className="h-4 w-4 text-emerald-400" />
                              )}
                              {it.data.type === "identity" && (
                                <UserSquare2 className="h-4 w-4 text-sky-400" />
                              )}
                              {it.data.type === "secure_note" && (
                                <FileText className="h-4 w-4 text-violet-400" />
                              )}
                              {it.data.type === "recovery_key" && (
                                <Shield className="h-4 w-4 text-amber-400" />
                              )}
                            </div>
                            <div className="min-w-0 flex-1">
                              <div className="flex items-center gap-1.5">
                                <span className="truncate text-xs font-medium text-zinc-100">
                                  {it.title}
                                </span>
                                {it.reprompt && (
                                  <Lock
                                    className="h-3 w-3 shrink-0 text-amber-400"
                                    aria-label="Master Password Re-prompt Protected"
                                  />
                                )}
                                {it.attachments && it.attachments.length > 0 && (
                                  <Paperclip
                                    className="h-3 w-3 shrink-0 text-zinc-400"
                                    aria-label="Has Encrypted Attachments"
                                  />
                                )}
                                {it.favorite && (
                                  <Star className="h-3 w-3 shrink-0 fill-amber-400 text-amber-400" />
                                )}
                                {hasTotp && (
                                  <ShieldCheck
                                    className="h-3 w-3 shrink-0 text-cyan-400"
                                    aria-label="2FA TOTP Enabled"
                                  />
                                )}
                              </div>
                              <div className="truncate font-mono text-[11px] text-zinc-500">
                                {subtitle}
                              </div>
                            </div>
                          </button>
                        );
                      })
                    )}
                  </div>
                </section>

                {/* Pane 3: Clean Detail / Edit Inspector */}
                <section className="flex-1 min-w-0">
                  <ItemInspector
                    item={selectedItem}
                    folders={folders}
                    sessionToken={status.media_session_token}
                    startInEdit={!!draftNewItem}
                    onSave={handleSaveItem}
                    onClose={() => {
                      setDraftNewItem(null);
                      setSelectedId(null);
                    }}
                    disableEscapeClose={
                      !!repromptReq ||
                      autotypeOpen ||
                      newMenuOpen ||
                      !!pendingPairReq ||
                      !!oneTimeRecoveryModal
                    }
                    onCancelNew={() => setDraftNewItem(null)}
                    onToggleFavorite={async (id) => {
                      try {
                        await api.toggleFavorite(id);
                        await refreshAll();
                      } catch (e) {
                        showToast(String(e), "error");
                      }
                    }}
                    onSoftDelete={async (id) => {
                      try {
                        await api.softDeleteItem(id);
                        setSelectedId(null);
                        await refreshAll();
                        showToast("Moved item to Trash (30-day retention)");
                      } catch (e) {
                        showToast(String(e), "error");
                      }
                    }}
                    onRestore={async (id) => {
                      try {
                        await api.restoreItem(id);
                        if (nav.kind === "trash") {
                          setSelectedId(null);
                        }
                        await refreshAll();
                        showToast("Item restored from Trash");
                      } catch (e) {
                        showToast(String(e), "error");
                      }
                    }}
                    onPurge={async (id) => {
                      try {
                        await api.purgeItem(id);
                        setSelectedId(null);
                        await refreshAll();
                        showToast("Item permanently purged");
                      } catch (e) {
                        showToast(String(e), "error");
                      }
                    }}
                    onCopy={handleProtectedCopy}
                    onRefreshAll={refreshAll}
                    onRequestReprompt={requestReprompt}
                    onDirectAutoType={handleDirectAutoType}
                    onToast={showToast}
                  />
                </section>
              </>
            )}
          </div>
        )}
      </main>

      {/* Global Auto-Type Picker Modal */}
      {autotypeOpen && status.state === "unlocked" && (
        <AutoTypePickerModal
          initialTarget={autotypeTarget}
          suspended={!!repromptReq || !!pendingPairReq || !!oneTimeRecoveryModal}
          onRequestReprompt={requestReprompt}
          onClose={() => {
            setAutotypeOpen(false);
            setAutotypeTarget(null);
          }}
          onToast={showToast}
        />
      )}

      {/* Per-Item Master Password Re-prompt Modal */}
      {repromptReq && status.state === "unlocked" && (
        <RepromptModal
          itemId={repromptReq.itemId}
          itemTitle={repromptReq.title}
          actionLabel={repromptReq.actionLabel}
          onSuccess={async () => {
            const cb = repromptReq.onCleared;
            setRepromptReq(null);
            try {
              await cb();
            } catch (e) {
              showToast(String(e), "error");
            }
          }}
          onCancel={() => setRepromptReq(null)}
        />
      )}

      {/* Browser Extension Pairing Approval Modal */}
      {pendingPairReq && status?.state === "unlocked" && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4"
          onClick={() => {
            if (!pairDecisionBusy) setPendingPairReq(null);
          }}
        >
          <div
            className="w-full max-w-md rounded-2xl border border-cyan-500/40 bg-zinc-900 p-5 space-y-4 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
                <ShieldCheck className="h-4 w-4 text-cyan-400" />
                Pair Browser Extension (Offline Pipe)
              </div>
              <button
                type="button"
                disabled={pairDecisionBusy}
                onClick={() => setPendingPairReq(null)}
                className="text-zinc-500 hover:text-zinc-200 disabled:opacity-40 cursor-pointer"
                title="Dismiss (Esc)"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <p className="text-xs text-zinc-400 leading-relaxed">
              A local browser extension wants to pair with your KeyAnvil vault over Windows Native Messaging. Verify that the 6-digit code below matches the code shown in your browser popup before approving:
            </p>
            <div className="rounded-xl border border-cyan-500/30 bg-zinc-950 p-4 text-center space-y-1">
              <div className="text-[10px] uppercase tracking-wider text-zinc-500">
                Verification Code {pairCountdown > 0 ? `• expires in ${pairCountdown}s` : ""}
              </div>
              <div className="font-mono text-3xl font-bold tracking-widest text-cyan-300">
                {pendingPairReq.verification_code}
              </div>
            </div>
            <div className="rounded-xl border border-zinc-800 bg-zinc-950/70 p-3 text-xs space-y-1">
              <div className="flex justify-between gap-2">
                <span className="text-zinc-500">Client:</span>
                <span className="font-medium text-zinc-200">{pendingPairReq.client_name}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-zinc-500">Browser:</span>
                <span className="font-mono text-zinc-300">{pendingPairReq.browser}</span>
              </div>
              {pendingPairReq.extension_id && (
                <div className="flex justify-between gap-2">
                  <span className="text-zinc-500">Extension ID:</span>
                  <span className="font-mono text-[11px] text-zinc-400 truncate">
                    {pendingPairReq.extension_id}
                  </span>
                </div>
              )}
            </div>
            <div className="flex justify-end gap-2 pt-1">
              <button
                type="button"
                disabled={pairDecisionBusy}
                onClick={async () => {
                  setPairDecisionBusy(true);
                  try {
                    await api.denyBrowserPair(pendingPairReq.pending_id);
                    showToast("Denied browser extension pairing request");
                  } catch (e) {
                    showToast(String(e), "error");
                  } finally {
                    setPairDecisionBusy(false);
                    await loadNextPendingPair();
                  }
                }}
                className="rounded-lg border border-red-900/70 bg-red-950/40 px-3.5 py-1.5 text-xs font-medium text-red-300 hover:bg-red-900/50 disabled:opacity-50 cursor-pointer"
              >
                Deny
              </button>
              <button
                type="button"
                disabled={pairDecisionBusy}
                onClick={async () => {
                  setPairDecisionBusy(true);
                  try {
                    const paired = await api.approveBrowserPair(pendingPairReq.pending_id);
                    await refreshAll();
                    showToast(`Paired "${paired.name}" cleanly with AES-256-GCM`);
                    await loadNextPendingPair();
                  } catch (e) {
                    showToast(String(e), "error");
                    const msg = String(e).toLowerCase();
                    if (
                      msg.includes("expired") ||
                      msg.includes("not found") ||
                      msg.includes("already")
                    ) {
                      await loadNextPendingPair();
                    }
                  } finally {
                    setPairDecisionBusy(false);
                  }
                }}
                className="rounded-lg bg-cyan-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
              >
                {pairDecisionBusy ? "Approving…" : "Approve Pairing"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Hoisted One-Time 2FA Recovery Codes Modal (survives navigation / window wake) */}
      {oneTimeRecoveryModal && status?.state === "unlocked" && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/85 p-4">
          <div className="w-full max-w-lg rounded-2xl border border-amber-500/40 bg-zinc-900 p-6 space-y-4 shadow-2xl">
            <div className="flex items-start gap-3">
              <ShieldAlert className="h-6 w-6 shrink-0 text-amber-400" />
              <div>
                <h2 className="text-base font-semibold text-zinc-100">
                  {oneTimeRecoveryModal.title}
                </h2>
                <p className="mt-1 text-xs text-zinc-400">
                  These {oneTimeRecoveryModal.codes.length} single-use codes are shown{" "}
                  <strong className="text-amber-300">ONLY ONCE</strong>. Only their salted cryptographic hashes are stored inside your vault. Write down or print them safely before closing.
                </p>
              </div>
            </div>
            <div className="grid grid-cols-2 gap-2.5 rounded-xl border border-zinc-800 bg-zinc-950 p-4 font-mono text-xs text-zinc-100">
              {oneTimeRecoveryModal.codes.map((code, i) => (
                <div
                  key={code}
                  className="flex items-center justify-between rounded-lg border border-zinc-800/80 bg-zinc-900/70 px-3 py-2"
                >
                  <span className="text-zinc-500 mr-2">{i + 1}.</span>
                  <span className="tracking-wider text-cyan-300 selectable">{code}</span>
                </div>
              ))}
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() =>
                  void handleProtectedCopy(
                    oneTimeRecoveryModal.codes.join("\n"),
                    `All ${oneTimeRecoveryModal.codes.length} Recovery Codes`,
                  )
                }
                className="rounded-lg border border-zinc-700 bg-zinc-800 px-3.5 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-700 cursor-pointer"
              >
                Copy All
              </button>
              <button
                type="button"
                onClick={() => window.print()}
                className="rounded-lg border border-zinc-700 bg-zinc-800 px-3.5 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-700 cursor-pointer"
              >
                Print
              </button>
            </div>
            <label className="flex items-center gap-2.5 rounded-lg border border-zinc-800 bg-zinc-950/70 px-3 py-2.5 text-xs text-zinc-300 cursor-pointer">
              <input
                type="checkbox"
                checked={oneTimeRecoveryConfirmed}
                onChange={(e) => setOneTimeRecoveryConfirmed(e.target.checked)}
                className="h-4 w-4 accent-cyan-500 cursor-pointer"
              />
              I have safely saved or printed these {oneTimeRecoveryModal.codes.length} recovery codes.
            </label>
            <div className="flex justify-end">
              <button
                type="button"
                disabled={!oneTimeRecoveryConfirmed}
                onClick={() => {
                  setOneTimeRecoveryModal(null);
                  setOneTimeRecoveryConfirmed(false);
                }}
                className="rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-40 cursor-pointer"
              >
                Done
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Toast Notification Pill */}
      {toast && (
        <div
          className={`fixed bottom-4 right-4 z-50 flex items-center gap-2 rounded-xl border px-4 py-2.5 text-xs font-medium shadow-2xl ${
            toast.tone === "error"
              ? "border-red-800 bg-red-950/95 text-red-200"
              : "border-zinc-700 bg-zinc-900/95 text-zinc-100"
          }`}
        >
          {toast.tone === "error" ? (
            <ShieldAlert className="h-4 w-4 text-red-400" />
          ) : (
            <ShieldCheck className="h-4 w-4 text-cyan-400" />
          )}
          <span>{toast.text}</span>
        </div>
      )}
    </div>
  );
}

function NavButton({
  active,
  onClick,
  icon,
  label,
  badge,
}: {
  active: boolean;
  onClick: () => void;
  icon: React.ReactNode;
  label: string;
  badge?: number;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={`flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
        active
          ? "bg-zinc-800/90 text-zinc-100"
          : "text-zinc-400 hover:bg-zinc-900 hover:text-zinc-200"
      }`}
    >
      <span className="flex items-center gap-2 truncate">
        {icon}
        <span className="truncate">{label}</span>
      </span>
      {badge !== undefined && badge > 0 && (
        <span className="ml-1 rounded-full bg-zinc-900 px-1.5 py-0.5 font-mono text-[10px] text-zinc-400">
          {badge}
        </span>
      )}
    </button>
  );
}
