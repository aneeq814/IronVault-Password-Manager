import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Check,
  ClipboardPaste,
  Copy,
  Image as ImageIcon,
  Lock,
  QrCode,
  Scan,
  Search,
  ShieldCheck,
  Smartphone,
  Unlock,
  X,
} from "lucide-react";
import { api } from "../api";
import type { AuthenticatorEntryDto, ScannedTotpAccount, VaultItem } from "../types";

interface AuthenticatorViewProps {
  onRequestReprompt: (
    itemId: string,
    title: string,
    actionLabel: string,
    onCleared: () => Promise<void> | void,
  ) => void;
  onRefreshAll: () => Promise<void>;
  onToast: (msg: string, tone?: "info" | "error") => void;
}

interface PendingScannedDraft {
  selected: boolean;
  title: string;
  username: string;
  secret_or_uri: string;
  preview_code: string;
  period: number;
}

function formatTotpDisplay(code: string | null): string {
  if (!code) return "••• •••";
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  return code;
}

export function AuthenticatorView({
  onRequestReprompt,
  onRefreshAll,
  onToast,
}: AuthenticatorViewProps) {
  const [entries, setEntries] = useState<AuthenticatorEntryDto[]>([]);
  const [search, setSearch] = useState("");
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [scanBusy, setScanBusy] = useState(false);
  const [savingScanned, setSavingScanned] = useState(false);
  const [scannedDrafts, setScannedDrafts] = useState<PendingScannedDraft[] | null>(null);

  const mountedRef = useRef(true);
  const inFlightRef = useRef(false);
  const lastErrorToastAtRef = useRef(0);
  const copiedTimerRef = useRef<number | null>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (copiedTimerRef.current !== null) {
        window.clearTimeout(copiedTimerRef.current);
      }
    };
  }, []);

  const loadEntries = useCallback(async () => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    try {
      const list = await api.getAuthenticatorEntries();
      if (mountedRef.current) {
        setEntries(list);
      }
    } catch (e) {
      const now = Date.now();
      if (mountedRef.current && now - lastErrorToastAtRef.current > 8000) {
        lastErrorToastAtRef.current = now;
        onToast(String(e), "error");
      }
    } finally {
      inFlightRef.current = false;
      if (mountedRef.current) {
        setLoading(false);
      }
    }
  }, [onToast]);

  // UTC-aligned 1-second polling so code rollovers happen precisely on second boundaries
  useEffect(() => {
    let active = true;
    let timerId: number | null = null;
    const tick = () => {
      if (!active) return;
      void loadEntries();
      const delay = Math.max(150, 1000 - (Date.now() % 1000) + 15);
      timerId = window.setTimeout(tick, delay);
    };
    tick();
    return () => {
      active = false;
      if (timerId !== null) window.clearTimeout(timerId);
    };
  }, [loadEntries]);

  // Keep QR preview codes live while the scanned confirmation modal is open
  const hasScannedModal = !!scannedDrafts && scannedDrafts.length > 0;
  useEffect(() => {
    if (!hasScannedModal) return;
    let cancelled = false;
    const refreshPreviews = async () => {
      setScannedDrafts((current) => {
        if (!current) return current;
        void Promise.all(
          current.map((d) =>
            api
              .getItemTotp(d.secret_or_uri)
              .then((info) => ({ secret: d.secret_or_uri, code: info.code, period: info.period }))
              .catch(() => null),
          ),
        ).then((updates) => {
          if (cancelled) return;
          setScannedDrafts((latest) => {
            if (!latest) return latest;
            return latest.map((row) => {
              const upd = updates.find((u) => u && u.secret === row.secret_or_uri);
              return upd ? { ...row, preview_code: upd.code, period: upd.period } : row;
            });
          });
        });
        return current;
      });
    };
    const t = window.setInterval(() => void refreshPreviews(), 1000);
    return () => {
      cancelled = true;
      window.clearInterval(t);
    };
  }, [hasScannedModal]);

  const openScannedAccounts = useCallback(
    (accounts: ScannedTotpAccount[]) => {
      if (accounts.length === 0) {
        onToast("No valid 2FA TOTP account found in QR code", "error");
        return;
      }
      setScannedDrafts(
        accounts.map((a) => ({
          selected: true,
          title: a.issuer || "Authenticator Account",
          username: a.account_name,
          secret_or_uri: a.secret_or_uri,
          preview_code: a.preview_code,
          period: a.period,
        })),
      );
    },
    [onToast],
  );

  const handleScanQr = useCallback(
    async (source: "screen" | "clipboard" | "file") => {
      setScanBusy(true);
      try {
        let accounts: ScannedTotpAccount[];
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
        openScannedAccounts(accounts);
      } catch (err) {
        onToast(String(err), "error");
      } finally {
        setScanBusy(false);
      }
    },
    [openScannedAccounts, onToast],
  );

  // Allow pressing Ctrl+V anywhere on the Authenticator tab to scan a copied screenshot (Win+Shift+S)
  useEffect(() => {
    const onPaste = (e: ClipboardEvent) => {
      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable)
      ) {
        return;
      }
      if (scannedDrafts || scanBusy) return;
      const hasImage = Array.from(e.clipboardData?.items ?? []).some((item) =>
        item.type.startsWith("image/"),
      );
      if (hasImage) {
        e.preventDefault();
        void handleScanQr("clipboard");
      }
    };
    window.addEventListener("paste", onPaste);
    return () => window.removeEventListener("paste", onPaste);
  }, [handleScanQr, scannedDrafts, scanBusy]);

  const handleSaveScannedAccounts = async () => {
    if (!scannedDrafts || savingScanned) return;
    const chosenIndices = scannedDrafts
      .map((d, idx) => (d.selected ? idx : -1))
      .filter((idx) => idx >= 0);
    if (chosenIndices.length === 0) {
      onToast("Select at least one scanned 2FA account to save", "error");
      return;
    }

    setSavingScanned(true);
    const savedIndices = new Set<number>();
    try {
      const now = new Date().toISOString();
      for (const idx of chosenIndices) {
        const acc = scannedDrafts[idx];
        const newItem: VaultItem = {
          id: "",
          title: acc.title.trim() || "Authenticator Account",
          favorite: false,
          folder_id: null,
          tags: ["2fa", "authenticator"],
          data: {
            type: "login",
            username: acc.username.trim(),
            password: "",
            urls: [],
            totp_secret: acc.secret_or_uri,
            notes: "Added via offline QR screenshot scan",
            custom_fields: [],
            password_history: [],
            password_updated_at: now,
            auto_type_sequence: null,
            auto_type_window_patterns: [],
            auto_type_rules: [],
            auto_type_obfuscate: false,
          },
          reprompt: false,
          attachments: [],
          created_at: now,
          updated_at: now,
          deleted_at: null,
        };
        await api.upsertItem(newItem);
        savedIndices.add(idx);
      }
      setScannedDrafts(null);
      await onRefreshAll();
      await loadEntries();
      onToast(
        `Added ${savedIndices.size} 2FA account${savedIndices.size === 1 ? "" : "s"} to your encrypted vault`,
      );
    } catch (err) {
      if (savedIndices.size > 0) {
        // Remove already-saved accounts so retrying never creates duplicates
        setScannedDrafts((prev) =>
          prev ? prev.filter((_, i) => !savedIndices.has(i)) : null,
        );
        await onRefreshAll();
        await loadEntries();
      }
      onToast(String(err), "error");
    } finally {
      setSavingScanned(false);
    }
  };

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return entries;
    return entries.filter(
      (e) =>
        e.title.toLowerCase().includes(q) ||
        e.username.toLowerCase().includes(q),
    );
  }, [entries, search]);

  const markCopied = (itemId: string) => {
    setCopiedId(itemId);
    if (copiedTimerRef.current !== null) {
      window.clearTimeout(copiedTimerRef.current);
    }
    copiedTimerRef.current = window.setTimeout(() => {
      setCopiedId(null);
      copiedTimerRef.current = null;
    }, 1600);
  };

  const handleCopyCode = async (entry: AuthenticatorEntryDto) => {
    const promptAndCopy = () => {
      onRequestReprompt(
        entry.item_id,
        entry.title,
        "copy live 2FA code",
        async () => {
          await loadEntries();
          try {
            const [label, secs] = await api.copyItemField(entry.item_id, "totp");
            markCopied(entry.item_id);
            onToast(`Copied ${label} (hidden from Win+V, clears in ${secs}s)`);
          } catch (err) {
            onToast(String(err), "error");
          }
        },
      );
    };

    if (entry.locked_by_reprompt) {
      promptAndCopy();
      return;
    }

    try {
      const [label, secs] = await api.copyItemField(entry.item_id, "totp");
      markCopied(entry.item_id);
      onToast(`Copied ${label} (hidden from Win+V, clears in ${secs}s)`);
    } catch (err) {
      const msg = String(err);
      if (msg.toLowerCase().includes("re-verification")) {
        promptAndCopy();
      } else {
        onToast(msg, "error");
      }
    }
  };

  return (
    <div className="flex h-full w-full flex-col bg-zinc-950">
      {/* Header */}
      <div className="shrink-0 border-b border-zinc-800/90 px-6 py-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2.5">
            <Smartphone className="h-5 w-5 text-cyan-400" />
            <h1 className="text-base font-semibold text-zinc-100">
              Live TOTP Authenticator
            </h1>
            <span className="inline-flex items-center gap-1 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 text-[10px] font-medium text-cyan-300">
              <ShieldCheck className="h-3 w-3" />
              RFC 6238 • Computed in Rust
            </span>
          </div>
          <p className="mt-0.5 text-xs text-zinc-500">
            {entries.length} account{entries.length === 1 ? "" : "s"} with 2FA TOTP configured • Supports standard &amp; Google Authenticator export QR screenshots
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={scanBusy}
            onClick={() => void handleScanQr("screen")}
            title="Temporarily hides IronVault to scan a 2FA QR code directly from your screen"
            className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
          >
            <Scan className="h-3.5 w-3.5" />
            {scanBusy ? "Scanning…" : "Scan Screen QR"}
          </button>
          <button
            type="button"
            disabled={scanBusy}
            onClick={() => void handleScanQr("clipboard")}
            title="Scan a QR screenshot copied via Win+Shift+S or PrintScreen (or press Ctrl+V)"
            className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-900 px-2.5 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-800 disabled:opacity-50 cursor-pointer"
          >
            <ClipboardPaste className="h-3.5 w-3.5 text-cyan-400" />
            Paste Screenshot
          </button>
          <button
            type="button"
            disabled={scanBusy}
            onClick={() => void handleScanQr("file")}
            title="Import a saved QR code image (.png, .jpg, .webp, .bmp)"
            className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-900 px-2.5 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-800 disabled:opacity-50 cursor-pointer"
          >
            <ImageIcon className="h-3.5 w-3.5 text-cyan-400" />
            QR Image…
          </button>

          <div className="relative w-52">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter accounts…"
              className="w-full rounded-lg border border-zinc-800 bg-zinc-900 py-1.5 pl-8 pr-7 text-xs text-zinc-100 placeholder:text-zinc-500 focus:border-cyan-500 focus:outline-none"
            />
            {search && (
              <button
                type="button"
                onClick={() => setSearch("")}
                className="absolute right-2 top-1/2 -translate-y-1/2 text-zinc-500 hover:text-zinc-200 cursor-pointer"
              >
                <X className="h-3 w-3" />
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Grid */}
      <div className="flex-1 overflow-y-auto p-6">
        {loading ? (
          <div className="py-16 text-center text-xs text-zinc-500">
            Computing live TOTP codes…
          </div>
        ) : filtered.length === 0 ? (
          <div className="flex h-full min-h-[280px] flex-col items-center justify-center rounded-2xl border border-dashed border-zinc-800 bg-zinc-900/20 p-8 text-center">
            <QrCode className="h-9 w-9 text-zinc-700 mb-3" />
            <p className="text-sm font-medium text-zinc-300">
              {search
                ? "No matching authenticator accounts"
                : "No website TOTP secrets configured yet"}
            </p>
            <p className="mt-1 max-w-md text-xs text-zinc-500">
              Click <strong>Scan Screen QR</strong> while a website&apos;s 2FA QR code is open, snip it with{" "}
              <kbd className="rounded bg-zinc-800 px-1 py-0.5 font-mono text-zinc-300">Win+Shift+S</kbd> and press{" "}
              <kbd className="rounded bg-zinc-800 px-1 py-0.5 font-mono text-zinc-300">Ctrl+V</kbd>, or pick a saved QR screenshot image.
            </p>
            {!search && (
              <div className="mt-4 flex flex-wrap justify-center gap-2">
                <button
                  type="button"
                  disabled={scanBusy}
                  onClick={() => void handleScanQr("screen")}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 cursor-pointer"
                >
                  <Scan className="h-3.5 w-3.5" />
                  Scan Screen QR
                </button>
                <button
                  type="button"
                  disabled={scanBusy}
                  onClick={() => void handleScanQr("clipboard")}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-800 cursor-pointer"
                >
                  <ClipboardPaste className="h-3.5 w-3.5 text-cyan-400" />
                  Paste Screenshot
                </button>
                <button
                  type="button"
                  disabled={scanBusy}
                  onClick={() => void handleScanQr("file")}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-800 cursor-pointer"
                >
                  <ImageIcon className="h-3.5 w-3.5 text-cyan-400" />
                  Open QR Image…
                </button>
              </div>
            )}
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
            {filtered.map((entry) => {
              const period = Math.max(1, entry.period);
              const pct = Math.max(0, Math.min(1, entry.remaining_secs / period));
              const isDanger = entry.remaining_secs <= 3;
              const isWarn = entry.remaining_secs <= 7 && !isDanger;
              const strokeColor = isDanger
                ? "#ef4444"
                : isWarn
                  ? "#f59e0b"
                  : "#06b6d4";
              const radius = 16;
              const circumference = 2 * Math.PI * radius;
              const dashOffset = circumference * (1 - pct);

              const formattedCode = formatTotpDisplay(entry.code);

              return (
                <div
                  key={entry.item_id}
                  className="flex flex-col justify-between rounded-2xl border border-zinc-800/90 bg-zinc-900/55 p-4 hover:border-zinc-700 transition-colors"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5">
                        <span className="truncate text-sm font-semibold text-zinc-100">
                          {entry.title}
                        </span>
                        {entry.reprompt && (
                          <span
                            className="inline-flex items-center gap-0.5 rounded bg-amber-500/15 border border-amber-500/30 px-1.5 py-0.5 text-[10px] font-medium text-amber-300"
                            title="Master Password Re-prompt Protected"
                          >
                            <Lock className="h-2.5 w-2.5" />
                            Protected
                          </span>
                        )}
                      </div>
                      <div className="truncate font-mono text-[11px] text-zinc-500 mt-0.5">
                        {entry.username || "No username"}
                      </div>
                    </div>

                    {/* Synchronized 30s Ring */}
                    <div className="relative flex h-10 w-10 shrink-0 items-center justify-center">
                      <svg className="h-10 w-10 -rotate-90" viewBox="0 0 40 40">
                        <circle
                          cx="20"
                          cy="20"
                          r={radius}
                          fill="none"
                          stroke="#27272a"
                          strokeWidth="3"
                        />
                        <circle
                          cx="20"
                          cy="20"
                          r={radius}
                          fill="none"
                          stroke={strokeColor}
                          strokeWidth="3"
                          strokeDasharray={circumference}
                          strokeDashoffset={dashOffset}
                          strokeLinecap="round"
                          className="transition-all duration-500"
                        />
                      </svg>
                      <span
                        className={`absolute font-mono text-[11px] font-semibold ${
                          isDanger
                            ? "text-red-400"
                            : isWarn
                              ? "text-amber-400"
                              : "text-zinc-300"
                        }`}
                      >
                        {entry.remaining_secs}
                      </span>
                    </div>
                  </div>

                  {/* Code & Action */}
                  <div className="mt-4 flex items-center justify-between gap-3 pt-3 border-t border-zinc-800/80">
                    {entry.locked_by_reprompt ? (
                      <>
                        <div className="font-mono text-2xl font-bold tracking-widest text-zinc-600 select-none">
                          ••• •••
                        </div>
                        <button
                          type="button"
                          onClick={() =>
                            onRequestReprompt(
                              entry.item_id,
                              entry.title,
                              "reveal live 2FA code",
                              async () => {
                                await loadEntries();
                              },
                            )
                          }
                          className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 text-xs font-medium text-amber-300 hover:bg-amber-500/20 cursor-pointer"
                        >
                          <Unlock className="h-3.5 w-3.5" />
                          Unlock to view
                        </button>
                      </>
                    ) : (
                      <>
                        <div
                          className={`font-mono text-2xl font-bold tracking-widest select-all ${
                            isDanger
                              ? "text-red-300"
                              : isWarn
                                ? "text-amber-200"
                                : "text-cyan-300"
                          }`}
                        >
                          {formattedCode}
                        </div>
                        <button
                          type="button"
                          onClick={() => void handleCopyCode(entry)}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-800 px-3 py-1.5 text-xs font-medium text-zinc-100 hover:border-cyan-500/50 hover:bg-zinc-700 cursor-pointer"
                        >
                          {copiedId === entry.item_id ? (
                            <>
                              <Check className="h-3.5 w-3.5 text-emerald-400" />
                              Copied
                            </>
                          ) : (
                            <>
                              <Copy className="h-3.5 w-3.5 text-cyan-400" />
                              Copy
                            </>
                          )}
                        </button>
                      </>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Confirm Scanned QR Accounts Modal */}
      {scannedDrafts && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4">
          <div className="w-full max-w-lg rounded-2xl border border-cyan-500/40 bg-zinc-900 p-5 space-y-4 shadow-2xl">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
                <QrCode className="h-4 w-4 text-cyan-400" />
                Scanned {scannedDrafts.length} 2FA Account
                {scannedDrafts.length === 1 ? "" : "s"}
              </div>
              <button
                type="button"
                onClick={() => setScannedDrafts(null)}
                className="rounded p-1 text-zinc-400 hover:text-zinc-100 cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <p className="text-xs text-zinc-400">
              Review the account name and verify the live 6-digit code below before encrypting into your vault.
            </p>

            <div className="max-h-72 overflow-y-auto space-y-2.5 pr-1">
              {scannedDrafts.map((d, idx) => (
                <div
                  key={idx}
                  className="rounded-xl border border-zinc-800 bg-zinc-950/90 p-3 space-y-2"
                >
                  <div className="flex items-center justify-between gap-2">
                    <label className="flex items-center gap-2 text-xs font-medium text-zinc-200 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={d.selected}
                        onChange={(e) =>
                          setScannedDrafts((prev) =>
                            prev
                              ? prev.map((row, i) =>
                                  i === idx ? { ...row, selected: e.target.checked } : row,
                                )
                              : prev,
                          )
                        }
                        className="h-3.5 w-3.5 accent-cyan-500 cursor-pointer"
                      />
                      Include account
                    </label>
                    <span className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-xs font-bold text-emerald-300">
                      {formatTotpDisplay(d.preview_code)}
                    </span>
                  </div>
                  <div className="grid grid-cols-2 gap-2 text-xs">
                    <div>
                      <label className="block text-[10px] text-zinc-500 mb-0.5">
                        Account / Service Title
                      </label>
                      <input
                        type="text"
                        value={d.title}
                        onChange={(e) =>
                          setScannedDrafts((prev) =>
                            prev
                              ? prev.map((row, i) =>
                                  i === idx ? { ...row, title: e.target.value } : row,
                                )
                              : prev,
                          )
                        }
                        className="w-full rounded-lg border border-zinc-700 bg-zinc-900 px-2.5 py-1.5 text-xs text-zinc-100 focus:border-cyan-500 focus:outline-none"
                      />
                    </div>
                    <div>
                      <label className="block text-[10px] text-zinc-500 mb-0.5">
                        Username / Email
                      </label>
                      <input
                        type="text"
                        value={d.username}
                        onChange={(e) =>
                          setScannedDrafts((prev) =>
                            prev
                              ? prev.map((row, i) =>
                                  i === idx ? { ...row, username: e.target.value } : row,
                                )
                              : prev,
                          )
                        }
                        placeholder="Optional"
                        className="w-full rounded-lg border border-zinc-700 bg-zinc-900 px-2.5 py-1.5 font-mono text-xs text-zinc-100 focus:border-cyan-500 focus:outline-none"
                      />
                    </div>
                  </div>
                </div>
              ))}
            </div>

            <div className="flex justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={() => setScannedDrafts(null)}
                className="rounded-lg border border-zinc-700 px-3 py-1.5 text-xs text-zinc-300 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={savingScanned || scannedDrafts.every((d) => !d.selected)}
                onClick={() => void handleSaveScannedAccounts()}
                className="rounded-lg bg-cyan-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
              >
                {savingScanned
                  ? "Encrypting…"
                  : `Save ${scannedDrafts.filter((d) => d.selected).length} to Vault`}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
