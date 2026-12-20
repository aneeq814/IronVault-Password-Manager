import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Check,
  Copy,
  Lock,
  Search,
  ShieldCheck,
  Smartphone,
  Unlock,
  X,
} from "lucide-react";
import { api } from "../api";
import type { AuthenticatorEntryDto } from "../types";

interface AuthenticatorViewProps {
  onRequestReprompt: (
    itemId: string,
    title: string,
    actionLabel: string,
    onCleared: () => Promise<void> | void,
  ) => void;
  onToast: (msg: string, tone?: "info" | "error") => void;
}

export function AuthenticatorView({
  onRequestReprompt,
  onToast,
}: AuthenticatorViewProps) {
  const [entries, setEntries] = useState<AuthenticatorEntryDto[]>([]);
  const [search, setSearch] = useState("");
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const loadEntries = useCallback(async () => {
    try {
      const list = await api.getAuthenticatorEntries();
      setEntries(list);
    } catch (e) {
      onToast(String(e), "error");
    } finally {
      setLoading(false);
    }
  }, [onToast]);

  useEffect(() => {
    void loadEntries();
    const timer = window.setInterval(() => {
      void loadEntries();
    }, 1000);
    return () => window.clearInterval(timer);
  }, [loadEntries]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return entries;
    return entries.filter(
      (e) =>
        e.title.toLowerCase().includes(q) ||
        e.username.toLowerCase().includes(q),
    );
  }, [entries, search]);

  const handleCopyCode = async (entry: AuthenticatorEntryDto) => {
    if (entry.locked_by_reprompt) {
      onRequestReprompt(
        entry.item_id,
        entry.title,
        "copy live 2FA code",
        async () => {
          await loadEntries();
          try {
            const [label, secs] = await api.copyItemField(entry.item_id, "totp");
            setCopiedId(entry.item_id);
            window.setTimeout(() => setCopiedId(null), 1600);
            onToast(`Copied ${label} (hidden from Win+V, clears in ${secs}s)`);
          } catch (err) {
            onToast(String(err), "error");
          }
        },
      );
      return;
    }

    try {
      const [label, secs] = await api.copyItemField(entry.item_id, "totp");
      setCopiedId(entry.item_id);
      window.setTimeout(() => setCopiedId(null), 1600);
      onToast(`Copied ${label} (hidden from Win+V, clears in ${secs}s)`);
    } catch (err) {
      onToast(String(err), "error");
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
            {entries.length} account{entries.length === 1 ? "" : "s"} with 2FA TOTP configured
          </p>
        </div>

        <div className="relative w-64">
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

      {/* Grid */}
      <div className="flex-1 overflow-y-auto p-6">
        {loading ? (
          <div className="py-16 text-center text-xs text-zinc-500">
            Computing live TOTP codes…
          </div>
        ) : filtered.length === 0 ? (
          <div className="flex h-full min-h-[280px] flex-col items-center justify-center rounded-2xl border border-dashed border-zinc-800 bg-zinc-900/20 p-8 text-center">
            <Smartphone className="h-9 w-9 text-zinc-700 mb-3" />
            <p className="text-sm font-medium text-zinc-300">
              {search
                ? "No matching authenticator accounts"
                : "No website TOTP secrets configured yet"}
            </p>
            <p className="mt-1 max-w-md text-xs text-zinc-500">
              Edit any Login item and paste its Base32 secret or{" "}
              <code className="font-mono text-zinc-400">otpauth://</code> URI to see live
              6-digit codes here.
            </p>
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

              const formattedCode = entry.code
                ? `${entry.code.slice(0, 3)} ${entry.code.slice(3)}`
                : "••• •••";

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
                          Unlock to View
                        </button>
                      </>
                    ) : (
                      <>
                        <div
                          className={`font-mono text-2xl font-bold tracking-widest selectable ${
                            isDanger
                              ? "text-red-300"
                              : isWarn
                                ? "text-amber-300"
                                : "text-cyan-300"
                          }`}
                        >
                          {formattedCode}
                        </div>
                        <button
                          type="button"
                          onClick={() => void handleCopyCode(entry)}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-800 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:border-cyan-500/50 hover:text-cyan-300 cursor-pointer"
                        >
                          {copiedId === entry.item_id ? (
                            <>
                              <Check className="h-3.5 w-3.5 text-emerald-400" />
                              Copied
                            </>
                          ) : (
                            <>
                              <Copy className="h-3.5 w-3.5" />
                              Copy Code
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
    </div>
  );
}
