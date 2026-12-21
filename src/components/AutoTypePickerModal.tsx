import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Keyboard,
  KeyRound,
  Lock,
  Search,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";
import { api } from "../api";
import type { AutoTypeCandidateDto, CapturedWindow } from "../types";

interface AutoTypePickerModalProps {
  initialTarget: CapturedWindow | null;
  suspended?: boolean;
  onRequestReprompt: (
    itemId: string,
    title: string,
    actionLabel: string,
    onCleared: () => Promise<void> | void,
  ) => void;
  onClose: () => void;
  onToast: (msg: string, tone?: "info" | "error") => void;
}

export function AutoTypePickerModal({
  initialTarget,
  suspended = false,
  onRequestReprompt,
  onClose,
  onToast,
}: AutoTypePickerModalProps) {
  const [target, setTarget] = useState<CapturedWindow | null>(initialTarget);
  const [candidates, setCandidates] = useState<AutoTypeCandidateDto[]>([]);
  const [query, setQuery] = useState("");
  const [activeIdx, setActiveIdx] = useState(0);
  const [busy, setBusy] = useState(false);

  const busyRef = useRef(false);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    let cancelled = false;
    setTarget(initialTarget);
    setQuery("");
    setActiveIdx(0);
    void api
      .getAutotypeCandidates(initialTarget?.title ?? null)
      .then(([resolvedTarget, list]) => {
        if (cancelled) return;
        setTarget(resolvedTarget ?? initialTarget);
        setCandidates(list);
      })
      .catch((e) => {
        if (!cancelled) onToast(String(e), "error");
      });
    return () => {
      cancelled = true;
    };
  }, [initialTarget, onToast]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return candidates;
    return candidates.filter(
      (c) =>
        c.title.toLowerCase().includes(q) ||
        c.username.toLowerCase().includes(q) ||
        c.primary_url.toLowerCase().includes(q),
    );
  }, [candidates, query]);

  useEffect(() => {
    setActiveIdx((prev) =>
      filtered.length === 0 ? 0 : Math.min(prev, filtered.length - 1),
    );
  }, [filtered.length]);

  useEffect(() => {
    setActiveIdx(0);
  }, [query]);

  const triggerType = useCallback(
    async (cand: AutoTypeCandidateDto) => {
      if (busyRef.current) return;
      const run = async () => {
        if (busyRef.current) return;
        busyRef.current = true;
        if (mountedRef.current) setBusy(true);
        try {
          // Pass null sequenceOverride so Rust resolves the authoritative (unredacted) sequence
          // for the live target window even when the candidate required Master Password re-prompt.
          await api.executeAutoType(cand.id, target?.hwnd ?? null, null);
          onClose();
          onToast(
            `Auto-Typed "${cand.title}"${cand.obfuscate ? " (2-channel obfuscated)" : ""}`,
          );
        } catch (e) {
          onToast(String(e), "error");
        } finally {
          busyRef.current = false;
          if (mountedRef.current) setBusy(false);
        }
      };

      if (cand.reprompt) {
        onRequestReprompt(
          cand.id,
          cand.title,
          `Auto-Type into "${target?.title || "target window"}"`,
          run,
        );
      } else {
        await run();
      }
    },
    [target?.hwnd, target?.title, onClose, onToast, onRequestReprompt],
  );

  const handleCancel = useCallback(() => {
    if (busyRef.current || suspended) return;
    void api.clearPendingAutotype().catch(() => {});
    onClose();
  }, [onClose, suspended]);

  useEffect(() => {
    if (suspended) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        handleCancel();
      } else if (e.key === "ArrowDown") {
        if (filtered.length === 0) return;
        e.preventDefault();
        setActiveIdx((i) => Math.min(filtered.length - 1, i + 1));
      } else if (e.key === "ArrowUp") {
        if (filtered.length === 0) return;
        e.preventDefault();
        setActiveIdx((i) => Math.max(0, i - 1));
      } else if (e.key === "Enter" && filtered[activeIdx]) {
        e.preventDefault();
        void triggerType(filtered[activeIdx]);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [filtered, activeIdx, handleCancel, triggerType, suspended]);

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4"
      onClick={handleCancel}
    >
      <div
        className="w-full max-w-lg overflow-hidden rounded-2xl border border-cyan-500/40 bg-zinc-950 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b border-zinc-800 px-5 py-3.5">
          <div className="flex items-center gap-2.5 min-w-0">
            <Keyboard className="h-4 w-4 shrink-0 text-cyan-400" />
            <div className="min-w-0">
              <h2 className="text-sm font-semibold text-zinc-100">
                Global Auto-Type Picker
              </h2>
              <p className="truncate text-[11px] text-zinc-400">
                Target window:{" "}
                <span className="font-mono text-cyan-300">
                  {target?.title || "No external window captured"}
                </span>
              </p>
            </div>
          </div>
          <button
            type="button"
            disabled={busy || suspended}
            onClick={handleCancel}
            className="text-zinc-500 hover:text-zinc-200 disabled:opacity-40 cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="border-b border-zinc-800/80 px-4 py-2.5">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter logins… (↑/↓ to select, Enter to Auto-Type)"
              autoFocus={!suspended}
              disabled={busy || suspended}
              className="w-full rounded-lg border border-zinc-800 bg-zinc-900 py-1.5 pl-8 pr-3 text-xs text-zinc-100 placeholder:text-zinc-500 focus:border-cyan-500 focus:outline-none disabled:opacity-50"
            />
          </div>
        </div>

        <div className="max-h-80 overflow-y-auto p-2 space-y-1">
          {filtered.length === 0 ? (
            <div className="py-10 text-center text-xs text-zinc-500">
              No Login items available to Auto-Type
            </div>
          ) : (
            filtered.map((cand, idx) => {
              const isMatched = cand.match_score > 0;
              const isSelected = idx === activeIdx;
              return (
                <button
                  key={cand.id}
                  type="button"
                  disabled={busy || suspended}
                  onMouseEnter={() => setActiveIdx(idx)}
                  onClick={() => void triggerType(cand)}
                  className={`flex w-full items-center justify-between gap-3 rounded-xl px-3 py-2.5 text-left transition-colors cursor-pointer ${
                    isSelected
                      ? "bg-cyan-500/15 border border-cyan-500/40"
                      : "border border-transparent hover:bg-zinc-900"
                  }`}
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-zinc-800 bg-zinc-900">
                      <KeyRound className="h-4 w-4 text-cyan-400" />
                    </div>
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5">
                        <span className="truncate text-xs font-semibold text-zinc-100">
                          {cand.title}
                        </span>
                        {isMatched && cand.match_reason && (
                          <span className="inline-flex items-center gap-0.5 rounded bg-emerald-500/15 border border-emerald-500/30 px-1.5 py-0.5 text-[10px] font-medium text-emerald-300">
                            <Sparkles className="h-2.5 w-2.5" />
                            {cand.match_reason}
                          </span>
                        )}
                        {cand.reprompt && (
                          <Lock
                            className="h-3 w-3 shrink-0 text-amber-400"
                            aria-label="Master Password Re-prompt"
                          />
                        )}
                        {cand.has_totp && (
                          <ShieldCheck
                            className="h-3 w-3 shrink-0 text-cyan-400"
                            aria-label="TOTP Enabled"
                          />
                        )}
                        {cand.obfuscate && (
                          <span className="rounded bg-indigo-500/15 border border-indigo-500/30 px-1.5 py-0.5 text-[9px] font-medium text-indigo-300">
                            2-Ch
                          </span>
                        )}
                      </div>
                      <div className="truncate font-mono text-[11px] text-zinc-500">
                        {cand.username || cand.primary_url || "No username"}
                      </div>
                    </div>
                  </div>
                  <span className="shrink-0 rounded-md bg-zinc-800 px-2 py-1 font-mono text-[10px] text-zinc-300">
                    Type ↵
                  </span>
                </button>
              );
            })
          )}
        </div>

        <div className="flex items-center justify-between border-t border-zinc-800 bg-zinc-950/90 px-4 py-2 text-[11px] text-zinc-500">
          <span>IronVault restores focus to the target window before typing</span>
          <span className="font-mono">Esc to cancel</span>
        </div>
      </div>
    </div>
  );
}
