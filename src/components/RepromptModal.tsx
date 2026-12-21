import { useEffect, useRef, useState, type FormEvent } from "react";
import { Eye, EyeOff, Lock, ShieldAlert, X } from "lucide-react";
import { api } from "../api";

interface RepromptModalProps {
  itemId: string;
  itemTitle: string;
  actionLabel: string;
  onSuccess: (grantSecs: number) => void | Promise<void>;
  onCancel: () => void;
}

export function RepromptModal({
  itemId,
  itemTitle,
  actionLabel,
  onSuccess,
  onCancel,
}: RepromptModalProps) {
  const [password, setPassword] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const mountedRef = useRef(true);
  const busyRef = useRef(false);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        if (!busyRef.current) {
          onCancel();
        }
      }
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, [onCancel]);

  const safeCancel = () => {
    if (busyRef.current) return;
    onCancel();
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!password || busyRef.current) return;
    setError(null);
    const pw = password;
    // Immediately scrub password from React state before invoking Rust
    setPassword("");
    busyRef.current = true;
    setBusy(true);
    try {
      const secs = await api.verifyItemReprompt(itemId, pw);
      if (!mountedRef.current) return;
      await onSuccess(secs);
    } catch (err) {
      if (mountedRef.current) {
        setError(String(err));
      }
    } finally {
      busyRef.current = false;
      if (mountedRef.current) {
        setBusy(false);
      }
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4"
      onClick={safeCancel}
    >
      <div
        className="w-full max-w-md rounded-2xl border border-amber-500/40 bg-zinc-950 p-6 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-amber-500/30 bg-amber-500/10">
              <Lock className="h-5 w-5 text-amber-400" />
            </div>
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">
                Master Password Re-prompt
              </h2>
              <p className="text-xs text-zinc-400 mt-0.5">
                Protected item: <span className="text-zinc-200 font-medium">{itemTitle}</span>
              </p>
            </div>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={safeCancel}
            className="text-zinc-500 hover:text-zinc-200 disabled:opacity-40 cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <p className="mt-3 text-xs text-zinc-400 leading-relaxed">
          Re-enter your Master Password to <span className="text-zinc-200">{actionLabel}</span>.
          Access will be granted in Rust for 15 seconds.
        </p>

        <form onSubmit={handleSubmit} className="mt-4 space-y-3">
          <div className="relative">
            <input
              type={showPw ? "text" : "password"}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Master Password"
              autoFocus
              disabled={busy}
              className="w-full rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2.5 pr-10 font-mono text-sm text-zinc-100 placeholder:text-zinc-500 focus:border-amber-500 focus:outline-none disabled:opacity-50"
            />
            <button
              type="button"
              disabled={busy}
              onClick={() => setShowPw((v) => !v)}
              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-zinc-500 hover:text-zinc-200 disabled:opacity-40 cursor-pointer"
              tabIndex={-1}
            >
              {showPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
            </button>
          </div>

          {error && (
            <div className="flex items-start gap-2 rounded-lg border border-red-900/70 bg-red-950/50 px-3 py-2 text-xs text-red-300">
              <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          <div className="flex items-center justify-end gap-2 pt-1">
            <button
              type="button"
              disabled={busy}
              onClick={safeCancel}
              className="rounded-lg border border-zinc-700 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-300 hover:bg-zinc-800 disabled:opacity-40 cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={busy || !password}
              className="rounded-lg bg-amber-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-amber-400 disabled:opacity-50 cursor-pointer"
            >
              {busy ? "Verifying…" : "Verify & Continue"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
