import { useEffect, useState } from "react";
import { Copy, ShieldCheck } from "lucide-react";
import { api } from "../api";
import type { TotpCodeInfo } from "../types";

interface TotpRingProps {
  secretOrUri: string;
  onCopy: (code: string) => void;
}

export function TotpRing({ secretOrUri, onCopy }: TotpRingProps) {
  const [info, setInfo] = useState<TotpCodeInfo | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let mounted = true;
    let inFlight = false;
    let timerId: number | null = null;
    setInfo(null);
    setError(null);

    const refresh = async () => {
      if (inFlight) return;
      inFlight = true;
      try {
        const res = await api.getItemTotp(secretOrUri);
        if (mounted) {
          setInfo(res);
          setError(null);
        }
      } catch (err) {
        if (mounted) {
          setInfo(null);
          setError(String(err));
        }
      } finally {
        inFlight = false;
      }
    };

    const tick = () => {
      if (!mounted) return;
      void refresh();
      const delay = Math.max(150, 1000 - (Date.now() % 1000) + 15);
      timerId = window.setTimeout(tick, delay);
    };

    tick();
    return () => {
      mounted = false;
      if (timerId !== null) window.clearTimeout(timerId);
    };
  }, [secretOrUri]);

  if (error) {
    return (
      <div className="rounded-lg border border-red-900/60 bg-red-950/30 px-3 py-2 text-xs text-red-300">
        Invalid TOTP secret or URI
      </div>
    );
  }

  if (!info) {
    return null;
  }

  const radius = 14;
  const circumference = 2 * Math.PI * radius;
  const progress = Math.max(0, Math.min(1, info.remaining_secs / Math.max(info.period, 1)));
  const dashOffset = circumference * (1 - progress);
  const isExpiring = info.remaining_secs <= 5;
  const formatted =
    info.code.length === 8
      ? `${info.code.slice(0, 4)} ${info.code.slice(4)}`
      : info.code.length === 6
        ? `${info.code.slice(0, 3)} ${info.code.slice(3)}`
        : info.code;

  return (
    <div className="flex items-center justify-between rounded-lg border border-zinc-800 bg-zinc-900/80 px-3.5 py-2.5">
      <div className="flex items-center gap-3">
        <div className="relative flex h-9 w-9 items-center justify-center">
          <svg className="h-9 w-9 -rotate-90" viewBox="0 0 36 36">
            <circle
              cx="18"
              cy="18"
              r={radius}
              fill="none"
              stroke="#27272a"
              strokeWidth="3"
            />
            <circle
              cx="18"
              cy="18"
              r={radius}
              fill="none"
              stroke={isExpiring ? "#f59e0b" : "#22d3ee"}
              strokeWidth="3"
              strokeLinecap="round"
              strokeDasharray={circumference}
              strokeDashoffset={dashOffset}
              style={{ transition: "stroke-dashoffset 0.35s linear" }}
            />
          </svg>
          <span
            className={`absolute font-mono text-[10px] font-semibold ${
              isExpiring ? "text-amber-400" : "text-zinc-300"
            }`}
          >
            {info.remaining_secs}
          </span>
        </div>
        <div>
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-zinc-400">
            <ShieldCheck className="h-3.5 w-3.5 text-cyan-400" />
            <span>Authenticator Code (2FA)</span>
          </div>
          <div
            className={`font-mono text-lg font-semibold tracking-wider ${
              isExpiring ? "text-amber-300" : "text-cyan-300"
            }`}
          >
            {formatted}
          </div>
        </div>
      </div>

      <button
        type="button"
        onClick={() => onCopy(info.code)}
        className="flex items-center gap-1.5 rounded-md border border-zinc-700 bg-zinc-800 px-2.5 py-1.5 text-xs font-medium text-zinc-200 hover:border-cyan-500/50 hover:bg-zinc-700 transition-colors cursor-pointer"
        title="Copy TOTP code (excluded from Win+V history)"
      >
        <Copy className="h-3.5 w-3.5" />
        Copy
      </button>
    </div>
  );
}
