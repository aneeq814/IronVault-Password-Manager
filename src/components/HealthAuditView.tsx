import { useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Clock,
  CopyCheck,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
} from "lucide-react";
import { api } from "../api";
import type { AuditItemRef, VaultHealthReport } from "../types";

interface HealthAuditViewProps {
  onSelectItem: (itemId: string) => void;
}

export function HealthAuditView({ onSelectItem }: HealthAuditViewProps) {
  const [report, setReport] = useState<VaultHealthReport | null>(null);
  const [tab, setTab] = useState<"weak" | "reused" | "old" | "no2fa">("weak");
  const [loading, setLoading] = useState(false);

  const load = async () => {
    setLoading(true);
    try {
      setReport(await api.runHealthAudit());
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  if (!report) {
    return (
      <div className="flex h-full items-center justify-center text-xs text-zinc-400">
        Running 100% offline Vault Health Audit…
      </div>
    );
  }

  const reusedCount = report.reused_groups.reduce((a, g) => a + g.count, 0);
  const scoreColor =
    report.health_score >= 85
      ? "text-emerald-400"
      : report.health_score >= 60
        ? "text-amber-400"
        : "text-red-400";

  return (
    <div className="h-full overflow-y-auto bg-zinc-950 p-7">
      <div className="mx-auto max-w-4xl space-y-6">
        <div className="flex items-center justify-between">
          <div>
            <h1 className="text-xl font-semibold text-zinc-100 flex items-center gap-2.5">
              <Activity className="h-5 w-5 text-cyan-400" />
              Offline Vault Health Audit
            </h1>
            <p className="text-xs text-zinc-400 mt-1">
              Computed 100% locally in Rust memory — zero network breach APIs, zero telemetry.
            </p>
          </div>
          <button
            type="button"
            disabled={loading}
            onClick={() => void load()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-800 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-700 cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Re-scan
          </button>
        </div>

        {/* Summary Score & 4 KPI Cards */}
        <div className="grid grid-cols-5 gap-3">
          <div className="rounded-2xl border border-zinc-800 bg-zinc-900/70 p-4 flex flex-col justify-between">
            <span className="text-[11px] font-medium text-zinc-400">Health Score</span>
            <div className={`text-3xl font-bold font-mono mt-2 ${scoreColor}`}>
              {report.health_score}
              <span className="text-sm text-zinc-500">/100</span>
            </div>
            <span className="text-[11px] text-zinc-500 mt-1">
              {report.total_logins} login(s) audited
            </span>
          </div>

          <MetricCard
            active={tab === "weak"}
            onClick={() => setTab("weak")}
            icon={<ShieldAlert className="h-4 w-4 text-red-400" />}
            label="Weak Passwords"
            count={report.weak_passwords.length}
            tone="red"
          />
          <MetricCard
            active={tab === "reused"}
            onClick={() => setTab("reused")}
            icon={<CopyCheck className="h-4 w-4 text-amber-400" />}
            label="Reused Passwords"
            count={reusedCount}
            tone="amber"
          />
          <MetricCard
            active={tab === "old"}
            onClick={() => setTab("old")}
            icon={<Clock className="h-4 w-4 text-orange-400" />}
            label="Old (> 365 Days)"
            count={report.old_passwords.length}
            tone="orange"
          />
          <MetricCard
            active={tab === "no2fa"}
            onClick={() => setTab("no2fa")}
            icon={<Smartphone className="h-4 w-4 text-cyan-400" />}
            label="Missing 2FA"
            count={report.missing_2fa.length}
            tone="cyan"
          />
        </div>

        {/* Findings List */}
        <div className="rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5">
          {tab === "weak" && (
            <AuditItemList
              emptyText="No weak passwords detected! Every login meets strong entropy thresholds."
              items={report.weak_passwords}
              onSelectItem={onSelectItem}
            />
          )}

          {tab === "old" && (
            <AuditItemList
              emptyText="No passwords older than 365 days."
              items={report.old_passwords}
              onSelectItem={onSelectItem}
            />
          )}

          {tab === "no2fa" && (
            <AuditItemList
              emptyText="All stored logins have a built-in TOTP secret configured!"
              items={report.missing_2fa}
              onSelectItem={onSelectItem}
            />
          )}

          {tab === "reused" &&
            (report.reused_groups.length === 0 ? (
              <EmptyAuditState text="No reused passwords found across your logins!" />
            ) : (
              <div className="space-y-4">
                {report.reused_groups.map((grp, idx) => (
                  <div
                    key={idx}
                    className="rounded-xl border border-amber-500/25 bg-amber-500/5 p-3.5"
                  >
                    <div className="flex items-center gap-2 text-xs font-semibold text-amber-300 mb-2">
                      <AlertTriangle className="h-3.5 w-3.5" />
                      Duplicate Group #{idx + 1} — shared by {grp.count} logins
                    </div>
                    <div className="space-y-1.5">
                      {grp.items.map((it) => (
                        <button
                          key={it.id}
                          type="button"
                          onClick={() => onSelectItem(it.id)}
                          className="flex w-full items-center justify-between rounded-lg border border-zinc-800 bg-zinc-950/70 px-3 py-2 text-left hover:border-cyan-500/40 cursor-pointer"
                        >
                          <div>
                            <div className="text-xs font-medium text-zinc-100">{it.title}</div>
                            <div className="font-mono text-[11px] text-zinc-400">{it.username}</div>
                          </div>
                          <span className="text-[11px] text-cyan-400">Inspect →</span>
                        </button>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            ))}
        </div>
      </div>
    </div>
  );
}

function MetricCard({
  active,
  onClick,
  icon,
  label,
  count,
  tone,
}: {
  active: boolean;
  onClick: () => void;
  icon: React.ReactNode;
  label: string;
  count: number;
  tone: "red" | "amber" | "orange" | "cyan";
}) {
  const ring = active ? "border-cyan-500 bg-zinc-900" : "border-zinc-800 bg-zinc-900/50 hover:border-zinc-700";
  const countColor =
    count === 0
      ? "text-emerald-400"
      : tone === "red"
        ? "text-red-400"
        : tone === "amber"
          ? "text-amber-400"
          : tone === "orange"
            ? "text-orange-400"
            : "text-cyan-400";
  return (
    <button
      type="button"
      onClick={onClick}
      className={`rounded-2xl border p-4 text-left transition-colors cursor-pointer ${ring}`}
    >
      <div className="flex items-center justify-between">
        {icon}
        <span className={`font-mono text-2xl font-bold ${countColor}`}>{count}</span>
      </div>
      <div className="mt-3 text-xs font-medium text-zinc-300">{label}</div>
    </button>
  );
}

function AuditItemList({
  items,
  emptyText,
  onSelectItem,
}: {
  items: AuditItemRef[];
  emptyText: string;
  onSelectItem: (id: string) => void;
}) {
  if (items.length === 0) {
    return <EmptyAuditState text={emptyText} />;
  }
  return (
    <div className="space-y-2">
      {items.map((it) => (
        <button
          key={it.id}
          type="button"
          onClick={() => onSelectItem(it.id)}
          className="flex w-full items-center justify-between rounded-xl border border-zinc-800 bg-zinc-950/70 px-4 py-3 text-left hover:border-cyan-500/40 transition-colors cursor-pointer"
        >
          <div>
            <div className="text-sm font-medium text-zinc-100">{it.title}</div>
            <div className="font-mono text-xs text-zinc-400">{it.username || "—"}</div>
          </div>
          <div className="flex items-center gap-3">
            <span className="rounded-md border border-zinc-800 bg-zinc-900 px-2.5 py-1 font-mono text-[11px] text-amber-300">
              {it.detail}
            </span>
            <span className="text-xs text-cyan-400">Open →</span>
          </div>
        </button>
      ))}
    </div>
  );
}

function EmptyAuditState({ text }: { text: string }) {
  return (
    <div className="flex flex-col items-center justify-center py-10 text-center">
      <ShieldCheck className="h-9 w-9 text-emerald-400 mb-2" />
      <p className="text-sm font-medium text-zinc-200">{text}</p>
    </div>
  );
}
