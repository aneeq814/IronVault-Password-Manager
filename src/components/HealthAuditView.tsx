import { useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  CopyCheck,
  CreditCard,
  Database,
  Globe,
  History,
  Layers,
  Loader2,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Trash2,
  XCircle,
} from "lucide-react";
import { api } from "../api";
import type {
  AccessLogEntry,
  AuditItemRef,
  OfflineHibpReport,
  VaultHealthReport,
} from "../types";

interface HealthAuditViewProps {
  onSelectItem: (itemId: string) => void;
  onRequestReprompt: (
    itemId: string,
    title: string,
    actionLabel: string,
    onCleared: () => Promise<void> | void,
  ) => void;
  onRefreshAll: () => Promise<void>;
  onToast: (msg: string, tone?: "info" | "error") => void;
}

export function HealthAuditView({
  onSelectItem,
  onRequestReprompt,
  onRefreshAll,
  onToast,
}: HealthAuditViewProps) {
  const [report, setReport] = useState<VaultHealthReport | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [accessLog, setAccessLog] = useState<AccessLogEntry[]>([]);
  const [hibpReport, setHibpReport] = useState<OfflineHibpReport | null>(null);
  const [hibpBusy, setHibpBusy] = useState(false);
  const [tab, setTab] = useState<
    "weak" | "reused" | "old" | "no2fa" | "http" | "cards" | "duplicates"
  >("weak");
  const [loading, setLoading] = useState(false);
  const [actionBusyId, setActionBusyId] = useState<string | null>(null);
  const [selectedKeepByGroup, setSelectedKeepByGroup] = useState<Record<string, string>>({});

  const load = async (clearHibp = false) => {
    setLoading(true);
    setLoadError(null);
    if (clearHibp) {
      setHibpReport(null);
    }
    try {
      const [rep, logs] = await Promise.all([
        api.runHealthAudit(),
        api.getAccessLog(),
      ]);
      setReport(rep);
      setAccessLog(logs);
    } catch (e) {
      const msg = String(e);
      setLoadError(msg);
      onToast(msg, "error");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const handleRunOfflineHibp = async () => {
    if (hibpBusy) return;
    setHibpBusy(true);
    try {
      const picked = await api.pickOpenFile(
        "Select Offline HIBP SHA-1 Password Hash File (SHA1:COUNT)",
        "HIBP Hash List",
        ["txt", "csv"],
      );
      if (!picked) return;
      const res = await api.checkOfflineHibp(picked);
      setHibpReport(res);
      if (res.breached_items.length === 0) {
        onToast(`Offline HIBP scan clean across ${res.checked_logins} login(s)`);
      } else {
        onToast(
          `Found ${res.breached_items.length} breached password(s) in offline HIBP list`,
          "error",
        );
      }
    } catch (e) {
      onToast(String(e), "error");
    } finally {
      setHibpBusy(false);
    }
  };

  const handleClearLog = async () => {
    try {
      await api.clearAccessLog();
      setAccessLog([]);
      onToast("Encrypted access log cleared");
    } catch (e) {
      onToast(String(e), "error");
    }
  };

  const handleUpgradeHttps = async (itemId: string, title: string) => {
    if (actionBusyId !== null) return;
    const execute = async () => {
      setActionBusyId(itemId);
      try {
        const updated = await api.upgradeLoginUrlsToHttps(itemId);
        await Promise.all([onRefreshAll(), load()]);
        onToast(`Upgraded external http:// URL(s) on "${updated.title || title}" to https://`);
      } catch (e) {
        const msg = String(e);
        if (msg.toLowerCase().includes("re-verification")) {
          onRequestReprompt(itemId, title, "upgrade login URLs to HTTPS", execute);
        } else {
          onToast(msg, "error");
        }
      } finally {
        setActionBusyId(null);
      }
    };
    await execute();
  };

  const handleMergeDuplicates = async (
    keepId: string,
    keepTitle: string,
    duplicateIds: string[],
    host: string,
    username: string,
    groupItems: AuditItemRef[],
  ) => {
    if (actionBusyId !== null) return;
    const busyKey = `${host}|${username}`;
    const execute = async () => {
      setActionBusyId(busyKey);
      try {
        const merged = await api.mergeDuplicateLogins(keepId, duplicateIds);
        setHibpReport(null);
        await Promise.all([onRefreshAll(), load()]);
        onToast(
          `Merged ${duplicateIds.length} duplicate(s) into "${merged.title}" — old copies safely moved to Trash`,
        );
      } catch (e) {
        const msg = String(e);
        if (msg.toLowerCase().includes("re-verification")) {
          // Identify which item in the group requires reprompt (fallback to keepId)
          const matchTitle = groupItems.find((it) => msg.includes(it.title));
          const targetId = matchTitle?.id ?? keepId;
          const targetTitle = matchTitle?.title ?? keepTitle;
          onRequestReprompt(
            targetId,
            targetTitle,
            `merge duplicate logins for ${host}`,
            execute,
          );
        } else {
          onToast(msg, "error");
        }
      } finally {
        setActionBusyId(null);
      }
    };
    await execute();
  };

  if (!report) {
    return (
      <div className="flex h-full flex-col items-center justify-center gap-3 text-xs text-zinc-400">
        {loadError ? (
          <>
            <ShieldAlert className="h-8 w-8 text-red-400" />
            <p className="text-red-300 max-w-md text-center">{loadError}</p>
            <button
              type="button"
              onClick={() => void load()}
              className="rounded-lg bg-cyan-500 px-3.5 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 cursor-pointer"
            >
              Retry Audit
            </button>
          </>
        ) : (
          <span>Running 100% offline Vault Health Audit…</span>
        )}
      </div>
    );
  }

  const reusedCount = report.reused_groups.reduce((a, g) => a + g.count, 0);
  const unsecuredWebsites = report.unsecured_websites ?? [];
  const expiringCards = report.expiring_cards ?? [];
  const duplicateGroups = report.duplicate_groups ?? [];
  const duplicateCount = duplicateGroups.reduce((a, g) => a + g.count, 0);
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
            onClick={() => void load(true)}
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

        {/* Expanded Offline Audit KPI Cards (HTTP, Expiring Cards, Duplicate Finder) */}
        <div className="grid grid-cols-3 gap-3">
          <MetricCard
            active={tab === "http"}
            onClick={() => setTab("http")}
            icon={<Globe className="h-4 w-4 text-rose-400" />}
            label="Unsecured Websites (http://)"
            count={unsecuredWebsites.length}
            tone="red"
          />
          <MetricCard
            active={tab === "cards"}
            onClick={() => setTab("cards")}
            icon={<CreditCard className="h-4 w-4 text-amber-400" />}
            label="Expiring / Expired Cards"
            count={expiringCards.length}
            tone="amber"
          />
          <MetricCard
            active={tab === "duplicates"}
            onClick={() => setTab("duplicates")}
            icon={<Layers className="h-4 w-4 text-indigo-400" />}
            label="In-Vault Duplicate Accounts"
            count={duplicateCount}
            tone="indigo"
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

          {tab === "http" &&
            (unsecuredWebsites.length === 0 ? (
              <EmptyAuditState text="All external login URLs use encrypted HTTPS! (Localhost dev URLs are safely ignored.)" />
            ) : (
              <div className="space-y-2.5">
                {unsecuredWebsites.map((it) => {
                  const isBusy = actionBusyId === it.id;
                  return (
                    <div
                      key={it.id}
                      className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-500/25 bg-rose-500/5 px-4 py-3"
                    >
                      <div className="min-w-0">
                        <div className="text-sm font-medium text-zinc-100">{it.title}</div>
                        <div className="font-mono text-xs text-zinc-400">
                          {it.username || "—"}
                        </div>
                        <div className="mt-1 font-mono text-[11px] text-rose-300 break-all">
                          {it.detail}
                        </div>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          type="button"
                          disabled={actionBusyId !== null}
                          onClick={() => void handleUpgradeHttps(it.id, it.title)}
                          className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500/15 border border-emerald-500/40 px-3 py-1.5 text-xs font-semibold text-emerald-300 hover:bg-emerald-500/25 disabled:opacity-50 cursor-pointer"
                        >
                          {isBusy ? (
                            <Loader2 className="h-3.5 w-3.5 animate-spin" />
                          ) : (
                            <ShieldCheck className="h-3.5 w-3.5" />
                          )}
                          Upgrade to HTTPS
                        </button>
                        <button
                          type="button"
                          onClick={() => onSelectItem(it.id)}
                          className="rounded-lg border border-zinc-700 bg-zinc-900 px-2.5 py-1.5 text-xs text-cyan-400 hover:border-cyan-500/40 cursor-pointer"
                        >
                          Open →
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            ))}

          {tab === "cards" &&
            (expiringCards.length === 0 ? (
              <EmptyAuditState text="No expired or soon-expiring payment cards (within 60 days)." />
            ) : (
              <div className="space-y-2">
                {expiringCards.map((it) => {
                  const isExpired = it.detail.toLowerCase().startsWith("expired");
                  return (
                    <button
                      key={it.id}
                      type="button"
                      onClick={() => onSelectItem(it.id)}
                      className={`flex w-full items-center justify-between rounded-xl border px-4 py-3 text-left transition-colors cursor-pointer ${
                        isExpired
                          ? "border-red-500/35 bg-red-500/10 hover:border-red-400/60"
                          : "border-amber-500/30 bg-amber-500/5 hover:border-amber-400/60"
                      }`}
                    >
                      <div>
                        <div className="text-sm font-medium text-zinc-100">{it.title}</div>
                        <div className="font-mono text-xs text-zinc-400">
                          {it.username || "Payment Card"}
                        </div>
                      </div>
                      <div className="flex items-center gap-3">
                        <span
                          className={`rounded-md border px-2.5 py-1 font-mono text-[11px] font-medium ${
                            isExpired
                              ? "border-red-500/40 bg-red-950/60 text-red-300"
                              : "border-amber-500/40 bg-amber-950/50 text-amber-300"
                          }`}
                        >
                          {it.detail}
                        </span>
                        <span className="text-xs text-cyan-400">Open →</span>
                      </div>
                    </button>
                  );
                })}
              </div>
            ))}

          {tab === "duplicates" &&
            (duplicateGroups.length === 0 ? (
              <EmptyAuditState text="No duplicate login accounts (same host + username) found in your vault!" />
            ) : (
              <div className="space-y-4">
                {duplicateGroups.map((grp, idx) => {
                  const busyKey = `${grp.host}|${grp.username}`;
                  const isBusy = actionBusyId === busyKey;
                  const chosenKeepId =
                    selectedKeepByGroup[busyKey] &&
                    grp.items.some((i) => i.id === selectedKeepByGroup[busyKey])
                      ? selectedKeepByGroup[busyKey]
                      : grp.items[0]?.id;
                  const keep = grp.items.find((i) => i.id === chosenKeepId) ?? grp.items[0];
                  const dupIds = grp.items.filter((i) => i.id !== keep?.id).map((i) => i.id);
                  return (
                    <div
                      key={`${grp.host}-${grp.username}-${idx}`}
                      className="rounded-xl border border-indigo-500/30 bg-indigo-500/5 p-4 space-y-3"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-3">
                        <div>
                          <div className="flex items-center gap-2 text-xs font-semibold text-indigo-300">
                            <Layers className="h-3.5 w-3.5" />
                            <span>{grp.host}</span>
                            <span className="text-zinc-500">•</span>
                            <span className="font-mono text-zinc-200">
                              {grp.username || "(no username)"}
                            </span>
                            <span className="rounded-full bg-indigo-500/20 px-2 py-0.5 text-[10px] text-indigo-200">
                              {grp.count} entries
                            </span>
                          </div>
                          <p className="mt-1 text-[11px] text-zinc-400">
                            Select which entry to keep as Primary — missing URLs, 2FA TOTP, notes, custom fields, attachments, tags, and password history are merged in, and duplicates safely move to Trash.
                          </p>
                        </div>
                        {keep && dupIds.length > 0 && (
                          <button
                            type="button"
                            disabled={actionBusyId !== null}
                            onClick={() =>
                              void handleMergeDuplicates(
                                keep.id,
                                keep.title,
                                dupIds,
                                grp.host,
                                grp.username,
                                grp.items,
                              )
                            }
                            className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-500 px-3 py-1.5 text-xs font-semibold text-white hover:bg-indigo-400 disabled:opacity-50 cursor-pointer shrink-0"
                          >
                            {isBusy ? (
                              <Loader2 className="h-3.5 w-3.5 animate-spin" />
                            ) : (
                              <Layers className="h-3.5 w-3.5" />
                            )}
                            Keep Selected &amp; Merge Duplicates
                          </button>
                        )}
                      </div>

                      <div className="space-y-1.5">
                        {grp.items.map((it) => {
                          const isPrimary = it.id === keep?.id;
                          return (
                            <div
                              key={it.id}
                              className="flex w-full items-center justify-between rounded-lg border border-zinc-800 bg-zinc-950/75 px-3 py-2 text-left hover:border-cyan-500/40"
                            >
                              <label className="flex items-center gap-2.5 min-w-0 flex-1 cursor-pointer">
                                <input
                                  type="radio"
                                  name={`dup-keep-${busyKey}`}
                                  checked={isPrimary}
                                  disabled={actionBusyId !== null}
                                  onChange={() =>
                                    setSelectedKeepByGroup((prev) => ({
                                      ...prev,
                                      [busyKey]: it.id,
                                    }))
                                  }
                                  className="accent-emerald-500 cursor-pointer shrink-0"
                                />
                                <span
                                  className={`shrink-0 rounded px-1.5 py-0.5 text-[10px] font-semibold ${
                                    isPrimary
                                      ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30"
                                      : "bg-zinc-800 text-zinc-400 border border-zinc-700"
                                  }`}
                                >
                                  {isPrimary ? "Primary (Keep)" : "Duplicate → Trash"}
                                </span>
                                <div className="min-w-0">
                                  <div className="text-xs font-medium text-zinc-100 truncate">
                                    {it.title}
                                  </div>
                                  <div className="font-mono text-[11px] text-zinc-400 truncate">
                                    {it.detail}
                                  </div>
                                </div>
                              </label>
                              <button
                                type="button"
                                onClick={() => onSelectItem(it.id)}
                                className="text-[11px] text-cyan-400 hover:underline shrink-0 ml-2 cursor-pointer"
                              >
                                Inspect →
                              </button>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  );
                })}
              </div>
            ))}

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

        {/* Offline HIBP SHA-1 Breach Check */}
        <div className="rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100 flex items-center gap-2">
                <Database className="h-4 w-4 text-cyan-400" />
                Offline HIBP Breach Check (SHA-1 Hash File)
              </h2>
              <p className="text-xs text-zinc-400 mt-0.5">
                Binary-searches a local downloaded Have I Been Pwned SHA-1 file (<code className="font-mono text-zinc-300">SHA1:COUNT</code>) completely offline in Rust with O(log N) speed and zero network calls.
              </p>
            </div>
            <button
              type="button"
              disabled={hibpBusy}
              onClick={() => void handleRunOfflineHibp()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
            >
              {hibpBusy ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Database className="h-3.5 w-3.5" />
              )}
              {hibpBusy ? "Scanning Offline File…" : "Select Local HIBP File…"}
            </button>
          </div>

          {hibpReport && (
            <div className="space-y-3 border-t border-zinc-800/80 pt-3">
              <div className="flex items-center justify-between text-xs text-zinc-400">
                <span>
                  Checked <strong className="text-zinc-200">{hibpReport.checked_logins}</strong> login(s) (
                  {hibpReport.unique_passwords_checked} unique passwords)
                </span>
                <span
                  className={`font-semibold ${
                    hibpReport.breached_items.length === 0 ? "text-emerald-400" : "text-red-400"
                  }`}
                >
                  {hibpReport.breached_items.length === 0
                    ? "0 Breached Passwords Found"
                    : `${hibpReport.breached_items.length} Exposed Password(s)`}
                </span>
              </div>

              {hibpReport.breached_items.length > 0 && (
                <div className="space-y-2">
                  {hibpReport.breached_items.map((m) => (
                    <button
                      key={m.item_id}
                      type="button"
                      onClick={() => onSelectItem(m.item_id)}
                      className="flex w-full items-center justify-between rounded-xl border border-red-900/70 bg-red-950/30 px-4 py-2.5 text-left hover:border-red-500/50 cursor-pointer"
                    >
                      <div>
                        <div className="text-xs font-semibold text-red-200">{m.title}</div>
                        <div className="font-mono text-[11px] text-zinc-400">{m.username || "—"}</div>
                      </div>
                      <span className="rounded-md bg-red-500/15 border border-red-500/30 px-2.5 py-1 font-mono text-[11px] text-red-300">
                        Seen {m.breach_count.toLocaleString()}× in breaches
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        {/* Encrypted Local Access & Security Log */}
        <div className="rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5 space-y-4">
          <div className="flex items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100 flex items-center gap-2">
                <History className="h-4 w-4 text-cyan-400" />
                Encrypted Local Security & Access Log ({accessLog.length})
              </h2>
              <p className="text-xs text-zinc-400 mt-0.5">
                Stored encrypted inside <code className="font-mono text-zinc-300">personal.vault</code> (last 200 events: unlocks, failed attempts, re-prompts, backups, password rotations).
              </p>
            </div>
            {accessLog.length > 0 && (
              <button
                type="button"
                onClick={() => void handleClearLog()}
                className="inline-flex items-center gap-1 rounded-lg border border-zinc-700 bg-zinc-900 px-2.5 py-1.5 text-xs text-zinc-400 hover:border-red-900 hover:text-red-300 cursor-pointer"
              >
                <Trash2 className="h-3.5 w-3.5" /> Clear Log
              </button>
            )}
          </div>

          {accessLog.length === 0 ? (
            <p className="text-xs text-zinc-500 py-4 text-center">
              No security events logged yet.
            </p>
          ) : (
            <div className="max-h-64 overflow-y-auto space-y-1.5 pr-1">
              {accessLog.map((entry, idx) => (
                <div
                  key={`${entry.timestamp}-${idx}`}
                  className="flex items-center justify-between gap-3 rounded-lg border border-zinc-800/80 bg-zinc-950/70 px-3 py-2 text-xs"
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    {entry.success ? (
                      <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                    ) : (
                      <XCircle className="h-3.5 w-3.5 shrink-0 text-red-400" />
                    )}
                    <div className="min-w-0">
                      <span className="font-medium text-zinc-200">{entry.detail}</span>
                      <span className="ml-2 rounded bg-zinc-800/80 px-1.5 py-0.5 font-mono text-[10px] text-zinc-400">
                        {entry.event}
                      </span>
                    </div>
                  </div>
                  <span className="shrink-0 font-mono text-[10px] text-zinc-500">
                    {new Date(entry.timestamp).toLocaleString()}
                  </span>
                </div>
              ))}
            </div>
          )}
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
  tone: "red" | "amber" | "orange" | "cyan" | "indigo";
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
            : tone === "indigo"
              ? "text-indigo-400"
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
