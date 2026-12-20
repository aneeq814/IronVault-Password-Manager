import { useState, type FormEvent } from "react";
import {
  CheckCircle2,
  Copy,
  Download,
  EyeOff,
  FileKey2,
  HardDrive,
  KeyRound,
  Printer,
  RefreshCw,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Upload,
} from "lucide-react";
import { api } from "../api";
import type {
  TotpSetupInitDto,
  VaultSettings,
  VaultStatusDto,
} from "../types";
import { ColorizedSecret } from "./ColorizedSecret";

interface SettingsViewProps {
  status: VaultStatusDto;
  onRefreshAll: () => Promise<void>;
  onCopy: (secret: string, label: string) => Promise<void>;
  onToast: (msg: string, tone?: "info" | "error") => void;
}

export function SettingsView({
  status,
  onRefreshAll,
  onCopy,
  onToast,
}: SettingsViewProps) {
  const settings: VaultSettings = status.settings ?? {
    idle_timeout_secs: 180,
    clipboard_clear_secs: 20,
    lock_on_minimize_to_tray: false,
    screen_shield_enabled: true,
    global_hotkey: "Ctrl+Alt+Space",
  };

  // Windows Security / Ergonomics local state
  const [idleSecs, setIdleSecs] = useState(settings.idle_timeout_secs);
  const [clipSecs, setClipSecs] = useState(settings.clipboard_clear_secs);
  const [lockOnTray, setLockOnTray] = useState(settings.lock_on_minimize_to_tray);
  const [hotkey, setHotkey] = useState(settings.global_hotkey);
  const [shieldModalOpen, setShieldModalOpen] = useState(false);
  const [shieldReauthPw, setShieldReauthPw] = useState("");
  const [savingSettings, setSavingSettings] = useState(false);

  // Google Authenticator 2FA Setup / Disable / Recovery
  const [totpStep, setTotpStep] = useState<"idle" | "reauth" | "scan" | "disable" | "regen">("idle");
  const [totpReauthPw, setTotpReauthPw] = useState("");
  const [totpInit, setTotpInit] = useState<TotpSetupInitDto | null>(null);
  const [totpVerifyCode, setTotpVerifyCode] = useState("");
  const [totpError, setTotpError] = useState<string | null>(null);
  const [totpBusy, setTotpBusy] = useState(false);
  const [recoveryModalCodes, setRecoveryModalCodes] = useState<string[] | null>(null);
  const [recoveryConfirmed, setRecoveryConfirmed] = useState(false);

  // Master Password & Keyfile Rotation
  const [curMasterPw, setCurMasterPw] = useState("");
  const [newMasterPw, setNewMasterPw] = useState("");
  const [confirmNewMasterPw, setConfirmNewMasterPw] = useState("");
  const [kfMode, setKfMode] = useState<"keep" | "set" | "remove">("keep");
  const [kfPath, setKfPath] = useState("");
  const [mpBusy, setMpBusy] = useState(false);

  // Export Re-Auth Modal
  const [exportModal, setExportModal] = useState<null | "vault" | "json">(null);
  const [exportMasterPw, setExportMasterPw] = useState("");
  const [exportTotpCode, setExportTotpCode] = useState("");
  const [exportFilePw, setExportFilePw] = useState("");
  const [exportBusy, setExportBusy] = useState(false);

  const handleSaveGeneralSettings = async () => {
    setSavingSettings(true);
    try {
      await api.updateSettings(
        {
          idle_timeout_secs: idleSecs,
          clipboard_clear_secs: clipSecs,
          lock_on_minimize_to_tray: lockOnTray,
          screen_shield_enabled: settings.screen_shield_enabled,
          global_hotkey: hotkey.trim() || "Ctrl+Alt+Space",
        },
        null,
      );
      await onRefreshAll();
      onToast("Security & Windows ergonomics settings saved");
    } catch (e) {
      onToast(String(e), "error");
    } finally {
      setSavingSettings(false);
    }
  };

  const handleConfirmToggleScreenShield = async (e: FormEvent) => {
    e.preventDefault();
    const pw = shieldReauthPw;
    setShieldReauthPw("");
    try {
      await api.updateSettings(
        {
          ...settings,
          screen_shield_enabled: !settings.screen_shield_enabled,
        },
        pw,
      );
      setShieldModalOpen(false);
      await onRefreshAll();
      onToast(
        !settings.screen_shield_enabled
          ? "Screen Shield enabled (WDA_EXCLUDEFROMCAPTURE)"
          : "Screen Shield temporarily disabled",
      );
    } catch (err) {
      onToast(String(err), "error");
    }
  };

  // --- Google Authenticator 2FA Handlers ---

  const handleStartTotpEnroll = async (e: FormEvent) => {
    e.preventDefault();
    setTotpError(null);
    const pw = totpReauthPw;
    setTotpReauthPw("");
    setTotpBusy(true);
    try {
      const init = await api.beginTotpSetup(pw);
      setTotpInit(init);
      setTotpStep("scan");
    } catch (err) {
      setTotpError(String(err));
    } finally {
      setTotpBusy(false);
    }
  };

  const handleConfirmTotpEnroll = async (e: FormEvent) => {
    e.preventDefault();
    setTotpError(null);
    setTotpBusy(true);
    const code = totpVerifyCode.trim();
    setTotpVerifyCode("");
    try {
      const res = await api.confirmTotpSetup(code);
      setTotpInit(null);
      setTotpStep("idle");
      setRecoveryConfirmed(false);
      setRecoveryModalCodes(res.recovery_codes);
      await onRefreshAll();
      onToast("Google Authenticator 2FA enabled and bound in vault AAD");
    } catch (err) {
      setTotpError(String(err));
    } finally {
      setTotpBusy(false);
    }
  };

  const handleDisableTotp = async (e: FormEvent) => {
    e.preventDefault();
    setTotpError(null);
    const pw = totpReauthPw;
    const code = totpVerifyCode.trim();
    setTotpReauthPw("");
    setTotpVerifyCode("");
    setTotpBusy(true);
    try {
      await api.disableTotp(pw, code);
      setTotpStep("idle");
      await onRefreshAll();
      onToast("Google Authenticator 2FA disabled");
    } catch (err) {
      setTotpError(String(err));
    } finally {
      setTotpBusy(false);
    }
  };

  const handleRegenRecovery = async (e: FormEvent) => {
    e.preventDefault();
    setTotpError(null);
    const pw = totpReauthPw;
    setTotpReauthPw("");
    setTotpBusy(true);
    try {
      const codes = await api.regenerateRecoveryCodes(pw);
      setTotpStep("idle");
      setRecoveryConfirmed(false);
      setRecoveryModalCodes(codes);
      await onRefreshAll();
      onToast("Generated 8 fresh single-use recovery codes");
    } catch (err) {
      setTotpError(String(err));
    } finally {
      setTotpBusy(false);
    }
  };

  // --- Master Password Rotation ---

  const handleChangeMasterPassword = async (e: FormEvent) => {
    e.preventDefault();
    if (newMasterPw.length < 12) {
      onToast("New Master Password must be at least 12 characters", "error");
      return;
    }
    if (newMasterPw !== confirmNewMasterPw) {
      onToast("New Master Passwords do not match", "error");
      return;
    }
    const cur = curMasterPw;
    const next = newMasterPw;
    setCurMasterPw("");
    setNewMasterPw("");
    setConfirmNewMasterPw("");
    setMpBusy(true);
    try {
      await api.changeMasterPassword(cur, next, kfMode, kfMode === "set" ? kfPath : null);
      setKfMode("keep");
      setKfPath("");
      await onRefreshAll();
      onToast("Master Password & VaultKey re-encrypted cleanly with fresh Argon2id salt");
    } catch (err) {
      onToast(String(err), "error");
    } finally {
      setMpBusy(false);
    }
  };

  // --- Import / Export ---

  const handleImport = async (format: "bitwarden_json" | "bitwarden_csv" | "keepass_csv") => {
    const ext = format === "bitwarden_json" ? ["json"] : ["csv"];
    const label =
      format === "bitwarden_json"
        ? "Bitwarden JSON"
        : format === "bitwarden_csv"
          ? "Bitwarden CSV"
          : "KeePass CSV";
    try {
      const path = await api.pickOpenFile(`Import ${label}`, label, ext);
      if (!path) return;
      const count = await api.importFromFile(format, path);
      await onRefreshAll();
      onToast(`Imported ${count} item(s) from ${label} into encrypted vault`);
    } catch (err) {
      onToast(String(err), "error");
    }
  };

  const handleExecuteExport = async (e: FormEvent) => {
    e.preventDefault();
    if (!exportModal) return;
    const mp = exportMasterPw;
    const tc = exportTotpCode.trim() || null;
    const ep = exportFilePw;
    setExportMasterPw("");
    setExportTotpCode("");
    setExportFilePw("");

    if (exportModal === "json" && ep.length < 12) {
      onToast("Export encryption password must be at least 12 characters", "error");
      return;
    }

    setExportBusy(true);
    try {
      const dest =
        exportModal === "vault"
          ? await api.pickSaveFile(
              "Save Encrypted IronVault Backup",
              `ironvault-backup-${new Date().toISOString().slice(0, 10)}.vault`,
              "IronVault Backup",
              ["vault"],
            )
          : await api.pickSaveFile(
              "Save Password-Protected Encrypted JSON Export",
              `ironvault-export-${new Date().toISOString().slice(0, 10)}.ironvault.json`,
              "Encrypted JSON",
              ["json"],
            );

      if (!dest) {
        setExportBusy(false);
        return;
      }

      if (exportModal === "vault") {
        await api.exportVaultBackup(mp, tc, dest);
        onToast("Encrypted .vault backup saved cleanly");
      } else {
        await api.exportProtectedJson(mp, tc, ep, dest);
        onToast("Password-protected AES-256-GCM JSON export saved");
      }
      setExportModal(null);
    } catch (err) {
      onToast(String(err), "error");
    } finally {
      setExportBusy(false);
    }
  };

  return (
    <div className="h-full overflow-y-auto bg-zinc-950 p-7">
      <div className="mx-auto max-w-3xl space-y-6 pb-12">
        <div>
          <h1 className="text-xl font-semibold text-zinc-100 flex items-center gap-2.5">
            <Settings className="h-5 w-5 text-cyan-400" />
            Security & Vault Settings
          </h1>
          <p className="text-xs text-zinc-400 mt-1">
            All sensitive changes require Master Password re-verification inside Rust.
          </p>
        </div>

        {/* 1. Google Authenticator 2FA */}
        <section className="rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5 space-y-4">
          <div className="flex items-start justify-between gap-4">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-500/30 bg-cyan-500/10">
                <Smartphone className="h-5 w-5 text-cyan-400" />
              </div>
              <div>
                <h2 className="text-sm font-semibold text-zinc-100">
                  Google Authenticator 2FA (Vault Unlock)
                </h2>
                <p className="text-xs text-zinc-400">
                  Enforces 2-stage unlock (`PendingTotp` → `Unlocked`) with `totp_required` bound in AES-GCM AAD.
                </p>
              </div>
            </div>
            <span
              className={`shrink-0 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
                status.totp_required
                  ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                  : "border-zinc-700 bg-zinc-800 text-zinc-400"
              }`}
            >
              {status.totp_required ? "Active" : "Disabled"}
            </span>
          </div>

          {totpStep === "idle" && (
            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-zinc-800/80 pt-3">
              {status.totp_required ? (
                <>
                  <span className="text-xs text-zinc-400">
                    Remaining single-use recovery codes:{" "}
                    <strong className="font-mono text-cyan-300">
                      {status.remaining_recovery_codes ?? 0} / 8
                    </strong>
                  </span>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        setTotpError(null);
                        setTotpStep("regen");
                      }}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-800 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-700 cursor-pointer"
                    >
                      <RefreshCw className="h-3.5 w-3.5" />
                      Regenerate Recovery Codes
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setTotpError(null);
                        setTotpStep("disable");
                      }}
                      className="rounded-lg border border-red-900/70 bg-red-950/40 px-3 py-1.5 text-xs font-medium text-red-300 hover:bg-red-900/50 cursor-pointer"
                    >
                      Disable 2FA
                    </button>
                  </div>
                </>
              ) : (
                <>
                  <span className="text-xs text-zinc-400">
                    Scan an offline QR code with Google Authenticator to require a 6-digit TOTP code on every unlock.
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      setTotpError(null);
                      setTotpStep("reauth");
                    }}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3.5 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 cursor-pointer"
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                    Enable Google Authenticator
                  </button>
                </>
              )}
            </div>
          )}

          {totpStep === "reauth" && (
            <form
              onSubmit={handleStartTotpEnroll}
              className="space-y-3 rounded-xl border border-zinc-800 bg-zinc-950/70 p-4"
            >
              <p className="text-xs text-zinc-300 font-medium">
                Re-enter your Master Password to generate a 160-bit TOTP secret:
              </p>
              <div className="flex gap-2">
                <input
                  type="password"
                  value={totpReauthPw}
                  onChange={(e) => setTotpReauthPw(e.target.value)}
                  placeholder="Master Password…"
                  autoFocus
                  className="flex-1 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2 font-mono text-xs text-zinc-100"
                />
                <button
                  type="submit"
                  disabled={totpBusy || !totpReauthPw}
                  className="rounded-lg bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
                >
                  Continue
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setTotpStep("idle");
                    setTotpReauthPw("");
                  }}
                  className="rounded-lg border border-zinc-700 px-3 py-2 text-xs text-zinc-400 hover:text-zinc-200 cursor-pointer"
                >
                  Cancel
                </button>
              </div>
              {totpError && <p className="text-xs text-red-400">{totpError}</p>}
            </form>
          )}

          {totpStep === "scan" && totpInit && (
            <form
              onSubmit={handleConfirmTotpEnroll}
              className="space-y-4 rounded-xl border border-cyan-500/30 bg-zinc-950/80 p-4"
            >
              <div className="flex flex-col sm:flex-row items-center gap-5">
                <div className="shrink-0 rounded-xl bg-white p-2.5 shadow-lg">
                  <img
                    src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(totpInit.qr_svg)}`}
                    alt="Offline Google Authenticator QR Code"
                    className="h-44 w-44"
                  />
                </div>
                <div className="flex-1 space-y-3 text-xs">
                  <div className="font-semibold text-zinc-100">
                    1. Scan this 100% offline QR code in Google Authenticator
                  </div>
                  <p className="text-zinc-400 leading-relaxed">
                    Or manually enter the Base32 secret key below (Account:{" "}
                    <span className="font-mono text-zinc-200">IronVault:Personal</span>, SHA1, 6 digits, 30s):
                  </p>
                  <div className="flex items-center justify-between gap-2 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2">
                    <span className="font-mono text-xs tracking-wider text-cyan-300 selectable break-all">
                      {totpInit.secret_base32}
                    </span>
                    <button
                      type="button"
                      onClick={() => void onCopy(totpInit.secret_base32, "TOTP Base32 Secret")}
                      className="shrink-0 rounded p-1 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200 cursor-pointer"
                    >
                      <Copy className="h-3.5 w-3.5" />
                    </button>
                  </div>
                  <div>
                    <label className="block font-semibold text-zinc-100 mb-1.5">
                      2. Enter the live 6-digit code from Google Authenticator
                    </label>
                    <div className="flex gap-2">
                      <input
                        type="text"
                        value={totpVerifyCode}
                        onChange={(e) => setTotpVerifyCode(e.target.value)}
                        placeholder="000000"
                        maxLength={8}
                        autoFocus
                        className="w-36 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2 text-center font-mono text-base tracking-widest text-cyan-300"
                      />
                      <button
                        type="submit"
                        disabled={totpBusy || totpVerifyCode.trim().length < 6}
                        className="rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
                      >
                        Verify & Enable 2FA
                      </button>
                      <button
                        type="button"
                        onClick={async () => {
                          await api.cancelTotpSetup();
                          setTotpInit(null);
                          setTotpStep("idle");
                        }}
                        className="rounded-lg border border-zinc-700 px-3 py-2 text-xs text-zinc-400 cursor-pointer"
                      >
                        Cancel
                      </button>
                    </div>
                  </div>
                </div>
              </div>
              {totpError && <p className="text-xs text-red-400">{totpError}</p>}
            </form>
          )}

          {totpStep === "disable" && (
            <form
              onSubmit={handleDisableTotp}
              className="space-y-3 rounded-xl border border-red-900/60 bg-red-950/20 p-4"
            >
              <p className="text-xs font-medium text-red-200">
                Enter your Master Password AND a valid 6-digit Google Authenticator (or Recovery) code to disable 2FA:
              </p>
              <div className="grid grid-cols-2 gap-2">
                <input
                  type="password"
                  value={totpReauthPw}
                  onChange={(e) => setTotpReauthPw(e.target.value)}
                  placeholder="Master Password"
                  className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100"
                />
                <input
                  type="text"
                  value={totpVerifyCode}
                  onChange={(e) => setTotpVerifyCode(e.target.value)}
                  placeholder="6-digit code or Recovery Code"
                  className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100"
                />
              </div>
              <div className="flex gap-2">
                <button
                  type="submit"
                  disabled={totpBusy || !totpReauthPw || !totpVerifyCode.trim()}
                  className="rounded-lg bg-red-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-red-500 disabled:opacity-50 cursor-pointer"
                >
                  Confirm Disable 2FA
                </button>
                <button
                  type="button"
                  onClick={() => setTotpStep("idle")}
                  className="rounded-lg border border-zinc-700 px-3 py-1.5 text-xs text-zinc-400 cursor-pointer"
                >
                  Cancel
                </button>
              </div>
              {totpError && <p className="text-xs text-red-400">{totpError}</p>}
            </form>
          )}

          {totpStep === "regen" && (
            <form
              onSubmit={handleRegenRecovery}
              className="space-y-3 rounded-xl border border-zinc-800 bg-zinc-950/70 p-4"
            >
              <p className="text-xs text-zinc-300">
                Re-enter your Master Password to invalidate all old recovery codes and generate 8 new ones:
              </p>
              <div className="flex gap-2">
                <input
                  type="password"
                  value={totpReauthPw}
                  onChange={(e) => setTotpReauthPw(e.target.value)}
                  placeholder="Master Password"
                  className="flex-1 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2 font-mono text-xs text-zinc-100"
                />
                <button
                  type="submit"
                  disabled={totpBusy || !totpReauthPw}
                  className="rounded-lg bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 cursor-pointer"
                >
                  Generate 8 New Codes
                </button>
                <button
                  type="button"
                  onClick={() => setTotpStep("idle")}
                  className="rounded-lg border border-zinc-700 px-3 py-2 text-xs text-zinc-400 cursor-pointer"
                >
                  Cancel
                </button>
              </div>
              {totpError && <p className="text-xs text-red-400">{totpError}</p>}
            </form>
          )}
        </section>

        {/* 2. Windows Native Security & Ergonomics */}
        <section className="rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5 space-y-4">
          <h2 className="text-sm font-semibold text-zinc-100 flex items-center gap-2">
            <EyeOff className="h-4 w-4 text-cyan-400" />
            Windows Native Security & Auto-Lock
          </h2>

          {/* Screen Shield Toggle (requires Master Password re-auth) */}
          <div className="flex items-center justify-between rounded-xl border border-zinc-800 bg-zinc-950/70 p-3.5">
            <div>
              <div className="text-xs font-medium text-zinc-200">
                Anti-Screen-Capture Shield (`WDA_EXCLUDEFROMCAPTURE`)
              </div>
              <div className="text-[11px] text-zinc-400">
                Blocks screenshots, screen recorders, and scraping malware (renders black). Changing requires Master Password.
              </div>
            </div>
            <button
              type="button"
              onClick={() => setShieldModalOpen(true)}
              className={`rounded-lg border px-3 py-1.5 text-xs font-medium cursor-pointer ${
                settings.screen_shield_enabled
                  ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20"
                  : "border-amber-500/40 bg-amber-500/10 text-amber-300 hover:bg-amber-500/20"
              }`}
            >
              {settings.screen_shield_enabled ? "Shield ON — Toggle…" : "Shield OFF — Enable…"}
            </button>
          </div>

          <div className="grid grid-cols-2 gap-4 text-xs">
            <div>
              <label className="block text-zinc-400 mb-1.5">Idle Auto-Lock Timeout</label>
              <select
                value={idleSecs}
                onChange={(e) => setIdleSecs(Number(e.target.value))}
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-zinc-100"
              >
                <option value={60}>1 minute</option>
                <option value={180}>3 minutes (default)</option>
                <option value={300}>5 minutes</option>
                <option value={600}>10 minutes</option>
                <option value={900}>15 minutes</option>
                <option value={1800}>30 minutes</option>
              </select>
            </div>

            <div>
              <label className="block text-zinc-400 mb-1.5">
                Clipboard Auto-Clear (Win+V Always Excluded)
              </label>
              <select
                value={clipSecs}
                onChange={(e) => setClipSecs(Number(e.target.value))}
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-zinc-100"
              >
                <option value={10}>10 seconds</option>
                <option value={20}>20 seconds (default)</option>
                <option value={30}>30 seconds</option>
                <option value={60}>60 seconds</option>
              </select>
            </div>

            <div>
              <label className="block text-zinc-400 mb-1.5">Global Summon Hotkey</label>
              <input
                type="text"
                value={hotkey}
                onChange={(e) => setHotkey(e.target.value)}
                placeholder="Ctrl+Alt+Space"
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100"
              />
            </div>

            <label className="flex items-center justify-between rounded-lg border border-zinc-800 bg-zinc-950/70 px-3.5 py-2 mt-5 cursor-pointer">
              <span className="text-zinc-300">Lock when minimizing to System Tray</span>
              <input
                type="checkbox"
                checked={lockOnTray}
                onChange={(e) => setLockOnTray(e.target.checked)}
                className="h-4 w-4 accent-cyan-500 cursor-pointer"
              />
            </label>
          </div>

          <div className="flex items-center justify-between pt-1">
            <span className="text-[11px] text-zinc-500">
              Windows Session Lock (`Win + L`), sleep/hibernate, and user switch ALWAYS auto-lock immediately.
            </span>
            <button
              type="button"
              disabled={savingSettings}
              onClick={() => void handleSaveGeneralSettings()}
              className="rounded-lg bg-zinc-800 border border-zinc-700 px-3.5 py-1.5 text-xs font-medium text-zinc-100 hover:bg-zinc-700 cursor-pointer"
            >
              {savingSettings ? "Saving…" : "Save Preferences"}
            </button>
          </div>
        </section>

        {/* 3. Master Password & Keyfile Rotation */}
        <section className="rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5 space-y-4">
          <h2 className="text-sm font-semibold text-zinc-100 flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-amber-400" />
            Change Master Password & Keyfile
          </h2>
          <form onSubmit={handleChangeMasterPassword} className="space-y-3 text-xs">
            <div className="grid grid-cols-3 gap-3">
              <input
                type="password"
                value={curMasterPw}
                onChange={(e) => setCurMasterPw(e.target.value)}
                placeholder="Current Master Password"
                className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100"
              />
              <input
                type="password"
                value={newMasterPw}
                onChange={(e) => setNewMasterPw(e.target.value)}
                placeholder="New Master Password (12+)"
                className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100"
              />
              <input
                type="password"
                value={confirmNewMasterPw}
                onChange={(e) => setConfirmNewMasterPw(e.target.value)}
                placeholder="Confirm New Password"
                className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100"
              />
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <span className="inline-flex items-center gap-1.5 text-zinc-400">
                <FileKey2 className="h-3.5 w-3.5 text-amber-400" />
                Keyfile ({status.keyfile_required ? "Currently Bound" : "Not Bound"}):
              </span>
              <select
                value={kfMode}
                onChange={(e) => setKfMode(e.target.value as "keep" | "set" | "remove")}
                className="rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-zinc-200"
              >
                <option value="keep">Keep Current Setting</option>
                <option value="set">Bind / Replace Keyfile…</option>
                {status.keyfile_required && <option value="remove">Remove Keyfile</option>}
              </select>

              {kfMode === "set" && (
                <>
                  <button
                    type="button"
                    onClick={async () => {
                      const p = await api.pickOpenFile("Select Keyfile");
                      if (p) setKfPath(p);
                    }}
                    className="rounded-lg border border-zinc-700 bg-zinc-800 px-2.5 py-1.5 text-zinc-200 cursor-pointer"
                  >
                    Browse…
                  </button>
                  <button
                    type="button"
                    onClick={async () => {
                      const dest = await api.pickSaveFile(
                        "Generate New Keyfile",
                        "ironvault.keyfile",
                        "Keyfile",
                        ["keyfile", "key"],
                      );
                      if (dest) {
                        const saved = await api.generateKeyfile(dest);
                        setKfPath(saved);
                        onToast("New 64-byte CSPRNG keyfile generated");
                      }
                    }}
                    className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-2.5 py-1.5 text-amber-300 cursor-pointer"
                  >
                    Generate New
                  </button>
                  {kfPath && (
                    <span className="font-mono text-[11px] text-zinc-400 truncate max-w-xs">
                      {kfPath}
                    </span>
                  )}
                </>
              )}
            </div>

            <button
              type="submit"
              disabled={mpBusy || !curMasterPw || !newMasterPw || !confirmNewMasterPw}
              className="rounded-lg bg-amber-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-amber-400 disabled:opacity-50 cursor-pointer"
            >
              {mpBusy ? "Re-keying Vault…" : "Update Master Password"}
            </button>
          </form>
        </section>

        {/* 4. Storage, Import & Encrypted Export */}
        <section className="rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5 space-y-4">
          <h2 className="text-sm font-semibold text-zinc-100 flex items-center gap-2">
            <HardDrive className="h-4 w-4 text-cyan-400" />
            Vault Storage, Import & Encrypted Backups
          </h2>

          <div className="rounded-xl border border-zinc-800 bg-zinc-950/70 p-3 text-xs space-y-1">
            <div className="text-zinc-400">Active Vault File (atomic saves + last 5 rotating backups in `backups/`):</div>
            <div className="font-mono text-zinc-200 break-all selectable">{status.vault_path}</div>
            <div className="text-[11px] text-zinc-500 pt-0.5">
              Encrypted photos & videos are stored as chunked AES-256-GCM blobs in the `media/` folder next to this vault file — include both when moving or backing up your vault.
            </div>
          </div>

          <div className="grid grid-cols-2 gap-4">
            <div className="rounded-xl border border-zinc-800 bg-zinc-950/60 p-4 space-y-2.5">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-zinc-200">
                <Upload className="h-3.5 w-3.5 text-cyan-400" />
                Import From Other Managers
              </div>
              <div className="flex flex-col gap-2">
                <button
                  type="button"
                  onClick={() => void handleImport("bitwarden_json")}
                  className="rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2 text-left text-xs text-zinc-200 hover:border-cyan-500/40 cursor-pointer"
                >
                  Import Bitwarden JSON…
                </button>
                <button
                  type="button"
                  onClick={() => void handleImport("bitwarden_csv")}
                  className="rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2 text-left text-xs text-zinc-200 hover:border-cyan-500/40 cursor-pointer"
                >
                  Import Bitwarden CSV…
                </button>
                <button
                  type="button"
                  onClick={() => void handleImport("keepass_csv")}
                  className="rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2 text-left text-xs text-zinc-200 hover:border-cyan-500/40 cursor-pointer"
                >
                  Import KeePass / KeePassXC CSV…
                </button>
              </div>
            </div>

            <div className="rounded-xl border border-zinc-800 bg-zinc-950/60 p-4 space-y-2.5">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-zinc-200">
                <Download className="h-3.5 w-3.5 text-emerald-400" />
                Encrypted Export (Re-Auth Required)
              </div>
              <p className="text-[11px] text-zinc-400">
                Requires Master Password{status.totp_required ? " + Google Authenticator code" : ""}. Never exports plaintext to disk.
              </p>
              <div className="flex flex-col gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => setExportModal("vault")}
                  className="rounded-lg border border-emerald-700/60 bg-emerald-950/30 px-3 py-2 text-left text-xs font-medium text-emerald-300 hover:bg-emerald-900/40 cursor-pointer"
                >
                  Export Encrypted .vault Backup Copy…
                </button>
                <button
                  type="button"
                  onClick={() => setExportModal("json")}
                  className="rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2 text-left text-xs font-medium text-zinc-200 hover:border-cyan-500/40 cursor-pointer"
                >
                  Export Password-Protected JSON…
                </button>
              </div>
            </div>
          </div>
        </section>

        <footer className="rounded-xl border border-zinc-800/80 bg-zinc-900/30 px-4 py-3 flex items-center justify-between text-xs text-zinc-500">
          <span>IronVault v1.0.0 — Personal Offline Password Manager</span>
          <span>
            Made by <strong className="font-medium text-zinc-300">Muhammad Aneeq Khan</strong>
          </span>
        </footer>
      </div>

      {/* Screen Shield Re-Auth Modal */}
      {shieldModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
          <form
            onSubmit={handleConfirmToggleScreenShield}
            className="w-full max-w-sm rounded-2xl border border-zinc-700 bg-zinc-900 p-5 space-y-4 shadow-2xl"
          >
            <div className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
              <ShieldAlert className="h-4 w-4 text-amber-400" />
              {settings.screen_shield_enabled
                ? "Disable Screen Capture Shield?"
                : "Enable Screen Capture Shield?"}
            </div>
            <p className="text-xs text-zinc-400">
              Re-enter your Master Password to update `SetWindowDisplayAffinity`.
            </p>
            <input
              type="password"
              value={shieldReauthPw}
              onChange={(e) => setShieldReauthPw(e.target.value)}
              placeholder="Master Password"
              autoFocus
              className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100"
            />
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => {
                  setShieldModalOpen(false);
                  setShieldReauthPw("");
                }}
                className="rounded-lg border border-zinc-700 px-3 py-1.5 text-xs text-zinc-300 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={!shieldReauthPw}
                className="rounded-lg bg-cyan-500 px-3.5 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
              >
                Confirm
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Export Re-Auth Modal */}
      {exportModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
          <form
            onSubmit={handleExecuteExport}
            className="w-full max-w-md rounded-2xl border border-zinc-700 bg-zinc-900 p-5 space-y-4 shadow-2xl"
          >
            <h3 className="text-sm font-semibold text-zinc-100">
              {exportModal === "vault"
                ? "Re-Verify to Export Encrypted .vault Backup"
                : "Re-Verify for Password-Protected JSON Export"}
            </h3>
            <div className="space-y-3 text-xs">
              <input
                type="password"
                value={exportMasterPw}
                onChange={(e) => setExportMasterPw(e.target.value)}
                placeholder="Master Password"
                autoFocus
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100"
              />
              {status.totp_required && (
                <input
                  type="text"
                  value={exportTotpCode}
                  onChange={(e) => setExportTotpCode(e.target.value)}
                  placeholder="Live 6-digit Google Authenticator Code"
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-cyan-300"
                />
              )}
              {exportModal === "json" && (
                <input
                  type="password"
                  value={exportFilePw}
                  onChange={(e) => setExportFilePw(e.target.value)}
                  placeholder="Export Encryption Password (min 12 chars)"
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100"
                />
              )}
            </div>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => {
                  setExportModal(null);
                  setExportMasterPw("");
                  setExportTotpCode("");
                  setExportFilePw("");
                }}
                className="rounded-lg border border-zinc-700 px-3 py-1.5 text-xs text-zinc-300 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={
                  exportBusy ||
                  !exportMasterPw ||
                  (status.totp_required && exportTotpCode.trim().length < 6) ||
                  (exportModal === "json" && exportFilePw.length < 12)
                }
                className="rounded-lg bg-emerald-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-emerald-400 disabled:opacity-50 cursor-pointer"
              >
                {exportBusy ? "Encrypting…" : "Choose Destination & Export"}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* One-Time Emergency Recovery Codes Modal */}
      {recoveryModalCodes && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/85 p-4">
          <div className="w-full max-w-lg rounded-2xl border border-amber-500/40 bg-zinc-900 p-6 space-y-4 shadow-2xl">
            <div className="flex items-start gap-3">
              <ShieldAlert className="h-6 w-6 shrink-0 text-amber-400" />
              <div>
                <h3 className="text-base font-semibold text-zinc-100">
                  Save Your 8 Emergency Recovery Codes
                </h3>
                <p className="text-xs text-zinc-400 mt-1">
                  These single-use codes are shown <strong className="text-amber-300">ONLY ONCE</strong>. Only their salted SHA-256 hashes are stored inside your vault. Print or write them down in a safe physical place.
                </p>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2.5 rounded-xl border border-zinc-800 bg-zinc-950 p-4">
              {recoveryModalCodes.map((code, i) => (
                <div
                  key={i}
                  className="flex items-center justify-between rounded-lg border border-zinc-800/80 bg-zinc-900/70 px-3 py-2 text-xs"
                >
                  <span className="text-zinc-500 font-mono mr-2">{i + 1}.</span>
                  <ColorizedSecret value={code} />
                </div>
              ))}
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() =>
                  void onCopy(recoveryModalCodes.join("\n"), "All 8 Recovery Codes")
                }
                className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-800 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-700 cursor-pointer"
              >
                <Copy className="h-3.5 w-3.5" /> Copy All
              </button>
              <button
                type="button"
                onClick={() => window.print()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-800 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-700 cursor-pointer"
              >
                <Printer className="h-3.5 w-3.5" /> Print
              </button>
            </div>

            <label className="flex items-center gap-2.5 rounded-lg border border-zinc-800 bg-zinc-950/70 px-3 py-2.5 text-xs text-zinc-300 cursor-pointer">
              <input
                type="checkbox"
                checked={recoveryConfirmed}
                onChange={(e) => setRecoveryConfirmed(e.target.checked)}
                className="h-4 w-4 accent-cyan-500 cursor-pointer"
              />
              I have safely saved or printed these 8 recovery codes.
            </label>

            <div className="flex justify-end">
              <button
                type="button"
                disabled={!recoveryConfirmed}
                onClick={() => setRecoveryModalCodes(null)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-40 cursor-pointer"
              >
                <CheckCircle2 className="h-4 w-4" /> Done
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
