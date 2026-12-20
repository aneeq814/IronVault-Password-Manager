import { useEffect, useState, type FormEvent } from "react";
import {
  ArrowLeft,
  Eye,
  EyeOff,
  FileKey2,
  Fingerprint,
  FolderOpen,
  KeyRound,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
} from "lucide-react";
import { api } from "../api";
import type { HelloStatusDto, VaultStatusDto } from "../types";
import { AuthHeroPanel } from "./AuthHeroPanel";

interface UnlockScreenProps {
  status: VaultStatusDto;
  onStatusChanged: () => Promise<void>;
  onToast: (msg: string, tone?: "info" | "error") => void;
}

export function UnlockScreen({
  status,
  onStatusChanged,
  onToast,
}: UnlockScreenProps) {
  const [password, setPassword] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [keyfilePath, setKeyfilePath] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  const [busy, setBusy] = useState(false);
  const [helloBusy, setHelloBusy] = useState(false);
  const [helloStatus, setHelloStatus] = useState<HelloStatusDto | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [cooldown, setCooldown] = useState(status.rate_limit_wait_secs);

  useEffect(() => {
    void api
      .getWindowsHelloStatus()
      .then(setHelloStatus)
      .catch(() => setHelloStatus(null));
  }, [status.vault_path, status.state]);

  useEffect(() => {
    setCooldown(status.rate_limit_wait_secs);
  }, [status.rate_limit_wait_secs]);

  useEffect(() => {
    if (cooldown <= 0) return;
    const t = window.setInterval(() => {
      setCooldown((c) => Math.max(0, c - 1));
    }, 1000);
    return () => window.clearInterval(t);
  }, [cooldown]);

  const handleSwitchVault = async () => {
    try {
      const picked = await api.pickOpenFile("Select IronVault File", "IronVault", ["vault"]);
      if (picked) {
        await api.setVaultPath(picked);
        setError(null);
        await onStatusChanged();
      }
    } catch (e) {
      setError(String(e));
    }
  };

  const handleBrowseKeyfile = async () => {
    try {
      const picked = await api.pickOpenFile("Select Vault Keyfile");
      if (picked) {
        setKeyfilePath(picked);
      }
    } catch (e) {
      setError(String(e));
    }
  };

  const handlePasswordSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!password || cooldown > 0) return;
    setError(null);

    const submitted = password;
    // Immediately clear Master Password from React state before invoking Rust
    setPassword("");
    setBusy(true);

    try {
      const res = await api.unlockWithPassword(
        submitted,
        status.keyfile_required ? keyfilePath.trim() || null : null,
      );
      if (res.state === "unlocked") {
        if (res.purged_trash_count > 0) {
          onToast(`Purged ${res.purged_trash_count} expired item(s) from Trash`);
        }
      }
      await onStatusChanged();
    } catch (err) {
      const msg = String(err);
      setError(msg);
      const next = await api.getVaultStatus();
      setCooldown(next.rate_limit_wait_secs);
    } finally {
      setBusy(false);
    }
  };

  const handleTotpSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!totpCode.trim() || cooldown > 0) return;
    setError(null);

    const submitted = totpCode.trim();
    setTotpCode("");
    setBusy(true);

    try {
      const res = await api.verifyUnlockTotp(submitted);
      if (res.purged_trash_count > 0) {
        onToast(`Purged ${res.purged_trash_count} expired item(s) from Trash`);
      }
      await onStatusChanged();
    } catch (err) {
      setError(String(err));
      const next = await api.getVaultStatus();
      setCooldown(next.rate_limit_wait_secs);
    } finally {
      setBusy(false);
    }
  };

  const handleWindowsHelloUnlock = async () => {
    if (helloBusy || busy || cooldown > 0) return;
    setError(null);
    setHelloBusy(true);
    try {
      const res = await api.unlockWithWindowsHello();
      if (res.purged_trash_count > 0) {
        onToast(`Purged ${res.purged_trash_count} expired item(s) from Trash`);
      }
      await onStatusChanged();
    } catch (err) {
      setError(String(err));
      const next = await api.getVaultStatus();
      setCooldown(next.rate_limit_wait_secs);
    } finally {
      setHelloBusy(false);
    }
  };

  const handleCancelTotp = async () => {
    setTotpCode("");
    setError(null);
    await api.lockVault();
    await onStatusChanged();
  };

  const isPendingTotp = status.state === "pending_totp";

  return (
    <div className="grid h-full w-full grid-cols-1 md:grid-cols-12 bg-zinc-950 overflow-hidden">
      <div className="md:col-span-6 h-full">
        <AuthHeroPanel mode={isPendingTotp ? "totp" : "unlock"} />
      </div>
      <div className="md:col-span-6 flex h-full items-center justify-center p-6 overflow-y-auto">
        <div className="w-full max-w-md rounded-2xl border border-zinc-800 bg-zinc-900/75 p-7 shadow-2xl">
        <div className="flex flex-col items-center text-center">
          <div
            className={`flex h-14 w-14 items-center justify-center rounded-2xl border ${
              isPendingTotp
                ? "border-cyan-500/40 bg-cyan-500/10"
                : "border-zinc-700 bg-zinc-800/80"
            }`}
          >
            {isPendingTotp ? (
              <Smartphone className="h-7 w-7 text-cyan-400" />
            ) : (
              <Lock className="h-7 w-7 text-cyan-400" />
            )}
          </div>
          <h1 className="mt-4 text-xl font-semibold tracking-tight text-zinc-100">
            {isPendingTotp ? "Google Authenticator 2FA" : "Unlock IronVault"}
          </h1>
          <p className="mt-1 text-xs text-zinc-400">
            {isPendingTotp
              ? "Step 2 of 2 — Vault payload stays encrypted until verified"
              : "Enter your Master Password to decrypt your personal vault"}
          </p>
        </div>

        {!isPendingTotp ? (
          <form onSubmit={handlePasswordSubmit} className="mt-6 space-y-4">
            <div className="rounded-lg border border-zinc-800 bg-zinc-950/70 px-3 py-2 flex items-center justify-between gap-2">
              <span className="truncate font-mono text-[11px] text-zinc-400" title={status.vault_path}>
                {status.vault_path}
              </span>
              <button
                type="button"
                onClick={handleSwitchVault}
                className="shrink-0 inline-flex items-center gap-1 text-[11px] text-cyan-400 hover:text-cyan-300 cursor-pointer"
              >
                <FolderOpen className="h-3 w-3" />
                Switch
              </button>
            </div>

            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1.5">
                Master Password
              </label>
              <div className="relative">
                <input
                  type={showPw ? "text" : "password"}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter Master Password…"
                  autoFocus
                  disabled={busy || cooldown > 0}
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3.5 py-2.5 pr-10 font-mono text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500 focus:outline-none disabled:opacity-50"
                />
                <button
                  type="button"
                  onClick={() => setShowPw((v) => !v)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-zinc-400 hover:text-zinc-200 cursor-pointer"
                >
                  {showPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>

            {status.keyfile_required && (
              <div>
                <label className="flex items-center gap-1.5 text-xs font-medium text-amber-300 mb-1.5">
                  <FileKey2 className="h-3.5 w-3.5" />
                  Keyfile Required
                </label>
                <div className="flex gap-2">
                  <input
                    type="text"
                    readOnly
                    value={keyfilePath}
                    placeholder="Select your Keyfile (USB / local)…"
                    className="flex-1 rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-300"
                  />
                  <button
                    type="button"
                    onClick={handleBrowseKeyfile}
                    className="rounded-lg border border-zinc-700 bg-zinc-800 px-3 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-700 cursor-pointer"
                  >
                    Browse…
                  </button>
                </div>
              </div>
            )}

            <div className="flex items-center justify-center gap-3 text-[11px] text-zinc-500">
              {status.totp_required && (
                <span className="inline-flex items-center gap-1 text-cyan-400/90">
                  <ShieldCheck className="h-3.5 w-3.5" />
                  Google Authenticator Required
                </span>
              )}
              {status.keyfile_required && (
                <span className="inline-flex items-center gap-1 text-amber-400/90">
                  <FileKey2 className="h-3.5 w-3.5" />
                  Keyfile Bound
                </span>
              )}
            </div>

            {error && (
              <div className="flex items-start gap-2 rounded-lg border border-red-900/70 bg-red-950/50 px-3 py-2.5 text-xs text-red-200">
                <ShieldAlert className="h-4 w-4 shrink-0 text-red-400 mt-0.5" />
                <span>{error}</span>
              </div>
            )}

            <button
              type="submit"
              disabled={busy || helloBusy || cooldown > 0 || !password}
              className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-cyan-500 px-4 py-2.5 text-sm font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 transition-colors cursor-pointer"
            >
              <KeyRound className="h-4 w-4" />
              {cooldown > 0
                ? `Locked out (${cooldown}s)…`
                : busy
                  ? "Verifying (Argon2id)…"
                  : status.totp_required
                    ? "Continue to 2FA Verification"
                    : "Unlock Vault"}
            </button>

            {helloStatus?.enabled_for_vault && helloStatus.available && (
              helloStatus.can_unlock_now ? (
                <button
                  type="button"
                  disabled={busy || helloBusy || cooldown > 0}
                  onClick={() => void handleWindowsHelloUnlock()}
                  className="w-full inline-flex items-center justify-center gap-2 rounded-lg border border-indigo-500/40 bg-indigo-500/15 px-4 py-2.5 text-sm font-medium text-indigo-200 hover:bg-indigo-500/25 disabled:opacity-50 transition-colors cursor-pointer"
                >
                  <Fingerprint className="h-4 w-4 text-indigo-300" />
                  {helloBusy ? "Waiting for Windows Hello…" : "Unlock with Windows Hello"}
                </button>
              ) : (
                <div className="rounded-lg border border-zinc-800 bg-zinc-950/70 px-3 py-2 text-center text-[11px] text-zinc-400">
                  <Fingerprint className="inline h-3.5 w-3.5 text-indigo-400 mr-1 -mt-0.5" />
                  Windows Hello is enabled — unlock with Master Password once on this fresh launch, then use Windows Hello for quick re-unlocks.
                </div>
              )
            )}
          </form>
        ) : (
          <form onSubmit={handleTotpSubmit} className="mt-6 space-y-4">
            <div className="grid grid-cols-2 rounded-lg border border-zinc-800 bg-zinc-950 p-1 text-xs">
              <button
                type="button"
                onClick={() => {
                  setUseRecovery(false);
                  setTotpCode("");
                  setError(null);
                }}
                className={`rounded-md py-1.5 font-medium transition-colors cursor-pointer ${
                  !useRecovery
                    ? "bg-zinc-800 text-cyan-300"
                    : "text-zinc-400 hover:text-zinc-200"
                }`}
              >
                6-Digit Code
              </button>
              <button
                type="button"
                onClick={() => {
                  setUseRecovery(true);
                  setTotpCode("");
                  setError(null);
                }}
                className={`rounded-md py-1.5 font-medium transition-colors cursor-pointer ${
                  useRecovery
                    ? "bg-zinc-800 text-amber-300"
                    : "text-zinc-400 hover:text-zinc-200"
                }`}
              >
                Recovery Code
              </button>
            </div>

            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1.5">
                {useRecovery
                  ? "Single-Use Emergency Recovery Code"
                  : "Google Authenticator 6-Digit Code"}
              </label>
              <input
                type="text"
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                placeholder={useRecovery ? "XXXX-XXXX-XXXX-XXXX" : "000 000"}
                autoFocus
                disabled={busy || cooldown > 0}
                className={`w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3.5 py-3 text-center font-mono ${
                  useRecovery ? "text-base tracking-widest uppercase" : "text-2xl tracking-[0.35em]"
                } text-cyan-300 placeholder:text-zinc-600 focus:border-cyan-500 focus:outline-none`}
              />
            </div>

            {error && (
              <div className="flex items-start gap-2 rounded-lg border border-red-900/70 bg-red-950/50 px-3 py-2.5 text-xs text-red-200">
                <ShieldAlert className="h-4 w-4 shrink-0 text-red-400 mt-0.5" />
                <span>{error}</span>
              </div>
            )}

            <button
              type="submit"
              disabled={busy || cooldown > 0 || !totpCode.trim()}
              className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-cyan-500 px-4 py-2.5 text-sm font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 transition-colors cursor-pointer"
            >
              <ShieldCheck className="h-4 w-4" />
              {cooldown > 0
                ? `Wait ${cooldown}s…`
                : busy
                  ? "Verifying…"
                  : "Verify & Decrypt Vault"}
            </button>

            <button
              type="button"
              onClick={handleCancelTotp}
              className="w-full inline-flex items-center justify-center gap-1.5 py-1.5 text-xs text-zinc-400 hover:text-zinc-200 cursor-pointer"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              Cancel & Lock Vault
            </button>
          </form>
        )}

        <div className="mt-6 border-t border-zinc-800/70 pt-3.5 text-center text-[11px] text-zinc-500">
          Made by <span className="font-medium text-zinc-300">Muhammad Aneeq Khan</span>
        </div>
        </div>
      </div>
    </div>
  );
}
