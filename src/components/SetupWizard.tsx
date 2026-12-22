import { useState, type FormEvent } from "react";
import {
  Eye,
  EyeOff,
  FileKey2,
  FolderOpen,
  KeyRound,
  Lock,
  ShieldCheck,
  Sparkles,
  WifiOff,
} from "lucide-react";
import { api } from "../api";
import type { VaultStatusDto } from "../types";
import { AuthHeroPanel } from "./AuthHeroPanel";

interface SetupWizardProps {
  status: VaultStatusDto;
  onVaultReady: (nextStatus: VaultStatusDto) => void;
  onToast: (msg: string, tone?: "info" | "error") => void;
}

function estimateQuickStrength(pw: string): { label: string; pct: number; color: string } {
  if (!pw) return { label: "Enter a master password", pct: 0, color: "bg-zinc-700" };
  const charLen = Array.from(pw).length;
  let score = 0;
  if (charLen >= 12) score += 25;
  if (charLen >= 16) score += 20;
  if (charLen >= 20) score += 15;
  if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score += 15;
  if (/[0-9]/.test(pw)) score += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) score += 15;
  if (score < 40) return { label: "Weak — use 12+ mixed characters or a passphrase", pct: 25, color: "bg-red-500" };
  if (score < 65) return { label: "Fair — consider making it longer", pct: 55, color: "bg-amber-500" };
  if (score < 85) return { label: "Strong", pct: 80, color: "bg-cyan-500" };
  return { label: "Very Strong", pct: 100, color: "bg-emerald-500" };
}

export function SetupWizard({ status, onVaultReady, onToast }: SetupWizardProps) {
  const [vaultPath, setVaultPath] = useState(status.vault_path);
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [useKeyfile, setUseKeyfile] = useState(false);
  const [keyfilePath, setKeyfilePath] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const strength = estimateQuickStrength(password);

  const handleOpenExistingVault = async () => {
    if (busy) return;
    try {
      const picked = await api.pickOpenFile("Open Existing KeyAnvil File", "KeyAnvil", ["vault"]);
      if (picked) {
        const next = await api.setVaultPath(picked);
        onVaultReady(next);
      }
    } catch (e) {
      setError(String(e));
    }
  };

  const handleChooseVaultSavePath = async () => {
    if (busy) return;
    try {
      const picked = await api.pickSaveFile(
        "Choose KeyAnvil File Location",
        "personal.vault",
        "KeyAnvil",
        ["vault"],
      );
      if (picked) {
        const next = await api.setVaultPath(picked);
        setVaultPath(next.vault_path);
        if (next.vault_exists) {
          onToast("Selected an existing KeyAnvil file — switching to Unlock screen");
          onVaultReady(next);
        }
      }
    } catch (e) {
      setError(String(e));
    }
  };

  const handlePickExistingKeyfile = async () => {
    if (busy) return;
    try {
      const picked = await api.pickOpenFile("Select Keyfile (e.g. on USB Drive)");
      if (picked) {
        setKeyfilePath(picked);
        setUseKeyfile(true);
      }
    } catch (e) {
      setError(String(e));
    }
  };

  const handleGenerateKeyfile = async () => {
    if (busy) return;
    try {
      const dest = await api.pickSaveFile(
        "Save New Cryptographic Keyfile (recommended: USB Drive)",
        "ironvault.keyfile",
        "Keyfile",
        ["keyfile", "key"],
      );
      if (dest) {
        const saved = await api.generateKeyfile(dest);
        setKeyfilePath(saved);
        setUseKeyfile(true);
        onToast("64-byte CSPRNG keyfile generated cleanly");
      }
    } catch (e) {
      setError(String(e));
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    setError(null);
    if (Array.from(password).length < 12) {
      setError("Master Password must be at least 12 characters.");
      return;
    }
    if (password !== confirm) {
      setError("Master Passwords do not match.");
      return;
    }
    if (useKeyfile && !keyfilePath.trim()) {
      setError("Please select or generate a Keyfile, or disable Keyfile 2FA.");
      return;
    }

    const submittedPassword = password;
    // Immediately scrub password from React state before async IPC completes
    setPassword("");
    setConfirm("");
    setBusy(true);

    try {
      const next = await api.createVault(
        submittedPassword,
        useKeyfile ? keyfilePath.trim() : null,
      );
      onToast("Encrypted KeyAnvil vault created and unlocked");
      onVaultReady(next);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid h-full w-full grid-cols-1 md:grid-cols-12 bg-zinc-950 overflow-hidden">
      <div className="md:col-span-5 h-full">
        <AuthHeroPanel mode="setup" />
      </div>
      <div className="md:col-span-7 flex h-full justify-center p-6 overflow-y-auto">
        <div className="my-auto w-full max-w-xl rounded-2xl border border-zinc-800 bg-zinc-900/70 p-7 shadow-2xl">
        <div className="flex items-start justify-between gap-4 border-b border-zinc-800 pb-5">
          <div className="flex items-center gap-3.5">
            <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-cyan-500/30 bg-cyan-500/10">
              <ShieldCheck className="h-6 w-6 text-cyan-400" />
            </div>
            <div>
              <h1 className="text-xl font-semibold tracking-tight text-zinc-100">
                Create Personal KeyAnvil Vault
              </h1>
              <p className="text-xs text-zinc-400 mt-0.5">
                Argon2id (64 MiB) + AES-256-GCM + AAD tamper protection
              </p>
            </div>
          </div>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-medium text-emerald-300">
            <WifiOff className="h-3 w-3" />
            100% Offline
          </span>
        </div>

        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          {/* Vault Path */}
          <div>
            <label className="block text-xs font-medium text-zinc-300 mb-1.5">
              Vault File Location
            </label>
            <div className="flex gap-2">
              <input
                type="text"
                readOnly
                value={vaultPath}
                className="flex-1 rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-300 focus:outline-none"
              />
              <button
                type="button"
                disabled={busy}
                onClick={handleChooseVaultSavePath}
                className="rounded-lg border border-zinc-700 bg-zinc-800 px-3 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-700 disabled:opacity-50 cursor-pointer"
              >
                Change
              </button>
            </div>
          </div>

          {/* Master Password */}
          <div>
            <label className="block text-xs font-medium text-zinc-300 mb-1.5">
              Master Password (minimum 12 characters)
            </label>
            <div className="relative">
              <input
                type={showPw ? "text" : "password"}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter a strong, memorable passphrase…"
                autoFocus
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3.5 py-2.5 pr-10 font-mono text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500 focus:outline-none"
              />
              <button
                type="button"
                onClick={() => setShowPw((v) => !v)}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-zinc-400 hover:text-zinc-200 cursor-pointer"
              >
                {showPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
            <div className="mt-2">
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-zinc-800">
                <div
                  className={`h-full transition-all duration-200 ${strength.color}`}
                  style={{ width: `${strength.pct}%` }}
                />
              </div>
              <p className="mt-1 text-[11px] text-zinc-400">{strength.label}</p>
            </div>
          </div>

          {/* Confirm Master Password */}
          <div>
            <label className="block text-xs font-medium text-zinc-300 mb-1.5">
              Confirm Master Password
            </label>
            <input
              type={showPw ? "text" : "password"}
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              placeholder="Re-enter your Master Password…"
              className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3.5 py-2.5 font-mono text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          {/* Optional Keyfile (True Cryptographic 2FA) */}
          <div className="rounded-xl border border-zinc-800 bg-zinc-950/70 p-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <FileKey2 className="h-4 w-4 text-amber-400" />
                <div>
                  <div className="text-xs font-medium text-zinc-200">
                    Bind Local Keyfile (Optional Cryptographic 2FA)
                  </div>
                  <div className="text-[11px] text-zinc-400">
                    Mixes SHA-256(keyfile) into Argon2id via HKDF-SHA256. Store on a USB drive.
                  </div>
                </div>
              </div>
              <input
                type="checkbox"
                checked={useKeyfile}
                onChange={(e) => setUseKeyfile(e.target.checked)}
                className="h-4 w-4 accent-cyan-500 cursor-pointer"
              />
            </div>

            {useKeyfile && (
              <div className="mt-3 space-y-2 border-t border-zinc-800/80 pt-3">
                <div className="flex gap-2">
                  <input
                    type="text"
                    readOnly
                    value={keyfilePath}
                    placeholder="No keyfile selected…"
                    className="flex-1 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 font-mono text-xs text-zinc-300"
                  />
                  <button
                    type="button"
                    onClick={handlePickExistingKeyfile}
                    className="rounded-lg border border-zinc-700 bg-zinc-800 px-2.5 py-1.5 text-xs text-zinc-200 hover:bg-zinc-700 cursor-pointer"
                  >
                    Browse…
                  </button>
                  <button
                    type="button"
                    onClick={handleGenerateKeyfile}
                    className="inline-flex items-center gap-1 rounded-lg border border-amber-500/40 bg-amber-500/10 px-2.5 py-1.5 text-xs font-medium text-amber-300 hover:bg-amber-500/20 cursor-pointer"
                  >
                    <Sparkles className="h-3.5 w-3.5" />
                    Generate New
                  </button>
                </div>
                <p className="text-[11px] text-amber-300/90">
                  Warning: Losing your Keyfile permanently prevents decrypting this vault. Keep a backup!
                </p>
              </div>
            )}
          </div>

          {error && (
            <div className="rounded-lg border border-red-900/70 bg-red-950/50 px-3.5 py-2.5 text-xs text-red-200">
              {error}
            </div>
          )}

          <div className="flex items-center justify-between pt-2">
            <button
              type="button"
              disabled={busy}
              onClick={handleOpenExistingVault}
              className="inline-flex items-center gap-1.5 text-xs text-zinc-400 hover:text-zinc-200 disabled:opacity-50 cursor-pointer"
            >
              <FolderOpen className="h-3.5 w-3.5" />
              Open Existing .vault File…
            </button>

            <button
              type="submit"
              disabled={busy}
              className="inline-flex items-center gap-2 rounded-lg bg-cyan-500 px-5 py-2.5 text-sm font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 transition-colors cursor-pointer"
            >
              {busy ? (
                <>
                  <Lock className="h-4 w-4 animate-pulse" />
                  Deriving Keys (Argon2id)…
                </>
              ) : (
                <>
                  <KeyRound className="h-4 w-4" />
                  Create Encrypted Vault
                </>
              )}
            </button>
          </div>
          <div className="mt-5 border-t border-zinc-800/70 pt-3 text-center text-[11px] text-zinc-500">
            Made by <span className="font-medium text-zinc-300">Muhammad Aneeq Khan</span>
          </div>
        </form>
        </div>
      </div>
    </div>
  );
}
