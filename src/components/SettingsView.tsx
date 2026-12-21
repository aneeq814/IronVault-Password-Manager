import { useEffect, useRef, useState, type FormEvent } from "react";
import { listen } from "@tauri-apps/api/event";
import {
  AlertTriangle,
  Archive,
  CheckCircle2,
  Copy,
  Download,
  EyeOff,
  FileKey2,
  Fingerprint,
  Globe,
  HardDrive,
  Hash,
  Keyboard,
  KeyRound,
  Link2,
  RefreshCw,
  RotateCcw,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import { api } from "../api";
import type {
  BrowserHostInstallStatus,
  BrowserPairedClientDto,
  ChromeCsvPreview,
  DuplicateMode,
  HelloStatusDto,
  PinStatusDto,
  ProgressEventDto,
  TotpSetupInitDto,
  VaultSettings,
  VaultStatusDto,
} from "../types";

interface SettingsViewProps {
  status: VaultStatusDto;
  onRefreshAll: () => Promise<void>;
  onCopy: (secret: string, label: string) => Promise<void>;
  onToast: (msg: string, tone?: "info" | "error") => void;
  onShowRecoveryCodes: (codes: string[], title: string) => void;
}

export function SettingsView({
  status,
  onRefreshAll,
  onCopy,
  onToast,
  onShowRecoveryCodes,
}: SettingsViewProps) {
  const settings: VaultSettings = status.settings ?? {
    idle_timeout_secs: 180,
    clipboard_clear_secs: 20,
    lock_on_minimize_to_tray: false,
    screen_shield_enabled: true,
    global_hotkey: "Ctrl+Alt+Space",
    auto_type_hotkey: "Ctrl+Alt+A",
    auto_type_delay_ms: 20,
    windows_hello_enabled: false,
    windows_hello_require_master_on_launch: true,
    access_log_enabled: true,
    browser_integration_enabled: false,
  };

  // Windows Security / Ergonomics local state
  const [idleSecs, setIdleSecs] = useState(settings.idle_timeout_secs);
  const [clipSecs, setClipSecs] = useState(settings.clipboard_clear_secs);
  const [lockOnTray, setLockOnTray] = useState(settings.lock_on_minimize_to_tray);
  const [accessLogEnabled, setAccessLogEnabled] = useState(settings.access_log_enabled ?? true);
  const [hotkey, setHotkey] = useState(settings.global_hotkey);
  const [autoTypeHotkey, setAutoTypeHotkey] = useState(settings.auto_type_hotkey);
  const [autoTypeDelayMs, setAutoTypeDelayMs] = useState(settings.auto_type_delay_ms);
  const [backupProgress, setBackupProgress] = useState<ProgressEventDto | null>(null);
  const [shieldModalOpen, setShieldModalOpen] = useState(false);
  const [shieldReauthPw, setShieldReauthPw] = useState("");
  const [shieldTotpCode, setShieldTotpCode] = useState("");
  const [shieldBusy, setShieldBusy] = useState(false);
  const [savingSettings, setSavingSettings] = useState(false);

  // Feature 1: Windows Hello Unlock state
  const [helloStatus, setHelloStatus] = useState<HelloStatusDto | null>(null);
  const [helloRequireLaunch, setHelloRequireLaunch] = useState(
    settings.windows_hello_require_master_on_launch,
  );
  const [helloEnableOpen, setHelloEnableOpen] = useState(false);
  const [helloModalRequireLaunch, setHelloModalRequireLaunch] = useState(
    settings.windows_hello_require_master_on_launch,
  );
  const [helloMasterPw, setHelloMasterPw] = useState("");
  const [helloTotpCode, setHelloTotpCode] = useState("");
  const [helloBusy, setHelloBusy] = useState(false);
  // Re-auth modal when weakening windows_hello_require_master_on_launch from true -> false
  const [helloPolicyModalOpen, setHelloPolicyModalOpen] = useState(false);
  const [helloPolicyPw, setHelloPolicyPw] = useState("");
  const [helloPolicyTotp, setHelloPolicyTotp] = useState("");
  const [helloPolicyBusy, setHelloPolicyBusy] = useState(false);

  // PIN Quick-Unlock (With Strict Auto-Wipe Limit) state
  const [pinStatus, setPinStatus] = useState<PinStatusDto | null>(null);
  const [pinEnableOpen, setPinEnableOpen] = useState(false);
  const [pinMasterPw, setPinMasterPw] = useState("");
  const [pinTotpCode, setPinTotpCode] = useState("");
  const [pinValue, setPinValue] = useState("");
  const [pinConfirm, setPinConfirm] = useState("");
  const [pinRequireLaunch, setPinRequireLaunch] = useState(true);
  const [pinMaxAttempts, setPinMaxAttempts] = useState(5);
  const [pinBusy, setPinBusy] = useState(false);
  const [pinError, setPinError] = useState<string | null>(null);

  // Offline Browser Extension Integration state
  const [browserEnabled, setBrowserEnabled] = useState(
    settings.browser_integration_enabled ?? false,
  );
  const [browserHostStatus, setBrowserHostStatus] = useState<BrowserHostInstallStatus | null>(null);
  const [pairedClients, setPairedClients] = useState<BrowserPairedClientDto[]>([]);
  const [extraExtIdInput, setExtraExtIdInput] = useState("");
  const [browserBusy, setBrowserBusy] = useState(false);

  // Feature 5: Full .ivbackup Bundle + Restore state
  const [backupDestPath, setBackupDestPath] = useState<string | null>(null);
  const [backupMasterPw, setBackupMasterPw] = useState("");
  const [backupTotpCode, setBackupTotpCode] = useState("");
  const [backupUseSeparatePw, setBackupUseSeparatePw] = useState(false);
  const [backupCustomPw, setBackupCustomPw] = useState("");
  const [backupBusy, setBackupBusy] = useState(false);

  const [restoreModalPath, setRestoreModalPath] = useState<string | null>(null);
  const [restorePassphrase, setRestorePassphrase] = useState("");
  const [restoreMasterPw, setRestoreMasterPw] = useState("");
  const [restoreTotpCode, setRestoreTotpCode] = useState("");
  const [restoreBusy, setRestoreBusy] = useState(false);

  // Import Password-Protected IronVault JSON state
  const [protectedJsonModalPath, setProtectedJsonModalPath] = useState<string | null>(null);
  const [protectedJsonPw, setProtectedJsonPw] = useState("");
  const [protectedJsonBusy, setProtectedJsonBusy] = useState(false);
  const [importBusy, setImportBusy] = useState(false);

  // Feature 5B: Chrome / Edge CSV Preview Modal state
  const [chromeCsvPath, setChromeCsvPath] = useState<string | null>(null);
  const [chromePreview, setChromePreview] = useState<ChromeCsvPreview | null>(null);
  const [chromeDupMode, setChromeDupMode] = useState<DuplicateMode>("skip");
  const [chromeFolderName, setChromeFolderName] = useState("Imported from Chrome/Edge");
  const [chromeShredCsv, setChromeShredCsv] = useState(false);
  const [chromeBusy, setChromeBusy] = useState(false);

  // Bitwarden / KeePass CSV Pre-Import Confirmation Modal state (shred ALWAYS defaults to false)
  const [genericCsvModal, setGenericCsvModal] = useState<{
    format: "bitwarden_csv" | "keepass_csv";
    label: string;
    filePath: string;
    filename: string;
    itemCount: number;
  } | null>(null);
  const [genericShredCsv, setGenericShredCsv] = useState(false);
  const [genericCsvBusy, setGenericCsvBusy] = useState(false);

  // Post-Import CSV Result Banner (for all CSV importers, including locked-file retry)
  const [csvImportBanner, setCsvImportBanner] = useState<{
    importedCount: number;
    detailsSuffix?: string;
    sourceFilename: string;
    sourcePath: string;
    shredRequested: boolean;
    csvDeleted: boolean;
    deleteError: string | null;
    canRetryDelete: boolean;
  } | null>(null);
  const [retryingShred, setRetryingShred] = useState(false);

  useEffect(() => {
    void api
      .getWindowsHelloStatus()
      .then((h) => {
        setHelloStatus(h);
        setHelloRequireLaunch(h.require_master_on_launch);
      })
      .catch(() => setHelloStatus(null));
  }, [status.vault_path, status.settings?.windows_hello_enabled]);

  useEffect(() => {
    void api
      .getPinStatus()
      .then((p) => {
        setPinStatus(p);
        setPinRequireLaunch(p.require_master_on_launch);
        if (p.max_attempts >= 3 && p.max_attempts <= 10) {
          setPinMaxAttempts(p.max_attempts);
        }
      })
      .catch(() => setPinStatus(null));
  }, [status.vault_path]);

  useEffect(() => {
    void api
      .getBrowserHostStatus()
      .then((h) => {
        setBrowserHostStatus(h);
        setExtraExtIdInput(h.extra_chromium_ids.join(", "));
      })
      .catch(() => setBrowserHostStatus(null));
  }, [status.vault_path]);

  useEffect(() => {
    const refreshPaired = () => {
      void api
        .getPairedBrowserClients()
        .then(setPairedClients)
        .catch(() => setPairedClients([]));
    };
    refreshPaired();
    const unlistenPromise = listen("vault-updated", refreshPaired);
    return () => {
      void unlistenPromise.then((fn) => fn());
    };
  }, [status.vault_path, status.settings?.browser_integration_enabled]);

  useEffect(() => {
    const p = listen<ProgressEventDto>("backup-progress", (e) => {
      setBackupProgress(e.payload);
    });
    return () => {
      void p.then((fn) => fn());
    };
  }, []);

  // Google Authenticator 2FA Setup / Disable / Recovery
  const [totpStep, setTotpStep] = useState<"idle" | "reauth" | "scan" | "disable" | "regen">("idle");
  const [totpReauthPw, setTotpReauthPw] = useState("");
  const [totpInit, setTotpInit] = useState<TotpSetupInitDto | null>(null);
  const [totpVerifyCode, setTotpVerifyCode] = useState("");
  const [totpError, setTotpError] = useState<string | null>(null);
  const [totpBusy, setTotpBusy] = useState(false);

  const totpStepRef = useRef(totpStep);
  useEffect(() => {
    totpStepRef.current = totpStep;
  }, [totpStep]);

  // Cancel any abandoned pending TOTP enrollment if the user leaves Settings
  useEffect(() => {
    return () => {
      if (totpStepRef.current === "scan") {
        void api.cancelTotpSetup().catch(() => {});
      }
    };
  }, []);

  // Master Password & Keyfile Rotation
  const [curMasterPw, setCurMasterPw] = useState("");
  const [mpTotpCode, setMpTotpCode] = useState("");
  const [newMasterPw, setNewMasterPw] = useState("");
  const [confirmNewMasterPw, setConfirmNewMasterPw] = useState("");
  const [kfMode, setKfMode] = useState<"keep" | "set" | "remove">("keep");
  const [kfPath, setKfPath] = useState("");
  const [mpBusy, setMpBusy] = useState(false);

  // Export Re-Auth Modal (destination chosen BEFORE opening re-auth modal so TOTP never expires mid-browse)
  const [exportModal, setExportModal] = useState<null | { kind: "vault" | "json"; destPath: string }>(null);
  const [exportMasterPw, setExportMasterPw] = useState("");
  const [exportTotpCode, setExportTotpCode] = useState("");
  const [exportFilePw, setExportFilePw] = useState("");
  const [exportBusy, setExportBusy] = useState(false);

  // Keep local form fields synchronized whenever vault settings refresh
  useEffect(() => {
    if (!status.settings) return;
    setIdleSecs(status.settings.idle_timeout_secs);
    setClipSecs(status.settings.clipboard_clear_secs);
    setLockOnTray(status.settings.lock_on_minimize_to_tray);
    setAccessLogEnabled(status.settings.access_log_enabled ?? true);
    setBrowserEnabled(status.settings.browser_integration_enabled ?? false);
    setHotkey(status.settings.global_hotkey);
    setAutoTypeHotkey(status.settings.auto_type_hotkey);
    setAutoTypeDelayMs(status.settings.auto_type_delay_ms);
    setHelloRequireLaunch(status.settings.windows_hello_require_master_on_launch);
  }, [status.settings]);

  const coercedDelayMs = Number.isFinite(autoTypeDelayMs)
    ? Math.max(5, Math.min(200, Math.round(autoTypeDelayMs)))
    : settings.auto_type_delay_ms;

  const hasUnsavedGeneralSettings =
    idleSecs !== settings.idle_timeout_secs ||
    clipSecs !== settings.clipboard_clear_secs ||
    lockOnTray !== settings.lock_on_minimize_to_tray ||
    accessLogEnabled !== (settings.access_log_enabled ?? true) ||
    hotkey.trim() !== settings.global_hotkey ||
    autoTypeHotkey.trim() !== settings.auto_type_hotkey ||
    coercedDelayMs !== settings.auto_type_delay_ms;

  const persistGeneralSettings = async (
    overrides?: Partial<VaultSettings>,
    toastMsg = "Security, Auto-Type & Windows ergonomics settings saved",
    patchPersistedOnly = false,
  ) => {
    setSavingSettings(true);
    try {
      const payload: VaultSettings = patchPersistedOnly
        ? {
            ...settings,
            ...overrides,
          }
        : {
            idle_timeout_secs: overrides?.idle_timeout_secs ?? idleSecs,
            clipboard_clear_secs: overrides?.clipboard_clear_secs ?? clipSecs,
            lock_on_minimize_to_tray: overrides?.lock_on_minimize_to_tray ?? lockOnTray,
            screen_shield_enabled: settings.screen_shield_enabled,
            global_hotkey: (overrides?.global_hotkey ?? hotkey).trim() || "Ctrl+Alt+Space",
            auto_type_hotkey:
              (overrides?.auto_type_hotkey ?? autoTypeHotkey).trim() || "Ctrl+Alt+A",
            auto_type_delay_ms: Number.isFinite(overrides?.auto_type_delay_ms ?? autoTypeDelayMs)
              ? Math.max(5, Math.min(200, Math.round(overrides?.auto_type_delay_ms ?? autoTypeDelayMs)))
              : settings.auto_type_delay_ms,
            windows_hello_enabled: settings.windows_hello_enabled,
            windows_hello_require_master_on_launch: settings.windows_hello_require_master_on_launch,
            access_log_enabled: overrides?.access_log_enabled ?? accessLogEnabled,
            browser_integration_enabled:
              overrides?.browser_integration_enabled ?? browserEnabled,
          };
      await api.updateSettings(payload, null, null);
      await onRefreshAll();
      onToast(toastMsg);
    } catch (e) {
      // Revert optimistic toggle states to persisted settings on failure
      if (status.settings) {
        setIdleSecs(status.settings.idle_timeout_secs);
        setClipSecs(status.settings.clipboard_clear_secs);
        setLockOnTray(status.settings.lock_on_minimize_to_tray);
        setAccessLogEnabled(status.settings.access_log_enabled ?? true);
        setBrowserEnabled(status.settings.browser_integration_enabled ?? false);
      }
      onToast(String(e), "error");
    } finally {
      setSavingSettings(false);
    }
  };

  const handleSaveGeneralSettings = async () => {
    await persistGeneralSettings(undefined, undefined, false);
  };

  // --- Browser Extension Integration Handlers ---

  const handleToggleBrowserIntegration = async (enabled: boolean) => {
    setBrowserEnabled(enabled);
    await persistGeneralSettings(
      { browser_integration_enabled: enabled },
      enabled
        ? "Offline Browser Extension Bridge enabled (Windows Named Pipe)"
        : "Browser Extension Bridge disabled",
      true,
    );
  };

  const handleInstallBrowserHosts = async () => {
    setBrowserBusy(true);
    try {
      const extras = extraExtIdInput
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const next = await api.installBrowserHosts(extras);
      setBrowserHostStatus(next);
      onToast("Registered Chrome, Edge, Brave & Firefox Native Messaging hosts (HKCU)");
    } catch (err) {
      onToast(String(err), "error");
    } finally {
      setBrowserBusy(false);
    }
  };

  const handleUninstallBrowserHosts = async () => {
    setBrowserBusy(true);
    try {
      await api.uninstallBrowserHosts();
      const next = await api.getBrowserHostStatus();
      setBrowserHostStatus(next);
      onToast("Removed browser Native Messaging host registrations");
    } catch (err) {
      onToast(String(err), "error");
    } finally {
      setBrowserBusy(false);
    }
  };

  const handleRevokeBrowserClient = async (clientId: string, name: string) => {
    setBrowserBusy(true);
    try {
      await api.revokePairedBrowserClient(clientId);
      const next = await api.getPairedBrowserClients();
      setPairedClients(next);
      onToast(`Revoked paired browser extension "${name}"`);
    } catch (err) {
      onToast(String(err), "error");
    } finally {
      setBrowserBusy(false);
    }
  };

  // --- Windows Hello Handlers ---

  const handleEnableWindowsHello = async (e: FormEvent) => {
    e.preventDefault();
    if (helloBusy) return;
    const pw = helloMasterPw;
    const tc = helloTotpCode.trim() || null;
    setHelloMasterPw("");
    setHelloTotpCode("");
    setHelloBusy(true);
    try {
      const next = await api.enableWindowsHello(pw, tc, helloModalRequireLaunch);
      setHelloStatus(next);
      setHelloRequireLaunch(next.require_master_on_launch);
      setHelloEnableOpen(false);
      await onRefreshAll();
      onToast("Windows Hello fast-unlock enabled (DPAPI user-scoped)");
    } catch (err) {
      onToast(String(err), "error");
    } finally {
      setHelloBusy(false);
    }
  };

  const handleDisableWindowsHello = async () => {
    if (helloBusy) return;
    setHelloBusy(true);
    try {
      const next = await api.disableWindowsHello();
      setHelloStatus(next);
      await onRefreshAll();
      onToast("Windows Hello disabled and hello.bin removed");
    } catch (err) {
      onToast(String(err), "error");
    } finally {
      setHelloBusy(false);
    }
  };

  const handleToggleHelloLaunchRule = async (requireOnLaunch: boolean) => {
    // Weakening launch policy (true -> false) requires Master Password (+ TOTP if active) in Rust
    if (!requireOnLaunch && settings.windows_hello_require_master_on_launch) {
      setHelloPolicyPw("");
      setHelloPolicyTotp("");
      setHelloPolicyModalOpen(true);
      return;
    }
    setHelloRequireLaunch(requireOnLaunch);
    try {
      await api.updateSettings(
        {
          ...settings,
          windows_hello_require_master_on_launch: requireOnLaunch,
        },
        null,
        null,
      );
      const next = await api.getWindowsHelloStatus();
      setHelloStatus(next);
      await onRefreshAll();
      onToast("Fresh app launches will require Master Password");
    } catch (err) {
      setHelloRequireLaunch(settings.windows_hello_require_master_on_launch);
      onToast(String(err), "error");
    }
  };

  const handleConfirmWeakenHelloPolicy = async (e: FormEvent) => {
    e.preventDefault();
    if (helloPolicyBusy || !helloPolicyPw) return;
    const pw = helloPolicyPw;
    const tc = helloPolicyTotp.trim() || null;
    setHelloPolicyPw("");
    setHelloPolicyTotp("");
    setHelloPolicyBusy(true);
    try {
      await api.updateSettings(
        {
          ...settings,
          windows_hello_require_master_on_launch: false,
        },
        pw,
        tc,
      );
      setHelloPolicyModalOpen(false);
      const next = await api.getWindowsHelloStatus();
      setHelloStatus(next);
      setHelloRequireLaunch(false);
      await onRefreshAll();
      onToast("Windows Hello allowed immediately on fresh app launches");
    } catch (err) {
      onToast(String(err), "error");
    } finally {
      setHelloPolicyBusy(false);
    }
  };

  // --- PIN Quick-Unlock Handlers ---

  const handleEnablePinUnlock = async (e: FormEvent) => {
    e.preventDefault();
    setPinError(null);
    const trimmedPin = pinValue.trim();
    const trimmedConfirm = pinConfirm.trim();
    if (trimmedPin.length < 4 || trimmedPin.length > 32) {
      setPinError("PIN must be between 4 and 32 non-whitespace characters.");
      return;
    }
    if (trimmedPin !== trimmedConfirm) {
      setPinError("PIN entries do not match.");
      return;
    }
    const mp = pinMasterPw;
    const tc = pinTotpCode.trim() || null;
    const pv = trimmedPin;
    setPinMasterPw("");
    setPinTotpCode("");
    setPinValue("");
    setPinConfirm("");
    setPinBusy(true);
    try {
      const next = await api.enablePinUnlock(
        mp,
        tc,
        pv,
        pinRequireLaunch,
        pinMaxAttempts,
      );
      setPinStatus(next);
      setPinEnableOpen(false);
      await onRefreshAll();
      onToast(
        `PIN Quick-Unlock enabled (auto-wipes after ${next.max_attempts} wrong attempts)`,
      );
    } catch (err) {
      setPinError(String(err));
      onToast(String(err), "error");
    } finally {
      setPinBusy(false);
    }
  };

  const handleDisablePinUnlock = async () => {
    setPinBusy(true);
    try {
      const next = await api.disablePinUnlock();
      setPinStatus(next);
      await onRefreshAll();
      onToast("PIN Quick-Unlock disabled and pin.bin shredded");
    } catch (err) {
      onToast(String(err), "error");
    } finally {
      setPinBusy(false);
    }
  };

  // --- Full .ivbackup Bundle & Safe Restore Handlers ---

  const handleStartFullBackup = async () => {
    if (backupBusy) return;
    try {
      const dest = await api.pickSaveFile(
        "Save Full Encrypted IronVault Backup (.ivbackup)",
        `IronVault-Backup-${new Date().toISOString().slice(0, 10)}.ivbackup`,
        "IronVault Full Backup",
        ["ivbackup"],
      );
      if (!dest) return;
      setBackupMasterPw("");
      setBackupTotpCode("");
      setBackupCustomPw("");
      setBackupUseSeparatePw(false);
      setBackupDestPath(dest);
    } catch (err) {
      onToast(String(err), "error");
    }
  };

  const handleCreateFullBackup = async (e: FormEvent) => {
    e.preventDefault();
    if (!backupDestPath || backupBusy) return;
    if (backupUseSeparatePw && Array.from(backupCustomPw).length < 12) {
      onToast("Backup passphrase must be at least 12 characters", "error");
      return;
    }
    const mp = backupMasterPw;
    const tc = backupTotpCode.trim() || null;
    const bp = backupUseSeparatePw ? backupCustomPw : null;
    const dest = backupDestPath;
    setBackupMasterPw("");
    setBackupTotpCode("");
    setBackupCustomPw("");

    setBackupBusy(true);
    try {
      const res = await api.createFullBackup(mp, tc, bp, dest);
      setBackupDestPath(null);
      setBackupUseSeparatePw(false);
      onToast(
        `Saved encrypted .ivbackup (${res.total_files} files, sha256:${res.sha256.slice(0, 10)}…)`,
      );
    } catch (err) {
      onToast(String(err), "error");
    } finally {
      setBackupBusy(false);
      setBackupProgress(null);
    }
  };

  const handlePickRestoreBackup = async () => {
    if (restoreBusy) return;
    try {
      const p = await api.pickOpenFile(
        "Select IronVault Backup Bundle (.ivbackup)",
        "IronVault Full Backup",
        ["ivbackup"],
      );
      if (p) {
        setRestoreModalPath(p);
        setRestorePassphrase("");
        setRestoreMasterPw("");
        setRestoreTotpCode("");
      }
    } catch (err) {
      onToast(String(err), "error");
    }
  };

  const handleExecuteRestore = async (e: FormEvent) => {
    e.preventDefault();
    if (!restoreModalPath || !restorePassphrase || restoreBusy) return;
    if (status.vault_exists && !restoreMasterPw) {
      onToast("Current Master Password is required to overwrite the active vault", "error");
      return;
    }
    const bp = restorePassphrase;
    const mp = status.vault_exists ? restoreMasterPw : null;
    const tc = status.totp_required ? restoreTotpCode.trim() || null : null;
    setRestorePassphrase("");
    setRestoreMasterPw("");
    setRestoreTotpCode("");
    setRestoreBusy(true);
    try {
      await api.restoreFullBackup(restoreModalPath, bp, mp, tc);
      setRestoreModalPath(null);
      await onRefreshAll();
      // Note: App.tsx displays the single authoritative toast upon receiving `vault-locked: backup_restored`.
    } catch (err) {
      onToast(String(err), "error");
    } finally {
      setRestoreBusy(false);
      setBackupProgress(null);
    }
  };

  // --- Chrome / Edge CSV Preview & Commit ---

  const handleStartChromeCsvImport = async () => {
    try {
      const p = await api.pickOpenFile(
        "Import Chrome / Microsoft Edge Password CSV",
        "Chrome / Edge CSV",
        ["csv"],
      );
      if (!p) return;
      const preview = await api.previewChromeEdgeCsv(p);
      setChromeCsvPath(p);
      setChromePreview(preview);
      setChromeDupMode("skip");
      setChromeFolderName("Imported from Chrome/Edge");
      setChromeShredCsv(false); // MUST always default to unchecked on open
    } catch (err) {
      onToast(String(err), "error");
    }
  };

  const handleCommitChromeCsv = async () => {
    if (!chromeCsvPath) return;
    const shouldShred = chromeShredCsv;
    setChromeBusy(true);
    try {
      const res = await api.commitChromeEdgeCsv(
        chromeCsvPath,
        chromeDupMode,
        chromeFolderName.trim() || null,
        shouldShred,
      );
      setChromeCsvPath(null);
      setChromePreview(null);
      setChromeShredCsv(false);
      await onRefreshAll();
      const writtenCount = res.imported_new + res.overwritten;
      const detailsSuffix =
        res.overwritten > 0 || res.skipped_duplicates > 0
          ? ` (${res.imported_new} new, ${res.overwritten} overwritten, ${res.skipped_duplicates} duplicates skipped)`
          : undefined;
      setCsvImportBanner({
        importedCount: writtenCount,
        detailsSuffix,
        sourceFilename: res.source_filename,
        sourcePath: res.source_path,
        shredRequested: res.shred_requested,
        csvDeleted: res.csv_deleted,
        deleteError: res.delete_error,
        canRetryDelete: res.shred_requested && !res.csv_deleted && writtenCount > 0,
      });
      if (res.shred_requested && res.csv_deleted) {
        onToast(
          `Imported ${writtenCount} credentials and permanently shredded ${res.source_filename}`,
        );
      } else if (res.shred_requested && res.delete_error) {
        onToast(
          `Imported ${writtenCount} credentials, but could not delete ${res.source_filename}`,
          "error",
        );
      } else {
        onToast(
          `Chrome/Edge import complete: ${res.imported_new} added, ${res.overwritten} overwritten, ${res.skipped_duplicates} duplicates skipped`,
        );
      }
    } catch (err) {
      onToast(String(err), "error");
    } finally {
      setChromeBusy(false);
    }
  };

  const handleRetryShredCsv = async () => {
    if (!csvImportBanner) return;
    setRetryingShred(true);
    try {
      await api.retryShredCsv(csvImportBanner.sourcePath);
      setCsvImportBanner({
        ...csvImportBanner,
        csvDeleted: true,
        deleteError: null,
        canRetryDelete: false,
      });
      onToast(`Permanently shredded and deleted ${csvImportBanner.sourceFilename}`);
    } catch (err) {
      setCsvImportBanner({
        ...csvImportBanner,
        deleteError: String(err),
      });
      onToast(String(err), "error");
    } finally {
      setRetryingShred(false);
    }
  };

  const handleConfirmToggleScreenShield = async (e: FormEvent) => {
    e.preventDefault();
    if (shieldBusy || !shieldReauthPw) return;
    const pw = shieldReauthPw;
    const tc = shieldTotpCode.trim() || null;
    setShieldReauthPw("");
    setShieldTotpCode("");
    setShieldBusy(true);
    try {
      await api.updateSettings(
        {
          ...settings,
          screen_shield_enabled: !settings.screen_shield_enabled,
        },
        pw,
        tc,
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
    } finally {
      setShieldBusy(false);
    }
  };

  // --- Google Authenticator 2FA Handlers ---

  const resetTotpFlowState = () => {
    setTotpStep("idle");
    setTotpInit(null);
    setTotpReauthPw("");
    setTotpVerifyCode("");
    setTotpError(null);
  };

  const handleStartTotpEnroll = async (e: FormEvent) => {
    e.preventDefault();
    if (totpBusy) return;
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
    if (totpBusy) return;
    setTotpError(null);
    setTotpBusy(true);
    const code = totpVerifyCode.trim();
    setTotpVerifyCode("");
    try {
      const res = await api.confirmTotpSetup(code);
      resetTotpFlowState();
      onShowRecoveryCodes(res.recovery_codes, "Save Your 8 Emergency Recovery Codes");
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
    if (totpBusy) return;
    setTotpError(null);
    const pw = totpReauthPw;
    const code = totpVerifyCode.trim();
    setTotpReauthPw("");
    setTotpVerifyCode("");
    setTotpBusy(true);
    try {
      await api.disableTotp(pw, code);
      resetTotpFlowState();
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
    if (totpBusy) return;
    setTotpError(null);
    const pw = totpReauthPw;
    const tc = totpVerifyCode.trim() || null;
    setTotpReauthPw("");
    setTotpVerifyCode("");
    setTotpBusy(true);
    try {
      const codes = await api.regenerateRecoveryCodes(pw, tc);
      resetTotpFlowState();
      onShowRecoveryCodes(codes, "Save Your 8 New Emergency Recovery Codes");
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
    if (mpBusy) return;
    if (Array.from(newMasterPw).length < 12) {
      onToast("New Master Password must be at least 12 characters", "error");
      return;
    }
    if (newMasterPw !== confirmNewMasterPw) {
      onToast("New Master Passwords do not match", "error");
      return;
    }
    if (kfMode === "set" && !kfPath.trim()) {
      onToast("Select or generate a Keyfile first, or change the Keyfile option", "error");
      return;
    }
    const cur = curMasterPw;
    const next = newMasterPw;
    const tc = status.totp_required ? mpTotpCode.trim() || null : null;
    setCurMasterPw("");
    setMpTotpCode("");
    setNewMasterPw("");
    setConfirmNewMasterPw("");
    setMpBusy(true);
    try {
      await api.changeMasterPassword(cur, next, kfMode, kfMode === "set" ? kfPath : null, tc);
      setKfMode("keep");
      setKfPath("");
      await onRefreshAll();
      // Refresh Windows Hello & PIN statuses (rotating Master Password invalidates/updates quick-unlock blobs)
      const [nextHello, nextPin] = await Promise.all([
        api.getWindowsHelloStatus().catch(() => null),
        api.getPinStatus().catch(() => null),
      ]);
      if (nextHello) {
        setHelloStatus(nextHello);
        setHelloRequireLaunch(nextHello.require_master_on_launch);
      }
      if (nextPin) {
        setPinStatus(nextPin);
        setPinRequireLaunch(nextPin.require_master_on_launch);
      }
      onToast("Master Password & VaultKey re-encrypted cleanly with fresh Argon2id salt");
    } catch (err) {
      onToast(String(err), "error");
    } finally {
      setMpBusy(false);
    }
  };

  // --- Import / Export ---

  const handleImport = async (
    format: "bitwarden_json" | "bitwarden_csv" | "keepass_csv" | "ironvault_protected_json",
  ) => {
    if (importBusy) return;
    const ext =
      format === "bitwarden_json" || format === "ironvault_protected_json" ? ["json"] : ["csv"];
    const label =
      format === "bitwarden_json"
        ? "Bitwarden JSON"
        : format === "bitwarden_csv"
          ? "Bitwarden CSV"
          : format === "ironvault_protected_json"
            ? "IronVault Protected JSON"
            : "KeePass / KeePassXC CSV";
    setImportBusy(true);
    try {
      const path = await api.pickOpenFile(`Import ${label}`, label, ext);
      if (!path) return;
      if (format === "ironvault_protected_json") {
        setProtectedJsonPw("");
        setProtectedJsonModalPath(path);
        return;
      }
      if (format === "bitwarden_json") {
        const res = await api.importFromFile(format, path, false);
        await onRefreshAll();
        onToast(`Imported ${res.imported_count} item(s) from ${label} into encrypted vault`);
        return;
      }
      // For CSV importers, open Pre-Import Confirmation with opt-in shred checkbox (unchecked by default)
      const itemCount = await api.previewGenericCsvImport(format, path);
      const filename = path.split(/[\\/]/).pop() || "import.csv";
      setGenericShredCsv(false); // MUST always default to unchecked on open
      setGenericCsvModal({
        format,
        label,
        filePath: path,
        filename,
        itemCount,
      });
    } catch (err) {
      onToast(String(err), "error");
    } finally {
      setImportBusy(false);
    }
  };

  const handleCommitProtectedJson = async (e: FormEvent) => {
    e.preventDefault();
    if (!protectedJsonModalPath || !protectedJsonPw || protectedJsonBusy) return;
    const path = protectedJsonModalPath;
    const pw = protectedJsonPw;
    setProtectedJsonPw("");
    setProtectedJsonBusy(true);
    try {
      const res = await api.importFromFile("ironvault_protected_json", path, false, pw);
      setProtectedJsonModalPath(null);
      await onRefreshAll();
      onToast(`Decrypted and imported ${res.imported_count} item(s) from IronVault Protected JSON`);
    } catch (err) {
      onToast(String(err), "error");
    } finally {
      setProtectedJsonBusy(false);
    }
  };

  const handleCommitGenericCsv = async () => {
    if (!genericCsvModal) return;
    const modal = genericCsvModal;
    const shouldShred = genericShredCsv;
    setGenericCsvBusy(true);
    try {
      const res = await api.importFromFile(modal.format, modal.filePath, shouldShred);
      setGenericCsvModal(null);
      setGenericShredCsv(false);
      await onRefreshAll();
      setCsvImportBanner({
        importedCount: res.imported_count,
        sourceFilename: res.source_filename,
        sourcePath: res.source_path,
        shredRequested: res.shred_requested,
        csvDeleted: res.csv_deleted,
        deleteError: res.delete_error,
        canRetryDelete: res.shred_requested && !res.csv_deleted && res.imported_count > 0,
      });
      if (res.shred_requested && res.csv_deleted) {
        onToast(
          `Imported ${res.imported_count} credentials and permanently shredded ${res.source_filename}`,
        );
      } else if (res.shred_requested && res.delete_error) {
        onToast(
          `Imported ${res.imported_count} credentials, but could not delete ${res.source_filename}`,
          "error",
        );
      } else {
        onToast(`Imported ${res.imported_count} credentials from ${modal.label} into encrypted vault`);
      }
    } catch (err) {
      onToast(String(err), "error");
    } finally {
      setGenericCsvBusy(false);
    }
  };

  const handleStartExport = async (kind: "vault" | "json") => {
    if (exportBusy) return;
    try {
      const dest =
        kind === "vault"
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
      if (!dest) return;
      setExportMasterPw("");
      setExportTotpCode("");
      setExportFilePw("");
      setExportModal({ kind, destPath: dest });
    } catch (err) {
      onToast(String(err), "error");
    }
  };

  const handleExecuteExport = async (e: FormEvent) => {
    e.preventDefault();
    if (!exportModal || exportBusy) return;
    if (exportModal.kind === "json" && Array.from(exportFilePw).length < 12) {
      onToast("Export encryption password must be at least 12 characters", "error");
      return;
    }
    const mp = exportMasterPw;
    const tc = exportTotpCode.trim() || null;
    const ep = exportFilePw;
    const { kind, destPath } = exportModal;
    setExportMasterPw("");
    setExportTotpCode("");
    setExportFilePw("");

    setExportBusy(true);
    try {
      if (kind === "vault") {
        await api.exportVaultBackup(mp, tc, destPath);
        onToast("Encrypted .vault backup saved cleanly");
      } else {
        await api.exportProtectedJson(mp, tc, ep, destPath);
        onToast("Password-protected AES-256-GCM JSON export saved");
      }
      setExportModal(null);
    } catch (err) {
      onToast(String(err), "error");
    } finally {
      setExportBusy(false);
    }
  };

  const chromeImportCount = chromePreview
    ? chromeDupMode === "skip"
      ? chromePreview.new_rows
      : chromePreview.valid_rows
    : 0;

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
                  disabled={totpBusy}
                  onClick={resetTotpFlowState}
                  className="rounded-lg border border-zinc-700 px-3 py-2 text-xs text-zinc-400 hover:text-zinc-200 disabled:opacity-50 cursor-pointer"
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
                        disabled={totpBusy}
                        onClick={async () => {
                          try {
                            await api.cancelTotpSetup();
                          } catch {}
                          resetTotpFlowState();
                        }}
                        className="rounded-lg border border-zinc-700 px-3 py-2 text-xs text-zinc-400 disabled:opacity-50 cursor-pointer"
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
                  disabled={totpBusy}
                  onClick={resetTotpFlowState}
                  className="rounded-lg border border-zinc-700 px-3 py-1.5 text-xs text-zinc-400 disabled:opacity-50 cursor-pointer"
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
                Re-enter your Master Password{status.totp_required ? " and a live 6-digit 2FA code" : ""} to invalidate all old recovery codes and generate 8 new ones:
              </p>
              <div className="flex flex-wrap gap-2">
                <input
                  type="password"
                  value={totpReauthPw}
                  onChange={(e) => setTotpReauthPw(e.target.value)}
                  placeholder="Master Password"
                  className="flex-1 min-w-[160px] rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2 font-mono text-xs text-zinc-100"
                />
                {status.totp_required && (
                  <input
                    type="text"
                    value={totpVerifyCode}
                    onChange={(e) => setTotpVerifyCode(e.target.value)}
                    placeholder="6-digit 2FA code"
                    className="w-40 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2 font-mono text-xs text-cyan-300"
                  />
                )}
                <button
                  type="submit"
                  disabled={
                    totpBusy ||
                    !totpReauthPw ||
                    (status.totp_required && totpVerifyCode.trim().length < 6)
                  }
                  className="rounded-lg bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
                >
                  Generate 8 New Codes
                </button>
                <button
                  type="button"
                  disabled={totpBusy}
                  onClick={resetTotpFlowState}
                  className="rounded-lg border border-zinc-700 px-3 py-2 text-xs text-zinc-400 disabled:opacity-50 cursor-pointer"
                >
                  Cancel
                </button>
              </div>
              {totpError && <p className="text-xs text-red-400">{totpError}</p>}
            </form>
          )}
        </section>

        {/* 1B. Windows Hello Fast-Unlock */}
        <section className="rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5 space-y-4">
          <div className="flex items-start justify-between gap-4">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-indigo-500/30 bg-indigo-500/10">
                <Fingerprint className="h-5 w-5 text-indigo-400" />
              </div>
              <div>
                <h2 className="text-sm font-semibold text-zinc-100">
                  Windows Hello Unlock (Fingerprint / Face / PIN)
                </h2>
                <p className="text-xs text-zinc-400">
                  {helloStatus?.availability_message ?? "Checking Windows Hello availability…"}
                </p>
              </div>
            </div>
            <span
              className={`shrink-0 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
                helloStatus?.enabled_for_vault
                  ? "border-indigo-500/40 bg-indigo-500/10 text-indigo-300"
                  : "border-zinc-700 bg-zinc-800 text-zinc-400"
              }`}
            >
              {helloStatus?.enabled_for_vault ? "Enabled" : "Disabled"}
            </span>
          </div>

          <div className="rounded-xl border border-zinc-800/90 bg-zinc-950/60 p-3 text-[11px] text-zinc-400 leading-relaxed">
            <strong className="text-zinc-200">Honest Security Note:</strong> Windows Hello wraps an unlock key using
            current-user Windows DPAPI (<code className="font-mono text-zinc-300">hello.bin</code>) for daily
            convenience. Your <strong className="text-zinc-200">Master Password</strong> remains the true cryptographic
            root of trust and is always required for changing security settings, exporting backups, and per-item
            re-prompt protection.
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-zinc-800/80 pt-3">
            <label className="flex items-center gap-2 text-xs text-zinc-300 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={helloRequireLaunch}
                onChange={(e) => void handleToggleHelloLaunchRule(e.target.checked)}
                className="h-3.5 w-3.5 accent-indigo-500 cursor-pointer"
              />
              <span>Require Master Password on fresh app launch (Hello for quick re-unlocks)</span>
            </label>

            {helloStatus?.enabled_for_vault ? (
              <button
                type="button"
                disabled={helloBusy}
                onClick={() => void handleDisableWindowsHello()}
                className="rounded-lg border border-red-900/70 bg-red-950/40 px-3 py-1.5 text-xs font-medium text-red-300 hover:bg-red-900/50 cursor-pointer"
              >
                Disable Windows Hello
              </button>
            ) : (
              <button
                type="button"
                disabled={helloBusy || !helloStatus?.available}
                onClick={() => {
                  setHelloModalRequireLaunch(helloRequireLaunch);
                  setHelloMasterPw("");
                  setHelloTotpCode("");
                  setHelloEnableOpen(true);
                }}
                className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-500 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-indigo-400 disabled:opacity-40 cursor-pointer"
              >
                <Fingerprint className="h-3.5 w-3.5" />
                Enable Windows Hello
              </button>
            )}
          </div>
        </section>

        {/* 1B-2. PIN Quick-Unlock (With Strict Auto-Wipe Limit) */}
        <section className="rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5 space-y-4">
          <div className="flex items-start justify-between gap-4">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-emerald-500/30 bg-emerald-500/10">
                <Hash className="h-5 w-5 text-emerald-400" />
              </div>
              <div>
                <h2 className="text-sm font-semibold text-zinc-100">
                  PIN Quick-Unlock (With Strict Auto-Wipe Limit)
                </h2>
                <p className="text-xs text-zinc-400">
                  Fast local unlock for PCs without Windows Hello (or without OS biometrics). Automatically destroys itself after too many wrong tries.
                </p>
              </div>
            </div>
            <span
              className={`shrink-0 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
                pinStatus?.enabled_for_vault
                  ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                  : "border-zinc-700 bg-zinc-800 text-zinc-400"
              }`}
            >
              {pinStatus?.enabled_for_vault
                ? `Enabled (${pinStatus.remaining_attempts}/${pinStatus.max_attempts} tries left)`
                : "Disabled"}
            </span>
          </div>

          <div className="rounded-xl border border-zinc-800/90 bg-zinc-950/60 p-3 text-[11px] text-zinc-400 leading-relaxed">
            <strong className="text-zinc-200">How Auto-Wipe Works:</strong> Your PIN wraps the vault key with{" "}
            <strong className="text-zinc-200">Argon2id + AES-256-GCM</strong> in a local{" "}
            <code className="font-mono text-zinc-300">pin.bin</code> file. Every wrong PIN attempt is tracked on disk across restarts; once{" "}
            <strong className="text-zinc-200">{pinStatus?.max_attempts ?? 5} failed attempts</strong> are reached,{" "}
            <code className="font-mono text-zinc-300">pin.bin</code> is overwritten with random bytes and permanently deleted, falling back safely to your full Master Password.
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-zinc-800/80 pt-3">
            <div className="text-xs text-zinc-400">
              {pinStatus?.enabled_for_vault ? (
                <span>
                  Auto-wipes after <strong className="text-zinc-200">{pinStatus.max_attempts}</strong> wrong attempts •{" "}
                  {pinStatus.require_master_on_launch
                    ? "Master Password required on fresh app launch"
                    : "PIN allowed immediately on fresh app launch"}
                </span>
              ) : (
                <span>Not configured. Uses 4–32 character local PIN with Argon2id hardening.</span>
              )}
            </div>

            <div className="flex items-center gap-2">
              {pinStatus?.enabled_for_vault && (
                <button
                  type="button"
                  disabled={pinBusy}
                  onClick={() => void handleDisablePinUnlock()}
                  className="rounded-lg border border-red-900/70 bg-red-950/40 px-3 py-1.5 text-xs font-medium text-red-300 hover:bg-red-900/50 cursor-pointer"
                >
                  Disable &amp; Wipe PIN
                </button>
              )}
              <button
                type="button"
                disabled={pinBusy}
                onClick={() => {
                  setPinError(null);
                  setPinEnableOpen(true);
                }}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3.5 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-emerald-400 disabled:opacity-40 cursor-pointer"
              >
                <Hash className="h-3.5 w-3.5" />
                {pinStatus?.enabled_for_vault ? "Change PIN & Policy" : "Set Up PIN"}
              </button>
            </div>
          </div>
        </section>

        {/* 1C. Offline Browser Extension Bridge (Chrome / Edge / Brave / Firefox) */}
        <section className="rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5 space-y-4">
          <div className="flex items-start justify-between gap-4">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-500/30 bg-cyan-500/10">
                <Globe className="h-5 w-5 text-cyan-400" />
              </div>
              <div>
                <h2 className="text-sm font-semibold text-zinc-100">
                  Local Browser Extension (Chrome / Edge / Firefox)
                </h2>
                <p className="text-xs text-zinc-400">
                  100% offline Windows Native Messaging pipes + AES-256-GCM pairing — zero cloud, zero open TCP ports.
                </p>
              </div>
            </div>
            <span
              className={`shrink-0 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
                browserEnabled
                  ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                  : "border-zinc-700 bg-zinc-800 text-zinc-400"
              }`}
            >
              {browserEnabled ? "Bridge ON" : "Bridge OFF"}
            </span>
          </div>

          <label className="flex items-center justify-between rounded-xl border border-zinc-800 bg-zinc-950/70 px-3.5 py-2.5 text-xs cursor-pointer select-none">
            <span className="text-zinc-200 font-medium">
              Enable Local Browser Extension Bridge (autofill logins, cards, identities, 2FA &amp; save prompt)
            </span>
            <input
              type="checkbox"
              checked={browserEnabled}
              disabled={savingSettings}
              onChange={(e) => void handleToggleBrowserIntegration(e.target.checked)}
              className="h-4 w-4 accent-cyan-500 cursor-pointer"
            />
          </label>

          {/* Native Messaging Host Registration Status */}
          <div className="rounded-xl border border-zinc-800/90 bg-zinc-950/60 p-3.5 space-y-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="font-medium text-zinc-200 flex items-center gap-1.5">
                <Link2 className="h-3.5 w-3.5 text-cyan-400" />
                Windows Native Messaging Host Status (HKCU — No Admin Needed)
              </div>
              <div className="flex flex-wrap gap-1.5 text-[10px]">
                {(
                  [
                    ["Chrome", browserHostStatus?.chrome_registered],
                    ["Edge", browserHostStatus?.edge_registered],
                    ["Brave", browserHostStatus?.brave_registered],
                    ["Firefox", browserHostStatus?.firefox_registered],
                  ] as const
                ).map(([label, ok]) => (
                  <span
                    key={label}
                    className={`rounded-full border px-2 py-0.5 font-medium ${
                      ok
                        ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                        : "border-zinc-700 bg-zinc-900 text-zinc-500"
                    }`}
                  >
                    {label}: {ok ? "Registered" : "Not set"}
                  </span>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2 text-[11px] text-zinc-400">
              <div className="rounded-lg border border-zinc-800 bg-zinc-900/60 px-2.5 py-1.5">
                <span className="text-zinc-500 block">Fixed Chrome / Edge Extension ID</span>
                <code className="font-mono text-zinc-200 selectable">
                  {browserHostStatus?.chromium_extension_id ?? "jbhaijcndmfbikgfbkbbolahdafegefj"}
                </code>
              </div>
              <div className="rounded-lg border border-zinc-800 bg-zinc-900/60 px-2.5 py-1.5">
                <span className="text-zinc-500 block">Firefox Add-on ID</span>
                <code className="font-mono text-zinc-200 selectable">
                  {browserHostStatus?.firefox_addon_id ?? "ironvault-browser@ironvault.local"}
                </code>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <input
                type="text"
                value={extraExtIdInput}
                onChange={(e) => setExtraExtIdInput(e.target.value)}
                placeholder="Optional extra unpacked Chromium Extension IDs (comma-separated)"
                className="flex-1 min-w-[220px] rounded-lg border border-zinc-700 bg-zinc-900 px-2.5 py-1.5 font-mono text-[11px] text-zinc-200 focus:border-cyan-500 focus:outline-none"
              />
              <button
                type="button"
                disabled={browserBusy}
                onClick={() => void handleInstallBrowserHosts()}
                className="rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
              >
                {browserBusy ? "Working…" : "Register Browser Hosts"}
              </button>
              <button
                type="button"
                disabled={browserBusy}
                onClick={() => void handleUninstallBrowserHosts()}
                className="rounded-lg border border-zinc-700 bg-zinc-900 px-2.5 py-1.5 text-xs text-zinc-300 hover:bg-zinc-800 cursor-pointer"
              >
                Unregister
              </button>
            </div>

            <p className="text-[11px] text-zinc-500 leading-relaxed">
              <strong>Setup:</strong> 1) Enable the bridge above and click <strong>Register Browser Hosts</strong>.
              2) In Chrome or Edge, open <code className="font-mono text-zinc-300">chrome://extensions</code> (or{" "}
              <code className="font-mono text-zinc-300">edge://extensions</code>), enable <em>Developer mode</em>, and
              click <strong>Load unpacked</strong> on the <code className="font-mono text-zinc-300">browser-extension/</code> folder
              (in Firefox, load <code className="font-mono text-zinc-300">manifest.firefox.json</code> in{" "}
              <code className="font-mono text-zinc-300">about:debugging</code>).
              3) Click the IronVault extension icon and click <strong>Pair with IronVault</strong>.
            </p>
          </div>

          {/* Paired Browser Extensions List */}
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <div className="text-xs font-medium text-zinc-300">
                Paired Browser Extensions ({pairedClients.length})
              </div>
              <button
                type="button"
                onClick={() =>
                  void api
                    .getPairedBrowserClients()
                    .then(setPairedClients)
                    .catch(() => {})
                }
                className="inline-flex items-center gap-1 text-[11px] text-cyan-400 hover:text-cyan-300 cursor-pointer"
              >
                <RefreshCw className="h-3 w-3" />
                Refresh
              </button>
            </div>
            {pairedClients.length === 0 ? (
              <div className="rounded-lg border border-dashed border-zinc-800 px-3 py-2.5 text-[11px] text-zinc-500">
                No browser extensions paired yet. Pairing requires approving a 6-digit verification code in IronVault.
              </div>
            ) : (
              <div className="space-y-1.5">
                {pairedClients.map((c) => (
                  <div
                    key={c.client_id}
                    className="flex items-center justify-between gap-3 rounded-lg border border-zinc-800 bg-zinc-950/70 px-3 py-2 text-xs"
                  >
                    <div className="min-w-0">
                      <div className="font-medium text-zinc-200 truncate">
                        {c.name}{" "}
                        <span className="ml-1 rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-[10px] text-zinc-400">
                          {c.browser}
                        </span>
                      </div>
                      <div className="text-[10px] text-zinc-500">
                        Paired {new Date(c.paired_at).toLocaleDateString()} • Last used{" "}
                        {new Date(c.last_used_at).toLocaleString()}
                      </div>
                    </div>
                    <button
                      type="button"
                      disabled={browserBusy}
                      onClick={() => void handleRevokeBrowserClient(c.client_id, c.name)}
                      className="shrink-0 rounded-lg border border-red-900/70 bg-red-950/40 px-2.5 py-1 text-[11px] font-medium text-red-300 hover:bg-red-900/50 cursor-pointer"
                    >
                      Revoke
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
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
                disabled={savingSettings}
                onChange={(e) => {
                  const next = Number(e.target.value);
                  setIdleSecs(next);
                  const mins = Math.round(next / 60);
                  void persistGeneralSettings(
                    { idle_timeout_secs: next },
                    `Idle auto-lock timeout set to ${mins} ${mins === 1 ? "minute" : "minutes"}`,
                    true,
                  );
                }}
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-zinc-100"
              >
                <option value={60}>1 minute</option>
                <option value={180}>3 minutes (default)</option>
                <option value={300}>5 minutes</option>
                <option value={600}>10 minutes</option>
                <option value={900}>15 minutes</option>
                <option value={1800}>30 minutes</option>
              </select>
              <p className="mt-1 text-[10px] text-zinc-500">
                Locks IronVault after this period of inactivity in IronVault (or system-wide idle). Saves immediately.
              </p>
            </div>

            <div>
              <label className="block text-zinc-400 mb-1.5">
                Clipboard Auto-Clear (Win+V Always Excluded)
              </label>
              <select
                value={clipSecs}
                disabled={savingSettings}
                onChange={(e) => {
                  const next = Number(e.target.value);
                  setClipSecs(next);
                  void persistGeneralSettings(
                    { clipboard_clear_secs: next },
                    `Clipboard auto-clear set to ${next} seconds`,
                    true,
                  );
                }}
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

            <div>
              <label className="block text-zinc-400 mb-1.5">Global Auto-Type Hotkey</label>
              <input
                type="text"
                value={autoTypeHotkey}
                onChange={(e) => setAutoTypeHotkey(e.target.value)}
                placeholder="Ctrl+Alt+A"
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100"
              />
            </div>

            <div>
              <label className="block text-zinc-400 mb-1.5">
                Auto-Type Inter-Keystroke Delay (ms)
              </label>
              <input
                type="number"
                min={5}
                max={200}
                value={autoTypeDelayMs}
                onChange={(e) => setAutoTypeDelayMs(Number(e.target.value))}
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100"
              />
            </div>

            <label className="flex items-center justify-between rounded-lg border border-zinc-800 bg-zinc-950/70 px-3.5 py-2 mt-5 cursor-pointer">
              <span className="text-zinc-300">Lock when minimizing to System Tray</span>
              <input
                type="checkbox"
                checked={lockOnTray}
                disabled={savingSettings}
                onChange={(e) => {
                  const next = e.target.checked;
                  setLockOnTray(next);
                  void persistGeneralSettings(
                    { lock_on_minimize_to_tray: next },
                    next
                      ? "Vault will now lock when minimized to System Tray"
                      : "Vault will stay unlocked when minimized to System Tray",
                    true,
                  );
                }}
                className="h-4 w-4 accent-cyan-500 cursor-pointer"
              />
            </label>

            <label className="col-span-2 flex items-center justify-between rounded-lg border border-zinc-800 bg-zinc-950/70 px-3.5 py-2.5 cursor-pointer">
              <span className="text-zinc-300">
                Record encrypted local Security & Access Log (unlocks, failed attempts, backups, re-prompts)
              </span>
              <input
                type="checkbox"
                checked={accessLogEnabled}
                disabled={savingSettings}
                onChange={(e) => {
                  const next = e.target.checked;
                  setAccessLogEnabled(next);
                  void persistGeneralSettings(
                    { access_log_enabled: next },
                    next ? "Encrypted local Access Log enabled" : "Encrypted local Access Log paused",
                    true,
                  );
                }}
                className="h-4 w-4 accent-cyan-500 cursor-pointer"
              />
            </label>
          </div>

          {/* Keyboard Shortcuts Reference */}
          <div className="rounded-xl border border-zinc-800/80 bg-zinc-950/60 p-3.5 space-y-2">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-zinc-200">
              <Keyboard className="h-3.5 w-3.5 text-cyan-400" />
              Keyboard Shortcuts Reference (Unlocked)
            </div>
            <div className="grid grid-cols-2 gap-x-6 gap-y-1.5 text-[11px] text-zinc-400">
              <div className="flex justify-between">
                <span>Search Vault</span>
                <kbd className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-zinc-200">Ctrl+K</kbd>
              </div>
              <div className="flex justify-between">
                <span>Lock Immediately</span>
                <kbd className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-zinc-200">Ctrl+L</kbd>
              </div>
              <div className="flex justify-between">
                <span>Navigate Item List</span>
                <kbd className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-zinc-200">↑ / ↓</kbd>
              </div>
              <div className="flex justify-between">
                <span>Copy Username / Email</span>
                <kbd className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-zinc-200">Ctrl+Shift+U</kbd>
              </div>
              <div className="flex justify-between">
                <span>Copy Password / Secret</span>
                <kbd className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-zinc-200">Ctrl+Shift+P</kbd>
              </div>
              <div className="flex justify-between">
                <span>Copy Live 2FA Code</span>
                <kbd className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-zinc-200">Ctrl+Shift+T</kbd>
              </div>
              <div className="flex justify-between">
                <span>Auto-Type Selected Login</span>
                <kbd className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-zinc-200">Ctrl+Shift+A</kbd>
              </div>
              <div className="flex justify-between">
                <span>Global Auto-Type Picker</span>
                <kbd className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-zinc-200">
                  {autoTypeHotkey || "Ctrl+Alt+A"}
                </kbd>
              </div>
            </div>
          </div>

          <div className="flex items-center justify-between pt-1">
            <span className="text-[11px] text-zinc-500">
              Windows Session Lock (`Win + L`), sleep/hibernate, and user switch ALWAYS auto-lock immediately.
            </span>
            <div className="flex items-center gap-2.5">
              {hasUnsavedGeneralSettings && (
                <span className="text-[11px] font-medium text-amber-300">Unsaved changes</span>
              )}
              <button
                type="button"
                disabled={savingSettings}
                onClick={() => void handleSaveGeneralSettings()}
                className={`rounded-lg border px-3.5 py-1.5 text-xs font-medium cursor-pointer ${
                  hasUnsavedGeneralSettings
                    ? "bg-cyan-500 border-cyan-400 text-zinc-950 font-semibold hover:bg-cyan-400"
                    : "bg-zinc-800 border-zinc-700 text-zinc-100 hover:bg-zinc-700"
                }`}
              >
                {savingSettings ? "Saving…" : "Save Preferences"}
              </button>
            </div>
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

            {status.totp_required && (
              <input
                type="text"
                value={mpTotpCode}
                onChange={(e) => setMpTotpCode(e.target.value)}
                placeholder="Live 6-digit Google Authenticator Code (required for Master Password rotation)"
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-cyan-300"
              />
            )}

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
                    disabled={mpBusy}
                    onClick={async () => {
                      try {
                        const p = await api.pickOpenFile("Select Keyfile");
                        if (p) setKfPath(p);
                      } catch (err) {
                        onToast(String(err), "error");
                      }
                    }}
                    className="rounded-lg border border-zinc-700 bg-zinc-800 px-2.5 py-1.5 text-zinc-200 disabled:opacity-50 cursor-pointer"
                  >
                    Browse…
                  </button>
                  <button
                    type="button"
                    disabled={mpBusy}
                    onClick={async () => {
                      try {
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
                      } catch (err) {
                        onToast(String(err), "error");
                      }
                    }}
                    className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-2.5 py-1.5 text-amber-300 disabled:opacity-50 cursor-pointer"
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
              disabled={
                mpBusy ||
                !curMasterPw ||
                !newMasterPw ||
                !confirmNewMasterPw ||
                (status.totp_required && mpTotpCode.trim().length < 6)
              }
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

          {/* Post-Import CSV Result Banner */}
          {csvImportBanner && (
            <div
              className={`rounded-xl border p-3.5 text-xs space-y-2 ${
                csvImportBanner.shredRequested && !csvImportBanner.csvDeleted
                  ? "border-amber-500/50 bg-amber-500/10 text-amber-100"
                  : "border-emerald-500/40 bg-emerald-500/10 text-emerald-100"
              }`}
            >
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-start gap-2">
                  {csvImportBanner.shredRequested && !csvImportBanner.csvDeleted ? (
                    <AlertTriangle className="h-4 w-4 text-amber-400 shrink-0 mt-0.5" />
                  ) : (
                    <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0 mt-0.5" />
                  )}
                  <div className="space-y-1">
                    {!csvImportBanner.shredRequested ? (
                      <p>
                        Imported <strong>{csvImportBanner.importedCount}</strong> credentials
                        {csvImportBanner.detailsSuffix ?? ""} and encrypted them to your vault. The
                        original{" "}
                        <code className="font-mono text-emerald-200">
                          {csvImportBanner.sourceFilename}
                        </code>{" "}
                        file was left untouched on disk.
                      </p>
                    ) : csvImportBanner.csvDeleted ? (
                      <>
                        <p>
                          Imported <strong>{csvImportBanner.importedCount}</strong> credentials
                          {csvImportBanner.detailsSuffix ?? ""}, encrypted to vault, and permanently
                          shredded and deleted{" "}
                          <code className="font-mono text-emerald-200">
                            {csvImportBanner.sourceFilename}
                          </code>
                          .
                        </p>
                        <p className="text-[11px] text-emerald-200/80">
                          Tip: If this CSV was saved inside a OneDrive-synced folder (such as
                          Desktop or Documents), remember to also empty OneDrive&apos;s cloud
                          recycle bin.
                        </p>
                      </>
                    ) : (
                      <>
                        <p>
                          Imported <strong>{csvImportBanner.importedCount}</strong> credentials
                          {csvImportBanner.detailsSuffix ?? ""} and encrypted them to your vault,
                          but{" "}
                          <code className="font-mono text-amber-200">
                            {csvImportBanner.sourceFilename}
                          </code>{" "}
                          could not be deleted.
                        </p>
                        {csvImportBanner.deleteError && (
                          <p className="text-[11px] text-amber-200/90">
                            Reason: {csvImportBanner.deleteError}
                          </p>
                        )}
                        {csvImportBanner.canRetryDelete && (
                          <div className="pt-1 flex items-center gap-2">
                            <button
                              type="button"
                              disabled={retryingShred}
                              onClick={() => void handleRetryShredCsv()}
                              className="inline-flex items-center gap-1.5 rounded-lg bg-amber-400 px-3 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-amber-300 disabled:opacity-50 cursor-pointer"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                              {retryingShred ? "Shredding CSV…" : "Retry Delete CSV Now"}
                            </button>
                            <span className="text-[11px] text-amber-200/80">
                              Close Excel, Notepad, or any app holding the file open, then retry.
                            </span>
                          </div>
                        )}
                      </>
                    )}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setCsvImportBanner(null)}
                  title="Dismiss notice"
                  className="rounded p-0.5 text-zinc-400 hover:text-zinc-100 cursor-pointer"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          )}

          <div className="grid grid-cols-2 gap-4">
            <div className="rounded-xl border border-zinc-800 bg-zinc-950/60 p-4 space-y-2.5">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-zinc-200">
                <Upload className="h-3.5 w-3.5 text-cyan-400" />
                Import From Browsers & Managers
              </div>
              <div className="flex flex-col gap-2">
                <button
                  type="button"
                  onClick={() => void handleStartChromeCsvImport()}
                  className="rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-2 text-left text-xs font-medium text-cyan-200 hover:bg-cyan-500/20 cursor-pointer"
                >
                  Import Chrome / Microsoft Edge CSV (Preview & Dedup)…
                </button>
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
                  disabled={importBusy}
                  onClick={() => void handleImport("keepass_csv")}
                  className="rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2 text-left text-xs text-zinc-200 hover:border-cyan-500/40 disabled:opacity-50 cursor-pointer"
                >
                  Import KeePass / KeePassXC CSV…
                </button>
                <button
                  type="button"
                  disabled={importBusy}
                  onClick={() => void handleImport("ironvault_protected_json")}
                  className="rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3 py-2 text-left text-xs font-medium text-emerald-200 hover:bg-emerald-500/20 disabled:opacity-50 cursor-pointer"
                >
                  Import IronVault Protected JSON…
                </button>
              </div>
            </div>

            <div className="rounded-xl border border-zinc-800 bg-zinc-950/60 p-4 space-y-2.5">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-zinc-200">
                <Archive className="h-3.5 w-3.5 text-emerald-400" />
                Full Backup Bundle & Restore
              </div>
              <p className="text-[11px] text-zinc-400">
                Bundles <code className="font-mono text-zinc-300">personal.vault</code> +{" "}
                <code className="font-mono text-zinc-300">media/</code> +{" "}
                <code className="font-mono text-zinc-300">attachments/</code> + SHA-256 manifest in one Argon2id + AES-256-GCM file.
              </p>
              <div className="flex flex-col gap-2 pt-1">
                <button
                  type="button"
                  disabled={backupBusy}
                  onClick={() => void handleStartFullBackup()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/50 bg-emerald-500/15 px-3 py-2 text-left text-xs font-semibold text-emerald-200 hover:bg-emerald-500/25 disabled:opacity-50 cursor-pointer"
                >
                  <Archive className="h-3.5 w-3.5" />
                  Create Full Encrypted Backup (.ivbackup)…
                </button>
                <button
                  type="button"
                  disabled={restoreBusy}
                  onClick={() => void handlePickRestoreBackup()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-left text-xs font-medium text-amber-200 hover:bg-amber-500/20 disabled:opacity-50 cursor-pointer"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  Verify & Restore from .ivbackup…
                </button>
                <button
                  type="button"
                  disabled={exportBusy}
                  onClick={() => void handleStartExport("vault")}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-left text-xs text-zinc-300 hover:border-cyan-500/40 disabled:opacity-50 cursor-pointer"
                >
                  <Download className="h-3.5 w-3.5" />
                  Export .vault File Only…
                </button>
                <button
                  type="button"
                  disabled={exportBusy}
                  onClick={() => void handleStartExport("json")}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-left text-xs text-zinc-300 hover:border-cyan-500/40 disabled:opacity-50 cursor-pointer"
                >
                  <Download className="h-3.5 w-3.5" />
                  Export Password-Protected JSON…
                </button>
              </div>
            </div>
          </div>
        </section>

        <footer className="rounded-xl border border-zinc-800/80 bg-zinc-900/30 px-4 py-3 flex items-center justify-between text-xs text-zinc-500">
          <span>IronVault v1.2.0 — Personal Offline Password Manager</span>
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
              Re-enter your Master Password{status.totp_required && settings.screen_shield_enabled ? " and 6-digit 2FA code" : ""} to update `SetWindowDisplayAffinity`.
            </p>
            <input
              type="password"
              value={shieldReauthPw}
              onChange={(e) => setShieldReauthPw(e.target.value)}
              placeholder="Master Password"
              autoFocus
              disabled={shieldBusy}
              className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100"
            />
            {status.totp_required && settings.screen_shield_enabled && (
              <input
                type="text"
                value={shieldTotpCode}
                onChange={(e) => setShieldTotpCode(e.target.value)}
                placeholder="Live 6-digit Google Authenticator Code"
                disabled={shieldBusy}
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-cyan-300"
              />
            )}
            <div className="flex justify-end gap-2">
              <button
                type="button"
                disabled={shieldBusy}
                onClick={() => {
                  setShieldModalOpen(false);
                  setShieldReauthPw("");
                  setShieldTotpCode("");
                }}
                className="rounded-lg border border-zinc-700 px-3 py-1.5 text-xs text-zinc-300 disabled:opacity-50 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={
                  shieldBusy ||
                  !shieldReauthPw ||
                  (status.totp_required && settings.screen_shield_enabled && shieldTotpCode.trim().length < 6)
                }
                className="rounded-lg bg-cyan-500 px-3.5 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
              >
                {shieldBusy ? "Verifying…" : "Confirm"}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Weakening Windows Hello Launch Policy Re-Auth Modal */}
      {helloPolicyModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
          <form
            onSubmit={handleConfirmWeakenHelloPolicy}
            className="w-full max-w-sm rounded-2xl border border-indigo-500/40 bg-zinc-900 p-5 space-y-4 shadow-2xl"
          >
            <div className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
              <Fingerprint className="h-4 w-4 text-indigo-400" />
              Allow Windows Hello on Fresh Launch?
            </div>
            <p className="text-xs text-zinc-400">
              Weakening launch protection requires verifying your Master Password
              {status.totp_required ? " and 6-digit 2FA code" : ""}.
            </p>
            <input
              type="password"
              value={helloPolicyPw}
              onChange={(e) => setHelloPolicyPw(e.target.value)}
              placeholder="Master Password"
              autoFocus
              disabled={helloPolicyBusy}
              className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100"
            />
            {status.totp_required && (
              <input
                type="text"
                value={helloPolicyTotp}
                onChange={(e) => setHelloPolicyTotp(e.target.value)}
                placeholder="Live 6-digit Google Authenticator Code"
                disabled={helloPolicyBusy}
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-cyan-300"
              />
            )}
            <div className="flex justify-end gap-2">
              <button
                type="button"
                disabled={helloPolicyBusy}
                onClick={() => {
                  setHelloPolicyModalOpen(false);
                  setHelloPolicyPw("");
                  setHelloPolicyTotp("");
                }}
                className="rounded-lg border border-zinc-700 px-3 py-1.5 text-xs text-zinc-300 disabled:opacity-50 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={
                  helloPolicyBusy ||
                  !helloPolicyPw ||
                  (status.totp_required && helloPolicyTotp.trim().length < 6)
                }
                className="rounded-lg bg-indigo-500 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-indigo-400 disabled:opacity-50 cursor-pointer"
              >
                {helloPolicyBusy ? "Verifying…" : "Confirm"}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Import IronVault Protected JSON Password Modal */}
      {protectedJsonModalPath && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
          <form
            onSubmit={handleCommitProtectedJson}
            className="w-full max-w-md rounded-2xl border border-emerald-500/40 bg-zinc-900 p-5 space-y-4 shadow-2xl"
          >
            <div className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
              <Upload className="h-4 w-4 text-emerald-400" />
              Import IronVault Protected JSON
            </div>
            <div className="truncate rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-[11px] text-zinc-400">
              {protectedJsonModalPath}
            </div>
            <input
              type="password"
              value={protectedJsonPw}
              onChange={(e) => setProtectedJsonPw(e.target.value)}
              placeholder="Export Encryption Password"
              autoFocus
              disabled={protectedJsonBusy}
              className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100"
            />
            <div className="flex justify-end gap-2">
              <button
                type="button"
                disabled={protectedJsonBusy}
                onClick={() => {
                  setProtectedJsonModalPath(null);
                  setProtectedJsonPw("");
                }}
                className="rounded-lg border border-zinc-700 px-3 py-1.5 text-xs text-zinc-300 disabled:opacity-50 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={protectedJsonBusy || !protectedJsonPw}
                className="rounded-lg bg-emerald-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-emerald-400 disabled:opacity-50 cursor-pointer"
              >
                {protectedJsonBusy ? "Decrypting & Importing…" : "Decrypt & Import"}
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
              {exportModal.kind === "vault"
                ? "Re-Verify to Export Encrypted .vault Backup"
                : "Re-Verify for Password-Protected JSON Export"}
            </h3>
            <div className="truncate rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-[11px] text-zinc-400">
              Destination: {exportModal.destPath}
            </div>
            <div className="space-y-3 text-xs">
              <input
                type="password"
                value={exportMasterPw}
                onChange={(e) => setExportMasterPw(e.target.value)}
                placeholder="Master Password"
                autoFocus
                disabled={exportBusy}
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100"
              />
              {status.totp_required && (
                <input
                  type="text"
                  value={exportTotpCode}
                  onChange={(e) => setExportTotpCode(e.target.value)}
                  placeholder="Live 6-digit Google Authenticator Code"
                  disabled={exportBusy}
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-cyan-300"
                />
              )}
              {exportModal.kind === "json" && (
                <input
                  type="password"
                  value={exportFilePw}
                  onChange={(e) => setExportFilePw(e.target.value)}
                  placeholder="Export Encryption Password (min 12 chars)"
                  disabled={exportBusy}
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100"
                />
              )}
            </div>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                disabled={exportBusy}
                onClick={() => {
                  setExportModal(null);
                  setExportMasterPw("");
                  setExportTotpCode("");
                  setExportFilePw("");
                }}
                className="rounded-lg border border-zinc-700 px-3 py-1.5 text-xs text-zinc-300 disabled:opacity-50 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={
                  exportBusy ||
                  !exportMasterPw ||
                  (status.totp_required && exportTotpCode.trim().length < 6) ||
                  (exportModal.kind === "json" && Array.from(exportFilePw).length < 12)
                }
                className="rounded-lg bg-emerald-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-emerald-400 disabled:opacity-50 cursor-pointer"
              >
                {exportBusy ? "Encrypting…" : "Verify & Export"}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Enable Windows Hello Re-Auth Modal */}
      {helloEnableOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
          <form
            onSubmit={handleEnableWindowsHello}
            className="w-full max-w-md rounded-2xl border border-indigo-500/40 bg-zinc-900 p-5 space-y-4 shadow-2xl"
          >
            <div className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
              <Fingerprint className="h-4 w-4 text-indigo-400" />
              Enable Windows Hello Fast-Unlock
            </div>
            <p className="text-xs text-zinc-400">
              Re-verify your Master Password{status.totp_required ? " and 6-digit 2FA code" : ""}, then approve the Windows Hello prompt.
            </p>
            <div className="space-y-3 text-xs">
              <input
                type="password"
                value={helloMasterPw}
                onChange={(e) => setHelloMasterPw(e.target.value)}
                placeholder="Master Password"
                autoFocus
                disabled={helloBusy}
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100"
              />
              {status.totp_required && (
                <input
                  type="text"
                  value={helloTotpCode}
                  onChange={(e) => setHelloTotpCode(e.target.value)}
                  placeholder="Live 6-digit Google Authenticator Code"
                  disabled={helloBusy}
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-cyan-300"
                />
              )}
              <label className="flex items-center gap-2 text-zinc-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={helloModalRequireLaunch}
                  disabled={helloBusy}
                  onChange={(e) => setHelloModalRequireLaunch(e.target.checked)}
                  className="accent-indigo-500"
                />
                <span>Require Master Password on fresh app launch</span>
              </label>
            </div>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                disabled={helloBusy}
                onClick={() => {
                  setHelloEnableOpen(false);
                  setHelloMasterPw("");
                  setHelloTotpCode("");
                }}
                className="rounded-lg border border-zinc-700 px-3 py-1.5 text-xs text-zinc-300 disabled:opacity-50 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={
                  helloBusy ||
                  !helloMasterPw ||
                  (status.totp_required && helloTotpCode.trim().length < 6)
                }
                className="rounded-lg bg-indigo-500 px-4 py-1.5 text-xs font-semibold text-white hover:bg-indigo-400 disabled:opacity-50 cursor-pointer"
              >
                {helloBusy ? "Verifying Windows Hello…" : "Verify & Enable"}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Enable / Change PIN Quick-Unlock Modal */}
      {pinEnableOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
          <form
            onSubmit={handleEnablePinUnlock}
            className="w-full max-w-md rounded-2xl border border-emerald-500/40 bg-zinc-900 p-5 space-y-4 shadow-2xl"
          >
            <div className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
              <Hash className="h-4 w-4 text-emerald-400" />
              {pinStatus?.enabled_for_vault ? "Change PIN Quick-Unlock" : "Set Up PIN Quick-Unlock"}
            </div>
            <p className="text-xs text-zinc-400">
              Verify your Master Password{status.totp_required ? " and 6-digit 2FA code" : ""}, then choose a local PIN (4–32 characters).
            </p>
            <div className="space-y-3 text-xs">
              <input
                type="password"
                value={pinMasterPw}
                onChange={(e) => setPinMasterPw(e.target.value)}
                placeholder="Master Password"
                autoFocus
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100"
              />
              {status.totp_required && (
                <input
                  type="text"
                  value={pinTotpCode}
                  onChange={(e) => setPinTotpCode(e.target.value)}
                  placeholder="Live 6-digit Google Authenticator Code"
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-cyan-300"
                />
              )}
              <div className="grid grid-cols-2 gap-2">
                <input
                  type="password"
                  value={pinValue}
                  onChange={(e) => setPinValue(e.target.value)}
                  placeholder="New PIN (4–32 chars)"
                  maxLength={32}
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100"
                />
                <input
                  type="password"
                  value={pinConfirm}
                  onChange={(e) => setPinConfirm(e.target.value)}
                  placeholder="Confirm PIN"
                  maxLength={32}
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100"
                />
              </div>

              <div className="flex items-center justify-between gap-2 rounded-lg border border-zinc-800 bg-zinc-950/70 px-3 py-2">
                <span className="text-zinc-300">Auto-wipe PIN after wrong tries:</span>
                <select
                  value={pinMaxAttempts}
                  onChange={(e) => setPinMaxAttempts(Number(e.target.value))}
                  className="rounded border border-zinc-700 bg-zinc-900 px-2 py-1 font-mono text-xs text-emerald-300"
                >
                  <option value={3}>3 attempts (Strict)</option>
                  <option value={5}>5 attempts (Default)</option>
                  <option value={8}>8 attempts</option>
                </select>
              </div>

              <label className="flex items-center gap-2 text-zinc-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={pinRequireLaunch}
                  onChange={(e) => setPinRequireLaunch(e.target.checked)}
                  className="accent-emerald-500"
                />
                <span>Require Master Password on fresh app launch (PIN for quick re-unlocks)</span>
              </label>

              {pinError && (
                <div className="rounded-lg border border-red-900/60 bg-red-950/40 px-3 py-2 text-xs text-red-300">
                  {pinError}
                </div>
              )}
            </div>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                disabled={pinBusy}
                onClick={() => {
                  setPinEnableOpen(false);
                  setPinMasterPw("");
                  setPinTotpCode("");
                  setPinValue("");
                  setPinConfirm("");
                  setPinError(null);
                }}
                className="rounded-lg border border-zinc-700 px-3 py-1.5 text-xs text-zinc-300 disabled:opacity-50 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={
                  pinBusy ||
                  !pinMasterPw ||
                  pinValue.trim().length < 4 ||
                  !pinConfirm.trim() ||
                  (status.totp_required && pinTotpCode.trim().length < 6)
                }
                className="rounded-lg bg-emerald-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-emerald-400 disabled:opacity-50 cursor-pointer"
              >
                {pinBusy ? "Encrypting PIN…" : "Save PIN Quick-Unlock"}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Full .ivbackup Creation Modal */}
      {backupDestPath && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
          <form
            onSubmit={handleCreateFullBackup}
            className="w-full max-w-md rounded-2xl border border-emerald-500/40 bg-zinc-900 p-5 space-y-4 shadow-2xl"
          >
            <div className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
              <Archive className="h-4 w-4 text-emerald-400" />
              Create Full Encrypted Backup (.ivbackup)
            </div>
            <p className="text-xs text-zinc-400">
              Packages <code className="font-mono text-zinc-200">personal.vault</code>,{" "}
              <code className="font-mono text-zinc-200">media/</code>,{" "}
              <code className="font-mono text-zinc-200">attachments/</code>, and a SHA-256 manifest into an Argon2id + AES-256-GCM archive.
            </p>
            <div className="truncate rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-[11px] text-zinc-400">
              Destination: {backupDestPath}
            </div>
            <div className="space-y-3 text-xs">
              <input
                type="password"
                value={backupMasterPw}
                onChange={(e) => setBackupMasterPw(e.target.value)}
                placeholder="Master Password"
                autoFocus
                disabled={backupBusy}
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100"
              />
              {status.totp_required && (
                <input
                  type="text"
                  value={backupTotpCode}
                  onChange={(e) => setBackupTotpCode(e.target.value)}
                  placeholder="Live 6-digit Google Authenticator Code"
                  disabled={backupBusy}
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-cyan-300"
                />
              )}
              <label className="flex items-center gap-2 text-zinc-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={backupUseSeparatePw}
                  disabled={backupBusy}
                  onChange={(e) => setBackupUseSeparatePw(e.target.checked)}
                  className="accent-emerald-500"
                />
                <span>Encrypt backup with a separate Backup Passphrase</span>
              </label>
              {backupUseSeparatePw && (
                <input
                  type="password"
                  value={backupCustomPw}
                  onChange={(e) => setBackupCustomPw(e.target.value)}
                  placeholder="Backup Passphrase (min 12 chars)"
                  disabled={backupBusy}
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100"
                />
              )}
            </div>
            {backupBusy && backupProgress && (
              <div className="space-y-1.5 rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-3">
                <div className="flex justify-between text-[11px]">
                  <span className="text-emerald-200 truncate">{backupProgress.detail}</span>
                  <span className="font-mono text-emerald-300">{backupProgress.percent}%</span>
                </div>
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-zinc-800">
                  <div
                    className="h-full bg-emerald-400 transition-all duration-200"
                    style={{ width: `${Math.max(4, backupProgress.percent)}%` }}
                  />
                </div>
              </div>
            )}

            <div className="flex justify-end gap-2">
              <button
                type="button"
                disabled={backupBusy}
                onClick={() => {
                  setBackupDestPath(null);
                  setBackupUseSeparatePw(false);
                  setBackupMasterPw("");
                  setBackupTotpCode("");
                  setBackupCustomPw("");
                }}
                className="rounded-lg border border-zinc-700 px-3 py-1.5 text-xs text-zinc-300 disabled:opacity-50 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={
                  backupBusy ||
                  !backupMasterPw ||
                  (status.totp_required && backupTotpCode.trim().length < 6) ||
                  (backupUseSeparatePw && Array.from(backupCustomPw).length < 12)
                }
                className="rounded-lg bg-emerald-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-emerald-400 disabled:opacity-50 cursor-pointer"
              >
                {backupBusy ? "Streaming & Encrypting…" : "Verify & Create Backup"}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Restore from .ivbackup Modal */}
      {restoreModalPath && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
          <form
            onSubmit={handleExecuteRestore}
            className="w-full max-w-md rounded-2xl border border-amber-500/40 bg-zinc-900 p-5 space-y-4 shadow-2xl"
          >
            <div className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
              <RotateCcw className="h-4 w-4 text-amber-400" />
              Verify & Restore Full Backup
            </div>
            <p className="text-xs text-zinc-400 leading-relaxed">
              IronVault verifies the GCM tag and every file&apos;s SHA-256 checksum before snapshotting your current data into{" "}
              <code className="font-mono text-zinc-200">pre-restore-backup/</code> and restoring atomically. The vault will lock afterwards so you unlock fresh.
            </p>
            <div className="truncate rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-[11px] text-zinc-400">
              {restoreModalPath}
            </div>
            <div className="space-y-3 text-xs">
              <input
                type="password"
                value={restorePassphrase}
                onChange={(e) => setRestorePassphrase(e.target.value)}
                placeholder="Backup Passphrase (or Master Password used to encrypt backup)"
                autoFocus
                disabled={restoreBusy}
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100"
              />
              {status.vault_exists && (
                <input
                  type="password"
                  value={restoreMasterPw}
                  onChange={(e) => setRestoreMasterPw(e.target.value)}
                  placeholder="Current Live Vault Master Password (required to authorize overwrite)"
                  disabled={restoreBusy}
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100"
                />
              )}
              {status.vault_exists && status.totp_required && (
                <input
                  type="text"
                  value={restoreTotpCode}
                  onChange={(e) => setRestoreTotpCode(e.target.value)}
                  placeholder="Live 6-digit Google Authenticator Code"
                  disabled={restoreBusy}
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-cyan-300"
                />
              )}
            </div>
            {restoreBusy && backupProgress && (
              <div className="space-y-1.5 rounded-lg border border-amber-500/30 bg-amber-500/5 p-3">
                <div className="flex justify-between text-[11px]">
                  <span className="text-amber-200 truncate">{backupProgress.detail}</span>
                  <span className="font-mono text-amber-300">{backupProgress.percent}%</span>
                </div>
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-zinc-800">
                  <div
                    className="h-full bg-amber-400 transition-all duration-200"
                    style={{ width: `${Math.max(4, backupProgress.percent)}%` }}
                  />
                </div>
              </div>
            )}

            <div className="flex justify-end gap-2">
              <button
                type="button"
                disabled={restoreBusy}
                onClick={() => {
                  setRestoreModalPath(null);
                  setRestorePassphrase("");
                  setRestoreMasterPw("");
                  setRestoreTotpCode("");
                }}
                className="rounded-lg border border-zinc-700 px-3 py-1.5 text-xs text-zinc-300 disabled:opacity-50 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={
                  restoreBusy ||
                  !restorePassphrase ||
                  (status.vault_exists && !restoreMasterPw) ||
                  (status.vault_exists && status.totp_required && restoreTotpCode.trim().length < 6)
                }
                className="rounded-lg bg-amber-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-amber-400 disabled:opacity-50 cursor-pointer"
              >
                {restoreBusy ? "Verifying & Restoring…" : "Verify & Restore Now"}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Chrome / Microsoft Edge CSV Pre-Import Preview Modal */}
      {chromePreview && chromeCsvPath && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4">
          <div className="w-full max-w-lg rounded-2xl border border-cyan-500/40 bg-zinc-900 p-5 space-y-4 shadow-2xl">
            <div className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
              <Upload className="h-4 w-4 text-cyan-400" />
              Chrome / Edge CSV Import Preview
            </div>

            <div className="grid grid-cols-4 gap-2 text-center">
              <div className="rounded-lg border border-zinc-800 bg-zinc-950 p-2.5">
                <div className="font-mono text-lg font-bold text-zinc-100">{chromePreview.total_rows}</div>
                <div className="text-[10px] text-zinc-500">Total Rows</div>
              </div>
              <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-2.5">
                <div className="font-mono text-lg font-bold text-emerald-300">{chromePreview.new_rows}</div>
                <div className="text-[10px] text-zinc-400">New Logins</div>
              </div>
              <div className="rounded-lg border border-amber-500/30 bg-amber-500/5 p-2.5">
                <div className="font-mono text-lg font-bold text-amber-300">{chromePreview.duplicates.length}</div>
                <div className="text-[10px] text-zinc-400">Duplicates</div>
              </div>
              <div className="rounded-lg border border-zinc-800 bg-zinc-950 p-2.5">
                <div className="font-mono text-lg font-bold text-zinc-400">{chromePreview.skipped.length}</div>
                <div className="text-[10px] text-zinc-500">Skipped</div>
              </div>
            </div>

            {chromePreview.duplicates.length > 0 && (
              <div className="space-y-1.5">
                <div className="text-[11px] font-medium text-amber-300">
                  Detected Duplicates (matching normalized URL host + username):
                </div>
                <div className="max-h-28 overflow-y-auto rounded-lg border border-zinc-800 bg-zinc-950 p-2 space-y-1 text-[11px]">
                  {chromePreview.duplicates.slice(0, 20).map((d, idx) => (
                    <div key={idx} className="flex justify-between gap-2 text-zinc-300">
                      <span className="truncate">
                        Line {d.line_number}: <strong>{d.title}</strong> ({d.username})
                      </span>
                      <span className="shrink-0 font-mono text-zinc-500">{d.host}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {chromePreview.skipped.length > 0 && (
              <div className="space-y-1">
                <div className="text-[11px] font-medium text-zinc-400">
                  Malformed / Empty Rows Skipped:
                </div>
                <div className="max-h-20 overflow-y-auto rounded-lg border border-zinc-800 bg-zinc-950 p-2 text-[11px] text-zinc-500 space-y-0.5">
                  {chromePreview.skipped.slice(0, 15).map((s, idx) => (
                    <div key={idx}>
                      Line {s.line_number}: {s.reason}
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div className="space-y-3 text-xs">
              <div>
                <label className="block text-zinc-400 mb-1">Duplicate Handling</label>
                <div className="grid grid-cols-3 gap-2">
                  {(
                    [
                      ["skip", "Skip Duplicates"],
                      ["keep_both", "Keep Both"],
                      ["overwrite", "Overwrite Existing"],
                    ] as const
                  ).map(([val, label]) => (
                    <button
                      key={val}
                      type="button"
                      onClick={() => setChromeDupMode(val)}
                      className={`rounded-lg border px-2.5 py-2 text-xs font-medium cursor-pointer ${
                        chromeDupMode === val
                          ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
                          : "border-zinc-800 bg-zinc-950 text-zinc-400 hover:text-zinc-200"
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <label className="block text-zinc-400 mb-1">Target Folder (optional)</label>
                <input
                  type="text"
                  value={chromeFolderName}
                  onChange={(e) => setChromeFolderName(e.target.value)}
                  placeholder="Leave blank for No Folder"
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100"
                />
              </div>

              {/* Opt-In Plaintext CSV Shredding Checkbox (Unchecked by default) */}
              <div className="rounded-xl border border-zinc-800 bg-zinc-950/80 p-3 space-y-2">
                <label className="flex items-start gap-2.5 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={chromeShredCsv}
                    onChange={(e) => setChromeShredCsv(e.target.checked)}
                    className="mt-0.5 h-3.5 w-3.5 rounded border-zinc-600 bg-zinc-900 accent-amber-500 cursor-pointer"
                  />
                  <span className="text-xs text-zinc-200 leading-snug">
                    Permanently shred and delete the original CSV file after successful import
                  </span>
                </label>
                {chromeShredCsv && (
                  <div className="flex items-start gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 p-2.5 text-[11px] text-amber-200">
                    <AlertTriangle className="h-3.5 w-3.5 text-amber-400 shrink-0 mt-0.5" />
                    <span>
                      The original plaintext <code className="font-mono">.csv</code> file will be
                      permanently overwritten and deleted (bypassing the Windows Recycle Bin) once
                      your vault is encrypted and saved.
                    </span>
                  </div>
                )}
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-1">
              <button
                type="button"
                disabled={chromeBusy}
                onClick={() => {
                  setChromeCsvPath(null);
                  setChromePreview(null);
                  setChromeShredCsv(false);
                }}
                className="rounded-lg border border-zinc-700 px-3 py-1.5 text-xs text-zinc-300 disabled:opacity-50 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={chromeBusy || chromeImportCount === 0}
                onClick={() => void handleCommitChromeCsv()}
                className="rounded-lg bg-cyan-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
              >
                {chromeBusy ? "Importing…" : `Import ${chromeImportCount} Row(s)`}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Bitwarden / KeePass CSV Pre-Import Confirmation Modal */}
      {genericCsvModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4">
          <div className="w-full max-w-md rounded-2xl border border-cyan-500/40 bg-zinc-900 p-5 space-y-4 shadow-2xl">
            <div className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
              <Upload className="h-4 w-4 text-cyan-400" />
              Confirm {genericCsvModal.label} Import
            </div>

            <div className="rounded-xl border border-zinc-800 bg-zinc-950 p-3 text-xs space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-zinc-400">Selected File:</span>
                <span className="font-mono text-zinc-200 truncate">{genericCsvModal.filename}</span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-zinc-400">Credentials Found:</span>
                <span className="font-mono font-bold text-emerald-300">
                  {genericCsvModal.itemCount}
                </span>
              </div>
            </div>

            {/* Opt-In Plaintext CSV Shredding Checkbox (Unchecked by default) */}
            <div className="rounded-xl border border-zinc-800 bg-zinc-950/80 p-3 space-y-2">
              <label className="flex items-start gap-2.5 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={genericShredCsv}
                  onChange={(e) => setGenericShredCsv(e.target.checked)}
                  className="mt-0.5 h-3.5 w-3.5 rounded border-zinc-600 bg-zinc-900 accent-amber-500 cursor-pointer"
                />
                <span className="text-xs text-zinc-200 leading-snug">
                  Permanently shred and delete the original CSV file after successful import
                </span>
              </label>
              {genericShredCsv && (
                <div className="flex items-start gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 p-2.5 text-[11px] text-amber-200">
                  <AlertTriangle className="h-3.5 w-3.5 text-amber-400 shrink-0 mt-0.5" />
                  <span>
                    The original plaintext <code className="font-mono">.csv</code> file will be
                    permanently overwritten and deleted (bypassing the Windows Recycle Bin) once
                    your vault is encrypted and saved.
                  </span>
                </div>
              )}
            </div>

            <div className="flex justify-end gap-2 pt-1">
              <button
                type="button"
                disabled={genericCsvBusy}
                onClick={() => {
                  setGenericCsvModal(null);
                  setGenericShredCsv(false);
                }}
                className="rounded-lg border border-zinc-700 px-3 py-1.5 text-xs text-zinc-300 disabled:opacity-50 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={genericCsvBusy || genericCsvModal.itemCount === 0}
                onClick={() => void handleCommitGenericCsv()}
                className="rounded-lg bg-cyan-500 px-4 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
              >
                {genericCsvBusy
                  ? "Importing…"
                  : `Import ${genericCsvModal.itemCount} Credential(s)`}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
