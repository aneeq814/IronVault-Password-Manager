import { convertFileSrc, invoke } from "@tauri-apps/api/core";
import type {
  AccessLogEntry,
  AuthenticatorEntryDto,
  AutoTypeCandidateDto,
  BackupCreateSummary,
  BackupRestoreSummary,
  BrowserHostInstallStatus,
  BrowserPairedClientDto,
  CapturedWindow,
  ChromeCsvCommitResult,
  ChromeCsvPreview,
  DuplicateMode,
  Folder,
  GeneratedSecret,
  GenericImportResult,
  HelloStatusDto,
  MediaImportSummary,
  MediaItem,
  OfflineHibpReport,
  PassphraseGenOptions,
  PasswordGenOptions,
  PendingPairRequestDto,
  PinStatusDto,
  ScannedTotpAccount,
  TotpCodeInfo,
  TotpSetupConfirmDto,
  TotpSetupInitDto,
  UnlockStepResult,
  UsernameGenOptions,
  VaultHealthReport,
  VaultItem,
  VaultSettings,
  VaultStatusDto,
} from "./types";

export function getMediaUrl(
  sessionToken: string,
  variant: "blob" | "thumb",
  mediaId: string,
): string {
  return convertFileSrc(`${sessionToken}.${variant}.${mediaId}`, "ivmedia");
}

export function getAttachmentPreviewUrl(
  sessionToken: string,
  itemId: string,
  attachmentId: string,
): string {
  return convertFileSrc(`${sessionToken}.att.${itemId}~${attachmentId}`, "ivmedia");
}

export const api = {
  getVaultStatus: () => invoke<VaultStatusDto>("get_vault_status"),
  setVaultPath: (path: string) => invoke<VaultStatusDto>("set_vault_path", { path }),
  generateKeyfile: (destPath: string) =>
    invoke<string>("generate_keyfile", { destPath }),
  createVault: (masterPassword: string, keyfilePath: string | null) =>
    invoke<VaultStatusDto>("create_vault", { masterPassword, keyfilePath }),
  unlockWithPassword: (masterPassword: string, keyfilePath: string | null) =>
    invoke<UnlockStepResult>("unlock_with_password", { masterPassword, keyfilePath }),
  verifyUnlockTotp: (code: string) =>
    invoke<UnlockStepResult>("verify_unlock_totp", { code }),
  lockVault: () => invoke<void>("lock_vault"),
  recordVaultActivity: () => invoke<void>("record_vault_activity"),

  beginTotpSetup: (masterPassword: string) =>
    invoke<TotpSetupInitDto>("begin_totp_setup", { masterPassword }),
  confirmTotpSetup: (code: string) =>
    invoke<TotpSetupConfirmDto>("confirm_totp_setup", { code }),
  cancelTotpSetup: () => invoke<void>("cancel_totp_setup"),
  disableTotp: (masterPassword: string, code: string) =>
    invoke<void>("disable_totp", { masterPassword, code }),
  regenerateRecoveryCodes: (masterPassword: string, totpCode: string | null = null) =>
    invoke<string[]>("regenerate_recovery_codes", { masterPassword, totpCode }),
  changeMasterPassword: (
    currentPassword: string,
    newPassword: string,
    keyfileMode: "keep" | "remove" | "set",
    keyfilePath: string | null,
    totpCode: string | null = null,
  ) =>
    invoke<void>("change_master_password", {
      currentPassword,
      newPassword,
      keyfileMode,
      keyfilePath,
      totpCode,
    }),

  getItems: () => invoke<VaultItem[]>("get_items"),
  getFolders: () => invoke<Folder[]>("get_folders"),
  upsertItem: (item: VaultItem) => invoke<VaultItem>("upsert_item", { item }),
  toggleFavorite: (id: string) => invoke<VaultItem>("toggle_favorite", { id }),
  softDeleteItem: (id: string) => invoke<void>("soft_delete_item", { id }),
  restoreItem: (id: string) => invoke<void>("restore_item", { id }),
  purgeItem: (id: string) => invoke<void>("purge_item", { id }),
  emptyTrash: () => invoke<number>("empty_trash"),

  createFolder: (name: string) => invoke<Folder>("create_folder", { name }),
  renameFolder: (id: string, name: string) =>
    invoke<Folder>("rename_folder", { id, name }),
  deleteFolder: (id: string) => invoke<void>("delete_folder", { id }),

  getItemTotp: (secretOrUri: string) =>
    invoke<TotpCodeInfo>("get_item_totp", { secretOrUri }),
  generateRandomPassword: (opts: PasswordGenOptions) =>
    invoke<GeneratedSecret>("generate_random_password", { opts }),
  generateDicewarePassphrase: (opts: PassphraseGenOptions) =>
    invoke<GeneratedSecret>("generate_diceware_passphrase", { opts }),
  generateOfflineUsername: (opts: UsernameGenOptions) =>
    invoke<GeneratedSecret>("generate_offline_username", { opts }),
  runHealthAudit: () => invoke<VaultHealthReport>("run_health_audit"),
  upgradeLoginUrlsToHttps: (itemId: string) =>
    invoke<VaultItem>("upgrade_login_urls_to_https", { itemId }),
  mergeDuplicateLogins: (keepId: string, duplicateIds: string[]) =>
    invoke<VaultItem>("merge_duplicate_logins", { keepId, duplicateIds }),

  updateSettings: (
    settings: VaultSettings,
    masterPassword: string | null,
    totpCode: string | null = null,
  ) =>
    invoke<VaultSettings>("update_settings", { settings, masterPassword, totpCode }),
  copySecret: (secret: string) => invoke<number>("copy_secret", { secret }),
  minimizeToTray: () => invoke<void>("minimize_to_tray"),

  pickOpenFile: (
    title: string,
    filterName?: string,
    extensions?: string[],
  ) =>
    invoke<string | null>("pick_open_file", {
      title,
      filterName: filterName ?? null,
      extensions: extensions ?? null,
    }),
  pickSaveFile: (
    title: string,
    defaultFileName: string,
    filterName?: string,
    extensions?: string[],
  ) =>
    invoke<string | null>("pick_save_file", {
      title,
      defaultFileName,
      filterName: filterName ?? null,
      extensions: extensions ?? null,
    }),

  previewGenericCsvImport: (
    format: "bitwarden_csv" | "keepass_csv",
    filePath: string,
  ) => invoke<number>("preview_generic_csv_import", { format, filePath }),
  importFromFile: (
    format:
      | "bitwarden_json"
      | "bitwarden_csv"
      | "keepass_csv"
      | "ironvault_protected_json",
    filePath: string,
    shredSourceCsv = false,
    importPassword: string | null = null,
  ) =>
    invoke<GenericImportResult>("import_from_file", {
      format,
      filePath,
      shredSourceCsv,
      importPassword,
    }),
  exportVaultBackup: (
    masterPassword: string,
    totpCode: string | null,
    destPath: string,
  ) =>
    invoke<void>("export_vault_backup", { masterPassword, totpCode, destPath }),
  exportProtectedJson: (
    masterPassword: string,
    totpCode: string | null,
    exportPassword: string,
    destPath: string,
  ) =>
    invoke<void>("export_protected_json", {
      masterPassword,
      totpCode,
      exportPassword,
      destPath,
    }),

  // --- Encrypted Photos & Videos Vault ---
  pickOpenMediaFiles: () => invoke<string[]>("pick_open_media_files"),
  getMediaItems: () => invoke<MediaItem[]>("get_media_items"),
  importMediaFiles: (
    paths: string[],
    folderId: string | null,
    deleteOriginals: boolean,
  ) =>
    invoke<MediaImportSummary>("import_media_files", {
      paths,
      folderId,
      deleteOriginals,
    }),
  saveMediaThumbnail: (
    id: string,
    jpegBytes: number[],
    width: number | null,
    height: number | null,
    durationMs: number | null,
  ) =>
    invoke<MediaItem>("save_media_thumbnail", {
      id,
      jpegBytes,
      width,
      height,
      durationMs,
    }),
  updateMediaItem: (
    id: string,
    title: string,
    folderId: string | null,
    tags: string[],
    notes: string,
    favorite: boolean,
  ) =>
    invoke<MediaItem>("update_media_item", {
      id,
      title,
      folderId,
      tags,
      notes,
      favorite,
    }),
  toggleMediaFavorite: (id: string) =>
    invoke<MediaItem>("toggle_media_favorite", { id }),
  softDeleteMediaItem: (id: string) =>
    invoke<void>("soft_delete_media_item", { id }),
  restoreMediaItem: (id: string) => invoke<void>("restore_media_item", { id }),
  purgeMediaItem: (id: string) => invoke<void>("purge_media_item", { id }),
  emptyMediaTrash: () => invoke<number>("empty_media_trash"),
  exportMediaItem: (id: string, destPath: string) =>
    invoke<void>("export_media_item", { id, destPath }),

  // --- Feature 1: Windows Hello Unlock ---
  getWindowsHelloStatus: () => invoke<HelloStatusDto>("get_windows_hello_status"),
  enableWindowsHello: (
    masterPassword: string,
    totpCode: string | null,
    requireMasterOnLaunch: boolean,
  ) =>
    invoke<HelloStatusDto>("enable_windows_hello", {
      masterPassword,
      totpCode,
      requireMasterOnLaunch,
    }),
  disableWindowsHello: () => invoke<HelloStatusDto>("disable_windows_hello"),
  unlockWithWindowsHello: () =>
    invoke<UnlockStepResult>("unlock_with_windows_hello"),

  // --- Feature 2: Per-Item Re-prompt & Encrypted Attachments ---
  verifyItemReprompt: (itemId: string, masterPassword: string) =>
    invoke<number>("verify_item_reprompt", { itemId, masterPassword }),
  getItemUnredacted: (id: string) => invoke<VaultItem>("get_item_unredacted", { id }),
  copyItemField: (itemId: string, field: "username" | "password" | "totp") =>
    invoke<[string, number]>("copy_item_field", { itemId, field }),
  addItemAttachment: (itemId: string, filePath: string) =>
    invoke<VaultItem>("add_item_attachment", { itemId, filePath }),
  exportItemAttachment: (itemId: string, attachmentId: string, destPath: string) =>
    invoke<void>("export_item_attachment", { itemId, attachmentId, destPath }),
  deleteItemAttachment: (itemId: string, attachmentId: string) =>
    invoke<VaultItem>("delete_item_attachment", { itemId, attachmentId }),
  previewTextAttachment: (itemId: string, attachmentId: string) =>
    invoke<string>("preview_text_attachment", { itemId, attachmentId }),

  // --- Feature 3: Live TOTP Authenticator Dashboard & Offline QR Scanning ---
  getAuthenticatorEntries: () =>
    invoke<AuthenticatorEntryDto[]>("get_authenticator_entries"),
  scanTotpQrScreen: () =>
    invoke<ScannedTotpAccount[]>("scan_totp_qr_screen"),
  scanTotpQrClipboard: () =>
    invoke<ScannedTotpAccount[]>("scan_totp_qr_clipboard"),
  scanTotpQrFile: (filePath: string) =>
    invoke<ScannedTotpAccount[]>("scan_totp_qr_file", { filePath }),

  // --- Feature 4: Global Auto-Type ---
  getAutotypeCandidates: (windowTitle?: string | null) =>
    invoke<[CapturedWindow | null, AutoTypeCandidateDto[]]>("get_autotype_candidates", {
      windowTitle: windowTitle ?? null,
    }),
  clearPendingAutotype: () => invoke<void>("clear_pending_autotype"),
  executeAutoType: (
    itemId: string,
    targetHwnd?: number | null,
    sequenceOverride?: string | null,
  ) =>
    invoke<void>("execute_auto_type", {
      itemId,
      targetHwnd: targetHwnd ?? null,
      sequenceOverride: sequenceOverride ?? null,
    }),

  // --- Feature 5: Full .ivbackup Bundle, Access Log, Offline HIBP & Chrome/Edge CSV ---
  createFullBackup: (
    masterPassword: string,
    totpCode: string | null,
    backupPassphrase: string | null,
    destPath: string,
  ) =>
    invoke<BackupCreateSummary>("create_full_backup", {
      masterPassword,
      totpCode,
      backupPassphrase,
      destPath,
    }),
  restoreFullBackup: (
    backupPath: string,
    backupPassphrase: string,
    masterPassword: string | null = null,
    totpCode: string | null = null,
  ) =>
    invoke<BackupRestoreSummary>("restore_full_backup", {
      backupPath,
      backupPassphrase,
      masterPassword,
      totpCode,
    }),
  getAccessLog: () => invoke<AccessLogEntry[]>("get_access_log"),
  clearAccessLog: () => invoke<void>("clear_access_log"),
  checkOfflineHibp: (hibpPath: string) =>
    invoke<OfflineHibpReport>("check_offline_hibp", { hibpPath }),
  previewChromeEdgeCsv: (filePath: string) =>
    invoke<ChromeCsvPreview>("preview_chrome_edge_csv", { filePath }),
  commitChromeEdgeCsv: (
    filePath: string,
    duplicateMode: DuplicateMode,
    targetFolderName: string | null,
    shredSourceCsv = false,
  ) =>
    invoke<ChromeCsvCommitResult>("commit_chrome_edge_csv", {
      filePath,
      duplicateMode,
      targetFolderName,
      shredSourceCsv,
    }),
  retryShredCsv: (filePath: string) =>
    invoke<void>("retry_shred_csv", { filePath }),

  // --- Offline Local Browser Extension Bridge (Native Messaging) ---
  getBrowserHostStatus: () =>
    invoke<BrowserHostInstallStatus>("get_browser_host_status"),
  installBrowserHosts: (extraChromiumIds: string[] = []) =>
    invoke<BrowserHostInstallStatus>("install_browser_hosts", {
      extraChromiumIds,
    }),
  uninstallBrowserHosts: () => invoke<void>("uninstall_browser_hosts"),
  getPairedBrowserClients: () =>
    invoke<BrowserPairedClientDto[]>("get_paired_browser_clients"),
  revokePairedBrowserClient: (clientId: string) =>
    invoke<void>("revoke_paired_browser_client", { clientId }),
  getPendingBrowserPairRequests: () =>
    invoke<PendingPairRequestDto[]>("get_pending_browser_pair_requests"),
  approveBrowserPair: (pendingId: string) =>
    invoke<BrowserPairedClientDto>("approve_browser_pair", { pendingId }),
  denyBrowserPair: (pendingId: string) =>
    invoke<void>("deny_browser_pair", { pendingId }),

  // --- PIN Quick-Unlock (Strict Auto-Wipe Limit) ---
  getPinStatus: () => invoke<PinStatusDto>("get_pin_status"),
  enablePinUnlock: (
    masterPassword: string,
    totpCode: string | null,
    pin: string,
    requireMasterOnLaunch: boolean,
    maxAttempts = 5,
  ) =>
    invoke<PinStatusDto>("enable_pin_unlock", {
      masterPassword,
      totpCode,
      pin,
      requireMasterOnLaunch,
      maxAttempts,
    }),
  disablePinUnlock: () => invoke<PinStatusDto>("disable_pin_unlock"),
  unlockWithPin: (pin: string) =>
    invoke<UnlockStepResult>("unlock_with_pin", { pin }),
};
