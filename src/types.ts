export type CustomFieldType = "text" | "hidden" | "boolean";

export interface CustomField {
  name: string;
  value: string;
  field_type: CustomFieldType;
}

export interface PasswordHistoryEntry {
  password: string;
  changed_at: string;
}

export interface AttachmentMeta {
  id: string;
  filename: string;
  mime_type: string;
  size_bytes: number;
  sha256: string;
  created_at: string;
}

export interface AutoTypeWindowRule {
  window_pattern: string;
  sequence: string;
}

export interface AccessLogEntry {
  timestamp: string;
  event: string;
  detail: string;
  success: boolean;
}

export interface ProgressEventDto {
  phase: string;
  percent: number;
  detail: string;
}

export interface HibpBreachMatch {
  item_id: string;
  title: string;
  username: string;
  breach_count: number;
}

export interface OfflineHibpReport {
  checked_logins: number;
  unique_passwords_checked: number;
  breached_items: HibpBreachMatch[];
  hibp_file_size_bytes: number;
}

export interface LoginData {
  type: "login";
  username: string;
  password: string;
  urls: string[];
  totp_secret: string | null;
  notes: string;
  custom_fields: CustomField[];
  password_history: PasswordHistoryEntry[];
  password_updated_at: string;
  auto_type_sequence?: string | null;
  auto_type_window_patterns?: string[];
  auto_type_rules?: AutoTypeWindowRule[];
  auto_type_obfuscate?: boolean;
}

export interface CardData {
  type: "card";
  cardholder: string;
  number: string;
  expiry_month: string;
  expiry_year: string;
  cvv: string;
  pin: string;
  brand: string;
  custom_fields?: CustomField[];
  notes: string;
}

export interface SecureNoteData {
  type: "secure_note";
  content: string;
}

export interface RecoveryKeyData {
  type: "recovery_key";
  key_type: string;
  identifier: string;
  secret_value: string;
  passphrase: string;
  custom_fields?: CustomField[];
  notes: string;
}

export interface IdentityData {
  type: "identity";
  full_name: string;
  prefix: string;
  username: string;
  email: string;
  phone: string;
  company: string;
  address1: string;
  address2: string;
  city: string;
  state: string;
  postal_code: string;
  country: string;
  national_id: string;
  passport_number: string;
  drivers_license: string;
  tax_id: string;
  custom_fields: CustomField[];
  notes: string;
}

export type ItemData =
  | LoginData
  | CardData
  | SecureNoteData
  | RecoveryKeyData
  | IdentityData;

export interface VaultItem {
  id: string;
  title: string;
  favorite: boolean;
  folder_id: string | null;
  tags: string[];
  data: ItemData;
  reprompt: boolean;
  attachments: AttachmentMeta[];
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

export interface Folder {
  id: string;
  name: string;
}

export type MediaKind = "image" | "video";

export interface MediaItem {
  id: string;
  title: string;
  original_filename: string;
  mime_type: string;
  kind: MediaKind;
  size_bytes: number;
  width: number | null;
  height: number | null;
  duration_ms: number | null;
  favorite: boolean;
  folder_id: string | null;
  tags: string[];
  notes: string;
  has_thumbnail: boolean;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

export interface MediaImportSummary {
  imported: MediaItem[];
  failed: string[];
  originals_deleted: number;
  delete_errors: string[];
}

export interface VaultSettings {
  idle_timeout_secs: number;
  clipboard_clear_secs: number;
  lock_on_minimize_to_tray: boolean;
  screen_shield_enabled: boolean;
  global_hotkey: string;
  auto_type_hotkey: string;
  auto_type_delay_ms: number;
  windows_hello_enabled: boolean;
  windows_hello_require_master_on_launch: boolean;
  access_log_enabled: boolean;
  browser_integration_enabled?: boolean;
}

export interface BrowserHostInstallStatus {
  host_name: string;
  chromium_extension_id: string;
  firefox_addon_id: string;
  exe_path: string;
  chromium_manifest_path: string;
  firefox_manifest_path: string;
  chrome_registered: boolean;
  edge_registered: boolean;
  brave_registered: boolean;
  firefox_registered: boolean;
  extra_chromium_ids: string[];
}

export interface BrowserPairedClientDto {
  client_id: string;
  name: string;
  browser: string;
  extension_id: string;
  paired_at: string;
  last_used_at: string;
}

export interface PendingPairRequestDto {
  pending_id: string;
  client_name: string;
  browser: string;
  extension_id: string;
  verification_code: string;
  expires_in_secs: number;
}

export interface HelloStatusDto {
  available: boolean;
  availability_status: string;
  availability_message: string;
  enabled_for_vault: boolean;
  require_master_on_launch: boolean;
  can_unlock_now: boolean;
}

export interface PinStatusDto {
  enabled_for_vault: boolean;
  require_master_on_launch: boolean;
  can_unlock_now: boolean;
  failed_attempts: number;
  max_attempts: number;
  remaining_attempts: number;
}

export interface AuthenticatorEntryDto {
  item_id: string;
  title: string;
  username: string;
  reprompt: boolean;
  locked_by_reprompt: boolean;
  code: string | null;
  period: number;
  remaining_secs: number;
}

export interface CapturedWindow {
  hwnd: number;
  title: string;
}

export interface AutoTypeCandidateDto {
  id: string;
  title: string;
  username: string;
  primary_url: string;
  reprompt: boolean;
  has_totp: boolean;
  sequence: string;
  obfuscate: boolean;
  match_score: number;
  match_reason: string | null;
}

export interface BackupCreateSummary {
  dest_path: string;
  total_files: number;
  total_bytes: number;
  sha256: string;
}

export interface BackupRestoreSummary {
  app_version: string;
  exported_at: string;
  restored_files: number;
  pre_restore_backup_path: string;
}

export type DuplicateMode = "skip" | "keep_both" | "overwrite";

export interface ChromeCsvSkippedRow {
  line_number: number;
  reason: string;
}

export interface ChromeCsvDuplicateInfo {
  line_number: number;
  title: string;
  host: string;
  username: string;
  existing_item_id: string;
  existing_title: string;
}

export interface ChromeCsvPreview {
  total_rows: number;
  valid_rows: number;
  new_rows: number;
  duplicates: ChromeCsvDuplicateInfo[];
  skipped: ChromeCsvSkippedRow[];
}

export interface GenericImportResult {
  imported_count: number;
  source_filename: string;
  source_path: string;
  shred_requested: boolean;
  csv_deleted: boolean;
  delete_error: string | null;
}

export interface ChromeCsvCommitResult {
  imported_new: number;
  overwritten: number;
  skipped_duplicates: number;
  skipped_malformed: number;
  source_filename: string;
  source_path: string;
  shred_requested: boolean;
  csv_deleted: boolean;
  delete_error: string | null;
}

export interface VaultStatusDto {
  vault_exists: boolean;
  vault_path: string;
  state: "locked" | "pending_totp" | "unlocked";
  keyfile_required: boolean;
  totp_required: boolean;
  rate_limit_wait_secs: number;
  settings: VaultSettings | null;
  remaining_recovery_codes: number | null;
  media_session_token: string | null;
}

export interface UnlockStepResult {
  state: "pending_totp" | "unlocked";
  purged_trash_count: number;
}

export interface TotpSetupInitDto {
  qr_svg: string;
  secret_base32: string;
  otpauth_uri: string;
}

export interface TotpSetupConfirmDto {
  recovery_codes: string[];
}

export interface TotpCodeInfo {
  code: string;
  period: number;
  remaining_secs: number;
}

export interface ScannedTotpAccount {
  issuer: string;
  account_name: string;
  secret_or_uri: string;
  preview_code: string;
  period: number;
}

export interface PasswordGenOptions {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  digits: boolean;
  symbols: boolean;
  exclude_ambiguous: boolean;
}

export type PassphraseCapitalization = "none" | "title" | "upper";

export interface PassphraseGenOptions {
  word_count: number;
  separator: string;
  capitalization: PassphraseCapitalization;
  include_number: boolean;
}

export type UsernameGenMode =
  | "random_word"
  | "plus_addressed_email"
  | "catch_all_domain";

export interface UsernameGenOptions {
  mode: UsernameGenMode;
  word_count: number;
  capitalize: boolean;
  include_number: boolean;
  separator: string;
  base_email: string;
  custom_domain: string;
  website: string;
}

export interface GeneratedSecret {
  value: string;
  entropy_bits: number;
  strength_label: string;
}

export interface AuditItemRef {
  id: string;
  title: string;
  username: string;
  detail: string;
}

export interface ReusedPasswordGroup {
  count: number;
  items: AuditItemRef[];
}

export interface DuplicateLoginGroup {
  host: string;
  username: string;
  count: number;
  items: AuditItemRef[];
}

export interface VaultHealthReport {
  total_logins: number;
  health_score: number;
  weak_passwords: AuditItemRef[];
  reused_groups: ReusedPasswordGroup[];
  old_passwords: AuditItemRef[];
  missing_2fa: AuditItemRef[];
  unsecured_websites: AuditItemRef[];
  expiring_cards: AuditItemRef[];
  duplicate_groups: DuplicateLoginGroup[];
}
