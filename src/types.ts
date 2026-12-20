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
  notes: string;
}

export type ItemData = LoginData | CardData | SecureNoteData | RecoveryKeyData;

export interface VaultItem {
  id: string;
  title: string;
  favorite: boolean;
  folder_id: string | null;
  tags: string[];
  data: ItemData;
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

export interface VaultHealthReport {
  total_logins: number;
  health_score: number;
  weak_passwords: AuditItemRef[];
  reused_groups: ReusedPasswordGroup[];
  old_passwords: AuditItemRef[];
  missing_2fa: AuditItemRef[];
}
