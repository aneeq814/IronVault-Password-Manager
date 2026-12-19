import { useEffect, useState } from "react";
import {
  Check,
  Clock,
  Copy,
  CreditCard,
  Dice5,
  Edit3,
  Eye,
  EyeOff,
  FileText,
  KeyRound,
  Plus,
  RotateCcw,
  Save,
  Shield,
  Star,
  Trash2,
  X,
} from "lucide-react";
import { api } from "../api";
import type {
  CustomField,
  CustomFieldType,
  Folder,
  VaultItem,
} from "../types";
import { ColorizedSecret } from "./ColorizedSecret";
import { TotpRing } from "./TotpRing";

interface ItemInspectorProps {
  item: VaultItem | null;
  folders: Folder[];
  startInEdit?: boolean;
  onSave: (item: VaultItem) => Promise<void>;
  onToggleFavorite: (id: string) => Promise<void>;
  onSoftDelete: (id: string) => Promise<void>;
  onRestore: (id: string) => Promise<void>;
  onPurge: (id: string) => Promise<void>;
  onCopy: (secret: string, label: string) => Promise<void>;
  onCancelNew?: () => void;
}

export function ItemInspector({
  item,
  folders,
  startInEdit = false,
  onSave,
  onToggleFavorite,
  onSoftDelete,
  onRestore,
  onPurge,
  onCopy,
  onCancelNew,
}: ItemInspectorProps) {
  const [editing, setEditing] = useState(startInEdit);
  const [draft, setDraft] = useState<VaultItem | null>(item);
  const [tagsText, setTagsText] = useState("");
  const [revealed, setRevealed] = useState<Record<string, boolean>>({});
  const [showHistory, setShowHistory] = useState(false);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    setDraft(item ? structuredClone(item) : null);
    setTagsText(item ? item.tags.join(", ") : "");
    setEditing(startInEdit);
    setRevealed({});
    setShowHistory(false);
  }, [item?.id, startInEdit]);

  if (!item || !draft) {
    return (
      <div className="flex h-full flex-col items-center justify-center text-center p-8 text-zinc-500">
        <Shield className="h-12 w-12 text-zinc-800 mb-3" />
        <p className="text-sm font-medium text-zinc-400">Select an item to inspect</p>
        <p className="text-xs text-zinc-600 mt-1">
          Press <kbd className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-zinc-300">Ctrl+K</kbd> to search or{" "}
          <kbd className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-zinc-300">Ctrl+L</kbd> to lock instantly.
        </p>
      </div>
    );
  }

  const toggleReveal = (key: string) =>
    setRevealed((prev) => ({ ...prev, [key]: !prev[key] }));

  const isTrashed = item.deleted_at !== null;
  const folderName =
    folders.find((f) => f.id === item.folder_id)?.name ?? "No Folder";

  const handleSave = async () => {
    if (!draft.title.trim()) return;
    setSaving(true);
    try {
      const cleanedTags = tagsText
        .split(",")
        .map((t) => t.trim())
        .filter(Boolean);
      await onSave({ ...draft, tags: cleanedTags });
      setEditing(false);
    } finally {
      setSaving(false);
    }
  };

  const handleQuickGenerate = async () => {
    if (draft.data.type !== "login") return;
    const gen = await api.generateRandomPassword({
      length: 24,
      uppercase: true,
      lowercase: true,
      digits: true,
      symbols: true,
      exclude_ambiguous: true,
    });
    setDraft({
      ...draft,
      data: { ...draft.data, password: gen.value },
    });
    setRevealed((p) => ({ ...p, password: true }));
  };

  const renderTypeBadge = () => {
    switch (draft.data.type) {
      case "login":
        return (
          <span className="inline-flex items-center gap-1 rounded-md bg-cyan-500/10 border border-cyan-500/25 px-2 py-0.5 text-[11px] font-medium text-cyan-300">
            <KeyRound className="h-3 w-3" /> Login
          </span>
        );
      case "card":
        return (
          <span className="inline-flex items-center gap-1 rounded-md bg-emerald-500/10 border border-emerald-500/25 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
            <CreditCard className="h-3 w-3" /> Card
          </span>
        );
      case "secure_note":
        return (
          <span className="inline-flex items-center gap-1 rounded-md bg-violet-500/10 border border-violet-500/25 px-2 py-0.5 text-[11px] font-medium text-violet-300">
            <FileText className="h-3 w-3" /> Secure Note
          </span>
        );
      case "recovery_key":
        return (
          <span className="inline-flex items-center gap-1 rounded-md bg-amber-500/10 border border-amber-500/25 px-2 py-0.5 text-[11px] font-medium text-amber-300">
            <Shield className="h-3 w-3" /> Key / Seed
          </span>
        );
    }
  };

  return (
    <div className="flex h-full flex-col bg-zinc-950">
      {/* Header Bar */}
      <div className="flex items-center justify-between gap-3 border-b border-zinc-800/90 px-6 py-4">
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            {renderTypeBadge()}
            {!editing && (
              <span className="text-xs text-zinc-500">{folderName}</span>
            )}
            {isTrashed && (
              <span className="rounded bg-red-950/70 border border-red-900 px-2 py-0.5 text-[11px] text-red-300">
                In Trash (auto-purges after 30d)
              </span>
            )}
          </div>
          {editing ? (
            <input
              type="text"
              value={draft.title}
              onChange={(e) => setDraft({ ...draft, title: e.target.value })}
              placeholder="Item Title (e.g. GitHub, Chase Visa, SSH Key)…"
              autoFocus
              className="mt-2 w-full rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-base font-semibold text-zinc-100 focus:border-cyan-500 focus:outline-none"
            />
          ) : (
            <h2 className="mt-1.5 truncate text-lg font-semibold text-zinc-100">
              {item.title}
            </h2>
          )}
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {isTrashed ? (
            <>
              <button
                type="button"
                onClick={() => void onRestore(item.id)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-700/60 bg-emerald-950/40 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-900/40 cursor-pointer"
              >
                <RotateCcw className="h-3.5 w-3.5" /> Restore
              </button>
              <button
                type="button"
                onClick={() => void onPurge(item.id)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-red-800 bg-red-950/60 px-3 py-1.5 text-xs font-medium text-red-300 hover:bg-red-900/60 cursor-pointer"
              >
                <Trash2 className="h-3.5 w-3.5" /> Purge Forever
              </button>
            </>
          ) : editing ? (
            <>
              <button
                type="button"
                onClick={() => {
                  if (!item.id && onCancelNew) {
                    onCancelNew();
                  } else {
                    setDraft(structuredClone(item));
                    setTagsText(item.tags.join(", "));
                    setEditing(false);
                  }
                }}
                className="inline-flex items-center gap-1 rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-300 hover:bg-zinc-800 cursor-pointer"
              >
                <X className="h-3.5 w-3.5" /> Cancel
              </button>
              <button
                type="button"
                disabled={saving || !draft.title.trim()}
                onClick={() => void handleSave()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3.5 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
              >
                <Save className="h-3.5 w-3.5" /> {saving ? "Encrypting…" : "Save"}
              </button>
            </>
          ) : (
            <>
              <button
                type="button"
                onClick={() => void onToggleFavorite(item.id)}
                className={`rounded-lg border p-2 transition-colors cursor-pointer ${
                  item.favorite
                    ? "border-amber-500/40 bg-amber-500/10 text-amber-400"
                    : "border-zinc-800 bg-zinc-900 text-zinc-400 hover:text-zinc-200"
                }`}
                title="Toggle Favorite"
              >
                <Star className={`h-4 w-4 ${item.favorite ? "fill-amber-400" : ""}`} />
              </button>
              <button
                type="button"
                onClick={() => setEditing(true)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-800 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-700 cursor-pointer"
              >
                <Edit3 className="h-3.5 w-3.5" /> Edit
              </button>
              <button
                type="button"
                onClick={() => void onSoftDelete(item.id)}
                className="rounded-lg border border-zinc-800 bg-zinc-900 p-2 text-zinc-400 hover:border-red-900/70 hover:text-red-400 cursor-pointer"
                title="Move to Trash"
              >
                <Trash2 className="h-4 w-4" />
              </button>
            </>
          )}
        </div>
      </div>

      {/* Body */}
      <div className="flex-1 overflow-y-auto px-6 py-5 space-y-5">
        {editing && (
          <div className="grid grid-cols-2 gap-3 rounded-xl border border-zinc-800 bg-zinc-900/50 p-3.5">
            <div>
              <label className="block text-[11px] font-medium text-zinc-400 mb-1">
                Folder
              </label>
              <select
                value={draft.folder_id ?? ""}
                onChange={(e) =>
                  setDraft({
                    ...draft,
                    folder_id: e.target.value || null,
                  })
                }
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
              >
                <option value="">No Folder</option>
                {folders.map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.name}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-[11px] font-medium text-zinc-400 mb-1">
                Tags (comma-separated)
              </label>
              <input
                type="text"
                value={tagsText}
                onChange={(e) => setTagsText(e.target.value)}
                placeholder="work, finance, critical"
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>
        )}

        {/* LOGIN */}
        {draft.data.type === "login" && (
          <div className="space-y-4">
            {/* Username */}
            <FieldCard
              label="Username / Email"
              editing={editing}
              value={draft.data.username}
              onCopy={
                draft.data.username
                  ? () => void onCopy(draft.data.type === "login" ? draft.data.username : "", "Username")
                  : undefined
              }
            >
              {editing ? (
                <input
                  type="text"
                  value={draft.data.username}
                  onChange={(e) =>
                    draft.data.type === "login" &&
                    setDraft({
                      ...draft,
                      data: { ...draft.data, username: e.target.value },
                    })
                  }
                  placeholder="name@domain.com"
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-sm text-zinc-100 focus:border-cyan-500 focus:outline-none"
                />
              ) : (
                <div className="font-mono text-sm text-zinc-100 selectable">
                  {draft.data.username || <span className="text-zinc-600">—</span>}
                </div>
              )}
            </FieldCard>

            {/* Password */}
            <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-3.5">
              <div className="flex items-center justify-between mb-1.5">
                <span className="text-[11px] font-medium text-zinc-400">Password</span>
                <div className="flex items-center gap-1.5">
                  {editing && (
                    <button
                      type="button"
                      onClick={() => void handleQuickGenerate()}
                      className="inline-flex items-center gap-1 rounded border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 text-[11px] text-cyan-300 hover:bg-cyan-500/20 cursor-pointer"
                    >
                      <Dice5 className="h-3 w-3" /> Generate
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => toggleReveal("password")}
                    className="rounded p-1 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200 cursor-pointer"
                    title={revealed.password ? "Hide" : "Reveal"}
                  >
                    {revealed.password ? (
                      <EyeOff className="h-3.5 w-3.5" />
                    ) : (
                      <Eye className="h-3.5 w-3.5" />
                    )}
                  </button>
                  {!editing && draft.data.password && (
                    <button
                      type="button"
                      onClick={() =>
                        draft.data.type === "login" &&
                        void onCopy(draft.data.password, "Password")
                      }
                      className="inline-flex items-center gap-1 rounded border border-zinc-700 bg-zinc-800 px-2 py-0.5 text-[11px] text-zinc-200 hover:border-cyan-500/50 cursor-pointer"
                    >
                      <Copy className="h-3 w-3" /> Copy
                    </button>
                  )}
                </div>
              </div>
              {editing ? (
                <input
                  type={revealed.password ? "text" : "password"}
                  value={draft.data.password}
                  onChange={(e) =>
                    draft.data.type === "login" &&
                    setDraft({
                      ...draft,
                      data: { ...draft.data, password: e.target.value },
                    })
                  }
                  placeholder="Enter or generate password…"
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-sm text-zinc-100 focus:border-cyan-500 focus:outline-none"
                />
              ) : (
                <div className="text-sm">
                  {draft.data.password ? (
                    <ColorizedSecret
                      value={draft.data.password}
                      masked={!revealed.password}
                    />
                  ) : (
                    <span className="text-zinc-600">—</span>
                  )}
                </div>
              )}
            </div>

            {/* Built-in Website TOTP Authenticator */}
            {!editing && draft.data.totp_secret && (
              <TotpRing
                secretOrUri={draft.data.totp_secret}
                onCopy={(code) => void onCopy(code, "2FA TOTP Code")}
              />
            )}

            {editing && (
              <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-3.5">
                <label className="block text-[11px] font-medium text-zinc-400 mb-1.5">
                  Website 2FA TOTP Secret (Base32 or otpauth:// URI)
                </label>
                <input
                  type="text"
                  value={draft.data.totp_secret ?? ""}
                  onChange={(e) =>
                    draft.data.type === "login" &&
                    setDraft({
                      ...draft,
                      data: {
                        ...draft.data,
                        totp_secret: e.target.value.trim() ? e.target.value : null,
                      },
                    })
                  }
                  placeholder="JBSWY3DPEHPK3PXP or otpauth://totp/…"
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100 focus:border-cyan-500 focus:outline-none"
                />
              </div>
            )}

            {/* URLs */}
            <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-3.5">
              <div className="flex items-center justify-between mb-1.5">
                <span className="text-[11px] font-medium text-zinc-400">Website URLs</span>
                {editing && (
                  <button
                    type="button"
                    onClick={() =>
                      draft.data.type === "login" &&
                      setDraft({
                        ...draft,
                        data: { ...draft.data, urls: [...draft.data.urls, ""] },
                      })
                    }
                    className="inline-flex items-center gap-1 text-[11px] text-cyan-400 hover:text-cyan-300 cursor-pointer"
                  >
                    <Plus className="h-3 w-3" /> Add URL
                  </button>
                )}
              </div>
              {editing ? (
                <div className="space-y-2">
                  {draft.data.urls.map((u, idx) => (
                    <div key={idx} className="flex gap-2">
                      <input
                        type="text"
                        value={u}
                        onChange={(e) => {
                          if (draft.data.type !== "login") return;
                          const urls = [...draft.data.urls];
                          urls[idx] = e.target.value;
                          setDraft({ ...draft, data: { ...draft.data, urls } });
                        }}
                        placeholder="https://example.com"
                        className="flex-1 rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
                      />
                      <button
                        type="button"
                        onClick={() => {
                          if (draft.data.type !== "login") return;
                          const urls = draft.data.urls.filter((_, i) => i !== idx);
                          setDraft({ ...draft, data: { ...draft.data, urls } });
                        }}
                        className="rounded-lg border border-zinc-800 px-2 text-zinc-400 hover:text-red-400 cursor-pointer"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))}
                  {draft.data.urls.length === 0 && (
                    <p className="text-xs text-zinc-600">No URLs added</p>
                  )}
                </div>
              ) : draft.data.urls.length > 0 ? (
                <div className="space-y-1.5">
                  {draft.data.urls.map((u, idx) => (
                    <div
                      key={idx}
                      className="flex items-center justify-between gap-2 font-mono text-xs text-cyan-300"
                    >
                      <span className="truncate selectable">{u}</span>
                      <button
                        type="button"
                        onClick={() => void onCopy(u, "URL")}
                        className="shrink-0 rounded p-1 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200 cursor-pointer"
                      >
                        <Copy className="h-3 w-3" />
                      </button>
                    </div>
                  ))}
                </div>
              ) : (
                <span className="text-xs text-zinc-600">—</span>
              )}
            </div>

            {/* Custom Fields */}
            <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-3.5">
              <div className="flex items-center justify-between mb-2">
                <span className="text-[11px] font-medium text-zinc-400">Custom Fields</span>
                {editing && (
                  <button
                    type="button"
                    onClick={() => {
                      if (draft.data.type !== "login") return;
                      const cf: CustomField = { name: "", value: "", field_type: "text" };
                      setDraft({
                        ...draft,
                        data: {
                          ...draft.data,
                          custom_fields: [...draft.data.custom_fields, cf],
                        },
                      });
                    }}
                    className="inline-flex items-center gap-1 text-[11px] text-cyan-400 hover:text-cyan-300 cursor-pointer"
                  >
                    <Plus className="h-3 w-3" /> Add Field
                  </button>
                )}
              </div>
              {editing ? (
                <div className="space-y-2">
                  {draft.data.custom_fields.map((cf, idx) => (
                    <div key={idx} className="flex items-center gap-2">
                      <select
                        value={cf.field_type}
                        onChange={(e) => {
                          if (draft.data.type !== "login") return;
                          const list = [...draft.data.custom_fields];
                          list[idx] = {
                            ...cf,
                            field_type: e.target.value as CustomFieldType,
                            value: e.target.value === "boolean" ? "true" : cf.value,
                          };
                          setDraft({ ...draft, data: { ...draft.data, custom_fields: list } });
                        }}
                        className="rounded-lg border border-zinc-700 bg-zinc-950 px-2 py-1.5 text-xs text-zinc-300"
                      >
                        <option value="text">Text</option>
                        <option value="hidden">Hidden</option>
                        <option value="boolean">Boolean</option>
                      </select>
                      <input
                        type="text"
                        value={cf.name}
                        onChange={(e) => {
                          if (draft.data.type !== "login") return;
                          const list = [...draft.data.custom_fields];
                          list[idx] = { ...cf, name: e.target.value };
                          setDraft({ ...draft, data: { ...draft.data, custom_fields: list } });
                        }}
                        placeholder="Field name"
                        className="w-36 rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-200"
                      />
                      {cf.field_type === "boolean" ? (
                        <label className="flex flex-1 items-center gap-2 text-xs text-zinc-300">
                          <input
                            type="checkbox"
                            checked={cf.value === "true"}
                            onChange={(e) => {
                              if (draft.data.type !== "login") return;
                              const list = [...draft.data.custom_fields];
                              list[idx] = { ...cf, value: e.target.checked ? "true" : "false" };
                              setDraft({ ...draft, data: { ...draft.data, custom_fields: list } });
                            }}
                            className="accent-cyan-500"
                          />
                          {cf.value === "true" ? "Yes" : "No"}
                        </label>
                      ) : (
                        <input
                          type={cf.field_type === "hidden" ? "password" : "text"}
                          value={cf.value}
                          onChange={(e) => {
                            if (draft.data.type !== "login") return;
                            const list = [...draft.data.custom_fields];
                            list[idx] = { ...cf, value: e.target.value };
                            setDraft({ ...draft, data: { ...draft.data, custom_fields: list } });
                          }}
                          placeholder="Value"
                          className="flex-1 rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono text-xs text-zinc-200"
                        />
                      )}
                      <button
                        type="button"
                        onClick={() => {
                          if (draft.data.type !== "login") return;
                          const list = draft.data.custom_fields.filter((_, i) => i !== idx);
                          setDraft({ ...draft, data: { ...draft.data, custom_fields: list } });
                        }}
                        className="rounded p-1 text-zinc-500 hover:text-red-400 cursor-pointer"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))}
                  {draft.data.custom_fields.length === 0 && (
                    <p className="text-xs text-zinc-600">No custom fields</p>
                  )}
                </div>
              ) : draft.data.custom_fields.length > 0 ? (
                <div className="space-y-2">
                  {draft.data.custom_fields.map((cf, idx) => {
                    const rk = `cf-${idx}`;
                    return (
                      <div
                        key={idx}
                        className="flex items-center justify-between gap-2 rounded-lg border border-zinc-800/80 bg-zinc-950/60 px-3 py-2"
                      >
                        <div className="min-w-0">
                          <div className="text-[11px] text-zinc-400">{cf.name}</div>
                          <div className="text-xs mt-0.5">
                            {cf.field_type === "boolean" ? (
                              <span className="inline-flex items-center gap-1 text-cyan-300">
                                <Check className="h-3 w-3" />{" "}
                                {cf.value === "true" ? "Enabled / True" : "Disabled / False"}
                              </span>
                            ) : cf.field_type === "hidden" ? (
                              <ColorizedSecret value={cf.value} masked={!revealed[rk]} />
                            ) : (
                              <span className="font-mono text-zinc-200 selectable">{cf.value}</span>
                            )}
                          </div>
                        </div>
                        <div className="flex items-center gap-1 shrink-0">
                          {cf.field_type === "hidden" && (
                            <button
                              type="button"
                              onClick={() => toggleReveal(rk)}
                              className="rounded p-1 text-zinc-400 hover:bg-zinc-800 cursor-pointer"
                            >
                              {revealed[rk] ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                            </button>
                          )}
                          {cf.field_type !== "boolean" && (
                            <button
                              type="button"
                              onClick={() => void onCopy(cf.value, cf.name || "Field")}
                              className="rounded p-1 text-zinc-400 hover:bg-zinc-800 cursor-pointer"
                            >
                              <Copy className="h-3.5 w-3.5" />
                            </button>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <span className="text-xs text-zinc-600">—</span>
              )}
            </div>

            {/* Notes */}
            <NotesField
              editing={editing}
              value={draft.data.notes}
              onChange={(val) =>
                draft.data.type === "login" &&
                setDraft({ ...draft, data: { ...draft.data, notes: val } })
              }
            />

            {/* Password History */}
            {!editing && draft.data.password_history.length > 0 && (
              <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-3.5">
                <button
                  type="button"
                  onClick={() => setShowHistory((s) => !s)}
                  className="flex w-full items-center justify-between text-xs font-medium text-zinc-300 cursor-pointer"
                >
                  <span className="inline-flex items-center gap-1.5">
                    <Clock className="h-3.5 w-3.5 text-zinc-400" />
                    Password History ({draft.data.password_history.length})
                  </span>
                  <span className="text-[11px] text-cyan-400">
                    {showHistory ? "Hide" : "Show"}
                  </span>
                </button>
                {showHistory && (
                  <div className="mt-3 space-y-2 border-t border-zinc-800 pt-2.5">
                    {draft.data.password_history.map((h, i) => {
                      const hk = `hist-${i}`;
                      return (
                        <div
                          key={i}
                          className="flex items-center justify-between gap-2 text-xs"
                        >
                          <div className="min-w-0">
                            <ColorizedSecret
                              value={h.password}
                              masked={!revealed[hk]}
                            />
                            <div className="text-[10px] text-zinc-500">
                              Changed {new Date(h.changed_at).toLocaleString()}
                            </div>
                          </div>
                          <div className="flex items-center gap-1">
                            <button
                              type="button"
                              onClick={() => toggleReveal(hk)}
                              className="rounded p-1 text-zinc-400 hover:bg-zinc-800 cursor-pointer"
                            >
                              {revealed[hk] ? <EyeOff className="h-3 w-3" /> : <Eye className="h-3 w-3" />}
                            </button>
                            <button
                              type="button"
                              onClick={() => void onCopy(h.password, "Historical Password")}
                              className="rounded p-1 text-zinc-400 hover:bg-zinc-800 cursor-pointer"
                            >
                              <Copy className="h-3 w-3" />
                            </button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {/* CREDIT / DEBIT CARD */}
        {draft.data.type === "card" && (
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-3">
              <FieldCard
                label="Cardholder Name"
                editing={editing}
                value={draft.data.cardholder}
                onCopy={
                  draft.data.cardholder
                    ? () => void onCopy(draft.data.type === "card" ? draft.data.cardholder : "", "Cardholder")
                    : undefined
                }
              >
                {editing ? (
                  <input
                    type="text"
                    value={draft.data.cardholder}
                    onChange={(e) =>
                      draft.data.type === "card" &&
                      setDraft({ ...draft, data: { ...draft.data, cardholder: e.target.value } })
                    }
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-sm text-zinc-100"
                  />
                ) : (
                  <span className="text-sm text-zinc-100 selectable">{draft.data.cardholder || "—"}</span>
                )}
              </FieldCard>

              <FieldCard label="Brand / Network" editing={editing} value={draft.data.brand}>
                {editing ? (
                  <input
                    type="text"
                    value={draft.data.brand}
                    onChange={(e) =>
                      draft.data.type === "card" &&
                      setDraft({ ...draft, data: { ...draft.data, brand: e.target.value } })
                    }
                    placeholder="Visa / Mastercard / Amex"
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-sm text-zinc-100"
                  />
                ) : (
                  <span className="text-sm text-zinc-100">{draft.data.brand || "—"}</span>
                )}
              </FieldCard>
            </div>

            <FieldCard
              label="Card Number"
              editing={editing}
              value={draft.data.number}
              onCopy={
                draft.data.number
                  ? () => void onCopy(draft.data.type === "card" ? draft.data.number : "", "Card Number")
                  : undefined
              }
            >
              {editing ? (
                <input
                  type="text"
                  value={draft.data.number}
                  onChange={(e) =>
                    draft.data.type === "card" &&
                    setDraft({ ...draft, data: { ...draft.data, number: e.target.value } })
                  }
                  placeholder="4532 •••• •••• 1234"
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-sm text-zinc-100"
                />
              ) : (
                <ColorizedSecret
                  value={draft.data.number}
                  masked={!revealed.cardnum}
                />
              )}
              {!editing && draft.data.number && (
                <button
                  type="button"
                  onClick={() => toggleReveal("cardnum")}
                  className="ml-2 text-xs text-cyan-400 hover:underline cursor-pointer"
                >
                  {revealed.cardnum ? "Hide" : "Reveal"}
                </button>
              )}
            </FieldCard>

            <div className="grid grid-cols-3 gap-3">
              <FieldCard label="Expiry (MM / YYYY)" editing={editing} value={`${draft.data.expiry_month}/${draft.data.expiry_year}`}>
                {editing ? (
                  <div className="flex gap-1.5">
                    <input
                      type="text"
                      value={draft.data.expiry_month}
                      onChange={(e) =>
                        draft.data.type === "card" &&
                        setDraft({ ...draft, data: { ...draft.data, expiry_month: e.target.value } })
                      }
                      placeholder="MM"
                      className="w-16 rounded-lg border border-zinc-700 bg-zinc-950 px-2 py-1.5 font-mono text-xs text-zinc-100"
                    />
                    <input
                      type="text"
                      value={draft.data.expiry_year}
                      onChange={(e) =>
                        draft.data.type === "card" &&
                        setDraft({ ...draft, data: { ...draft.data, expiry_year: e.target.value } })
                      }
                      placeholder="YYYY"
                      className="flex-1 rounded-lg border border-zinc-700 bg-zinc-950 px-2 py-1.5 font-mono text-xs text-zinc-100"
                    />
                  </div>
                ) : (
                  <span className="font-mono text-sm text-zinc-100">
                    {draft.data.expiry_month || "--"} / {draft.data.expiry_year || "----"}
                  </span>
                )}
              </FieldCard>

              <SecretInlineField
                label="CVV"
                editing={editing}
                value={draft.data.cvv}
                revealed={!!revealed.cvv}
                onToggleReveal={() => toggleReveal("cvv")}
                onChange={(v) =>
                  draft.data.type === "card" &&
                  setDraft({ ...draft, data: { ...draft.data, cvv: v } })
                }
                onCopy={() => draft.data.type === "card" && void onCopy(draft.data.cvv, "CVV")}
              />

              <SecretInlineField
                label="PIN"
                editing={editing}
                value={draft.data.pin}
                revealed={!!revealed.pin}
                onToggleReveal={() => toggleReveal("pin")}
                onChange={(v) =>
                  draft.data.type === "card" &&
                  setDraft({ ...draft, data: { ...draft.data, pin: v } })
                }
                onCopy={() => draft.data.type === "card" && void onCopy(draft.data.pin, "PIN")}
              />
            </div>

            <NotesField
              editing={editing}
              value={draft.data.notes}
              onChange={(val) =>
                draft.data.type === "card" &&
                setDraft({ ...draft, data: { ...draft.data, notes: val } })
              }
            />
          </div>
        )}

        {/* SECURE NOTE */}
        {draft.data.type === "secure_note" && (
          <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-4">
            <div className="flex items-center justify-between mb-2">
              <span className="text-[11px] font-medium text-zinc-400">
                Encrypted Markdown Note
              </span>
              {!editing && draft.data.content && (
                <button
                  type="button"
                  onClick={() =>
                    draft.data.type === "secure_note" &&
                    void onCopy(draft.data.content, "Secure Note")
                  }
                  className="inline-flex items-center gap-1 rounded border border-zinc-700 bg-zinc-800 px-2 py-0.5 text-[11px] text-zinc-200 hover:border-cyan-500/50 cursor-pointer"
                >
                  <Copy className="h-3 w-3" /> Copy
                </button>
              )}
            </div>
            {editing ? (
              <textarea
                rows={14}
                value={draft.data.content}
                onChange={(e) =>
                  draft.data.type === "secure_note" &&
                  setDraft({ ...draft, data: { ...draft.data, content: e.target.value } })
                }
                placeholder="Write encrypted Markdown notes here…"
                className="w-full rounded-lg border border-zinc-700 bg-zinc-950 p-3 font-mono text-xs leading-relaxed text-zinc-100 focus:border-cyan-500 focus:outline-none"
              />
            ) : (
              <pre className="whitespace-pre-wrap font-mono text-xs leading-relaxed text-zinc-200 selectable">
                {draft.data.content || "Empty note"}
              </pre>
            )}
          </div>
        )}

        {/* RECOVERY / SSH / API KEY */}
        {draft.data.type === "recovery_key" && (
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-3">
              <FieldCard label="Key Type" editing={editing} value={draft.data.key_type}>
                {editing ? (
                  <select
                    value={draft.data.key_type}
                    onChange={(e) =>
                      draft.data.type === "recovery_key" &&
                      setDraft({ ...draft, data: { ...draft.data, key_type: e.target.value } })
                    }
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-xs text-zinc-100"
                  >
                    <option value="SSH Private Key">SSH Private Key</option>
                    <option value="API Token">API Token</option>
                    <option value="Seed Phrase">Seed Phrase</option>
                    <option value="Recovery Key">Recovery Key</option>
                  </select>
                ) : (
                  <span className="text-sm font-medium text-amber-300">{draft.data.key_type}</span>
                )}
              </FieldCard>

              <FieldCard
                label="Identifier / Public Key / Key ID"
                editing={editing}
                value={draft.data.identifier}
                onCopy={
                  draft.data.identifier
                    ? () =>
                        draft.data.type === "recovery_key" &&
                        void onCopy(draft.data.identifier, "Identifier")
                    : undefined
                }
              >
                {editing ? (
                  <input
                    type="text"
                    value={draft.data.identifier}
                    onChange={(e) =>
                      draft.data.type === "recovery_key" &&
                      setDraft({ ...draft, data: { ...draft.data, identifier: e.target.value } })
                    }
                    placeholder="id_ed25519 / AKIA… / Wallet name"
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100"
                  />
                ) : (
                  <span className="font-mono text-xs text-zinc-200 selectable">
                    {draft.data.identifier || "—"}
                  </span>
                )}
              </FieldCard>
            </div>

            <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-3.5">
              <div className="flex items-center justify-between mb-1.5">
                <span className="text-[11px] font-medium text-zinc-400">
                  Private Key / Token / Seed Phrase
                </span>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => toggleReveal("key_secret")}
                    className="rounded p-1 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200 cursor-pointer"
                  >
                    {revealed.key_secret ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                  </button>
                  {!editing && draft.data.secret_value && (
                    <button
                      type="button"
                      onClick={() =>
                        draft.data.type === "recovery_key" &&
                        void onCopy(draft.data.secret_value, "Secret Key")
                      }
                      className="inline-flex items-center gap-1 rounded border border-zinc-700 bg-zinc-800 px-2 py-0.5 text-[11px] text-zinc-200 hover:border-cyan-500/50 cursor-pointer"
                    >
                      <Copy className="h-3 w-3" /> Copy
                    </button>
                  )}
                </div>
              </div>
              {editing ? (
                <textarea
                  rows={6}
                  value={draft.data.secret_value}
                  onChange={(e) =>
                    draft.data.type === "recovery_key" &&
                    setDraft({ ...draft, data: { ...draft.data, secret_value: e.target.value } })
                  }
                  placeholder="-----BEGIN OPENSSH PRIVATE KEY----- or 24-word seed phrase…"
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 p-3 font-mono text-xs text-zinc-100 focus:border-cyan-500 focus:outline-none"
                />
              ) : (
                <pre className="whitespace-pre-wrap break-all font-mono text-xs text-zinc-200">
                  {revealed.key_secret ? (
                    <ColorizedSecret value={draft.data.secret_value} />
                  ) : (
                    <span className="text-zinc-500 tracking-widest">
                      ••••••••••••••••••••••••••••••••
                    </span>
                  )}
                </pre>
              )}
            </div>

            <SecretInlineField
              label="Key Passphrase (Optional)"
              editing={editing}
              value={draft.data.passphrase}
              revealed={!!revealed.key_pass}
              onToggleReveal={() => toggleReveal("key_pass")}
              onChange={(v) =>
                draft.data.type === "recovery_key" &&
                setDraft({ ...draft, data: { ...draft.data, passphrase: v } })
              }
              onCopy={() =>
                draft.data.type === "recovery_key" &&
                void onCopy(draft.data.passphrase, "Key Passphrase")
              }
            />

            <NotesField
              editing={editing}
              value={draft.data.notes}
              onChange={(val) =>
                draft.data.type === "recovery_key" &&
                setDraft({ ...draft, data: { ...draft.data, notes: val } })
              }
            />
          </div>
        )}

        {/* Tags & Metadata */}
        {!editing && (
          <div className="border-t border-zinc-800/80 pt-4 text-[11px] text-zinc-500 space-y-2">
            {item.tags.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {item.tags.map((t) => (
                  <span
                    key={t}
                    className="rounded-md border border-zinc-800 bg-zinc-900 px-2 py-0.5 text-zinc-400"
                  >
                    #{t}
                  </span>
                ))}
              </div>
            )}
            <div className="flex gap-4">
              <span>Created: {new Date(item.created_at).toLocaleString()}</span>
              <span>Updated: {new Date(item.updated_at).toLocaleString()}</span>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

function FieldCard({
  label,
  editing,
  value,
  onCopy,
  children,
}: {
  label: string;
  editing: boolean;
  value: string;
  onCopy?: () => void;
  children: React.ReactNode;
}) {
  return (
    <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-3.5">
      <div className="flex items-center justify-between mb-1.5">
        <span className="text-[11px] font-medium text-zinc-400">{label}</span>
        {!editing && value && onCopy && (
          <button
            type="button"
            onClick={onCopy}
            className="inline-flex items-center gap-1 rounded border border-zinc-700 bg-zinc-800 px-2 py-0.5 text-[11px] text-zinc-200 hover:border-cyan-500/50 cursor-pointer"
          >
            <Copy className="h-3 w-3" /> Copy
          </button>
        )}
      </div>
      {children}
    </div>
  );
}

function SecretInlineField({
  label,
  editing,
  value,
  revealed,
  onToggleReveal,
  onChange,
  onCopy,
}: {
  label: string;
  editing: boolean;
  value: string;
  revealed: boolean;
  onToggleReveal: () => void;
  onChange: (v: string) => void;
  onCopy: () => void;
}) {
  return (
    <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-3.5">
      <div className="flex items-center justify-between mb-1.5">
        <span className="text-[11px] font-medium text-zinc-400">{label}</span>
        <div className="flex items-center gap-1">
          <button
            type="button"
            onClick={onToggleReveal}
            className="rounded p-1 text-zinc-400 hover:bg-zinc-800 cursor-pointer"
          >
            {revealed ? <EyeOff className="h-3 w-3" /> : <Eye className="h-3 w-3" />}
          </button>
          {!editing && value && (
            <button
              type="button"
              onClick={onCopy}
              className="rounded p-1 text-zinc-400 hover:bg-zinc-800 cursor-pointer"
            >
              <Copy className="h-3 w-3" />
            </button>
          )}
        </div>
      </div>
      {editing ? (
        <input
          type={revealed ? "text" : "password"}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono text-xs text-zinc-100"
        />
      ) : value ? (
        <ColorizedSecret value={value} masked={!revealed} className="text-sm" />
      ) : (
        <span className="text-xs text-zinc-600">—</span>
      )}
    </div>
  );
}

function NotesField({
  editing,
  value,
  onChange,
}: {
  editing: boolean;
  value: string;
  onChange: (v: string) => void;
}) {
  return (
    <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-3.5">
      <span className="block text-[11px] font-medium text-zinc-400 mb-1.5">Notes</span>
      {editing ? (
        <textarea
          rows={4}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          placeholder="Optional encrypted notes…"
          className="w-full rounded-lg border border-zinc-700 bg-zinc-950 p-2.5 text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
        />
      ) : (
        <p className="whitespace-pre-wrap text-xs text-zinc-300 selectable">
          {value || <span className="text-zinc-600">—</span>}
        </p>
      )}
    </div>
  );
}
