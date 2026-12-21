import { useCallback, useEffect, useRef, useState } from "react";
import { AtSign, Copy, Dice5, RefreshCw, ShieldCheck } from "lucide-react";
import { api } from "../api";
import type {
  GeneratedSecret,
  PassphraseCapitalization,
  PassphraseGenOptions,
  PasswordGenOptions,
  UsernameGenMode,
  UsernameGenOptions,
} from "../types";
import { ColorizedSecret } from "./ColorizedSecret";

interface GeneratorViewProps {
  onCopy: (secret: string, label: string) => Promise<void>;
}

export function GeneratorView({ onCopy }: GeneratorViewProps) {
  const [mode, setMode] = useState<"password" | "passphrase" | "username">("password");
  const [pwOpts, setPwOpts] = useState<PasswordGenOptions>({
    length: 24,
    uppercase: true,
    lowercase: true,
    digits: true,
    symbols: true,
    exclude_ambiguous: true,
  });
  const [ppOpts, setPpOpts] = useState<PassphraseGenOptions>({
    word_count: 6,
    separator: "-",
    capitalization: "title",
    include_number: true,
  });
  const [userOpts, setUserOpts] = useState<UsernameGenOptions>({
    mode: "random_word",
    word_count: 2,
    capitalize: true,
    include_number: true,
    separator: "",
    base_email: "",
    custom_domain: "",
    website: "",
  });
  const [plusShortDigits, setPlusShortDigits] = useState(true);
  const [result, setResult] = useState<GeneratedSecret | null>(null);
  const [error, setError] = useState<string | null>(null);
  const requestSeqRef = useRef(0);

  const switchMode = (nextMode: "password" | "passphrase" | "username") => {
    if (nextMode === mode) return;
    setResult(null);
    setError(null);
    setMode(nextMode);
  };

  const regenerate = useCallback(async () => {
    const seq = ++requestSeqRef.current;
    setError(null);
    try {
      let next: GeneratedSecret;
      if (mode === "password") {
        next = await api.generateRandomPassword(pwOpts);
      } else if (mode === "passphrase") {
        next = await api.generateDicewarePassphrase(ppOpts);
      } else {
        const effectiveUserOpts: UsernameGenOptions =
          userOpts.mode === "plus_addressed_email"
            ? { ...userOpts, include_number: plusShortDigits }
            : userOpts;
        next = await api.generateOfflineUsername(effectiveUserOpts);
      }
      if (seq === requestSeqRef.current) {
        setResult(next);
      }
    } catch (e) {
      if (seq === requestSeqRef.current) {
        setResult(null);
        setError(String(e));
      }
    }
  }, [mode, pwOpts, ppOpts, userOpts, plusShortDigits]);

  useEffect(() => {
    void regenerate();
  }, [regenerate]);

  const strengthColor =
    !result
      ? "text-zinc-400"
      : mode === "username"
        ? "text-cyan-400"
        : result.entropy_bits >= 80
          ? "text-emerald-400"
          : result.entropy_bits >= 60
            ? "text-cyan-400"
            : result.entropy_bits >= 40
              ? "text-amber-400"
              : "text-red-400";

  return (
    <div className="h-full overflow-y-auto bg-zinc-950 p-7">
      <div className="mx-auto max-w-2xl space-y-6">
        <div>
          <h1 className="text-xl font-semibold text-zinc-100 flex items-center gap-2.5">
            <Dice5 className="h-5 w-5 text-cyan-400" />
            Cryptographic Generator
          </h1>
          <p className="text-xs text-zinc-400 mt-1">
            Generated strictly inside Rust via OS CSPRNG (`OsRng`) with bundled offline EFF Diceware wordlist.
          </p>
        </div>

        {/* Mode Tabs */}
        <div className="grid grid-cols-3 rounded-xl border border-zinc-800 bg-zinc-900 p-1 text-xs">
          <button
            type="button"
            onClick={() => switchMode("password")}
            className={`rounded-lg py-2 font-medium transition-colors cursor-pointer ${
              mode === "password"
                ? "bg-zinc-800 text-cyan-300"
                : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            Random Password
          </button>
          <button
            type="button"
            onClick={() => switchMode("passphrase")}
            className={`rounded-lg py-2 font-medium transition-colors cursor-pointer ${
              mode === "passphrase"
                ? "bg-zinc-800 text-cyan-300"
                : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            Diceware Passphrase
          </button>
          <button
            type="button"
            onClick={() => switchMode("username")}
            className={`rounded-lg py-2 font-medium transition-colors cursor-pointer inline-flex items-center justify-center gap-1.5 ${
              mode === "username"
                ? "bg-zinc-800 text-cyan-300"
                : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <AtSign className="h-3.5 w-3.5" />
            Username
          </button>
        </div>

        {/* Live Output Box */}
        <div className="rounded-2xl border border-zinc-800 bg-zinc-900/70 p-5">
          <div className="min-h-[64px] flex items-center justify-center rounded-xl border border-zinc-800 bg-zinc-950 px-4 py-4 text-center text-lg leading-relaxed">
            {result ? (
              mode === "username" ? (
                <span className="font-mono text-cyan-300 break-all selectable">
                  {result.value}
                </span>
              ) : (
                <ColorizedSecret value={result.value} />
              )
            ) : (
              <span className="text-xs text-amber-300">{error}</span>
            )}
          </div>

          <div className="mt-4 flex items-center justify-between">
            <div className="flex items-center gap-3 text-xs">
              <span className={`inline-flex items-center gap-1 font-semibold ${strengthColor}`}>
                <ShieldCheck className="h-4 w-4" />
                {result?.strength_label ?? "—"}
              </span>
              {result && (
                <span className="font-mono text-zinc-400">
                  {result.entropy_bits.toFixed(1)} bits of entropy
                </span>
              )}
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => void regenerate()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-800 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-700 cursor-pointer"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                Regenerate
              </button>
              <button
                type="button"
                disabled={!result}
                onClick={() =>
                  result &&
                  void onCopy(
                    result.value,
                    mode === "username" ? "Generated Username" : "Generated Secret",
                  )
                }
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3.5 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
              >
                <Copy className="h-3.5 w-3.5" />
                {mode === "username" ? "Copy Username" : "Protected Copy"}
              </button>
            </div>
          </div>
        </div>

        {/* Options */}
        {mode === "password" ? (
          <div className="rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5 space-y-4">
            <div>
              <div className="flex items-center justify-between text-xs mb-2">
                <span className="text-zinc-300 font-medium">Length</span>
                <span className="font-mono text-cyan-400 font-semibold">
                  {pwOpts.length} characters
                </span>
              </div>
              <input
                type="range"
                min={8}
                max={128}
                value={pwOpts.length}
                onChange={(e) =>
                  setPwOpts({ ...pwOpts, length: Number(e.target.value) })
                }
                className="w-full accent-cyan-500 cursor-pointer"
              />
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs">
              {(
                [
                  ["uppercase", "Uppercase (A–Z)"],
                  ["lowercase", "Lowercase (a–z)"],
                  ["digits", "Digits (0–9)"],
                  ["symbols", "Symbols (!@#$%…)"],
                  ["exclude_ambiguous", "Exclude Ambiguous (0O1lI)"],
                ] as const
              ).map(([key, label]) => (
                <label
                  key={key}
                  className="flex items-center justify-between rounded-lg border border-zinc-800 bg-zinc-950/70 px-3.5 py-2.5 cursor-pointer"
                >
                  <span className="text-zinc-300">{label}</span>
                  <input
                    type="checkbox"
                    checked={pwOpts[key]}
                    onChange={(e) =>
                      setPwOpts({ ...pwOpts, [key]: e.target.checked })
                    }
                    className="h-4 w-4 accent-cyan-500 cursor-pointer"
                  />
                </label>
              ))}
            </div>
          </div>
        ) : mode === "passphrase" ? (
          <div className="rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5 space-y-4">
            <div>
              <div className="flex items-center justify-between text-xs mb-2">
                <span className="text-zinc-300 font-medium">Word Count</span>
                <span className="font-mono text-cyan-400 font-semibold">
                  {ppOpts.word_count} words
                </span>
              </div>
              <input
                type="range"
                min={4}
                max={10}
                value={ppOpts.word_count}
                onChange={(e) =>
                  setPpOpts({ ...ppOpts, word_count: Number(e.target.value) })
                }
                className="w-full accent-cyan-500 cursor-pointer"
              />
            </div>

            <div className="grid grid-cols-3 gap-3 text-xs">
              <div>
                <label className="block text-zinc-400 mb-1.5">Separator</label>
                <input
                  type="text"
                  maxLength={3}
                  value={ppOpts.separator}
                  placeholder="(none)"
                  onChange={(e) =>
                    setPpOpts({ ...ppOpts, separator: e.target.value })
                  }
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100 placeholder:text-zinc-600"
                />
              </div>

              <div>
                <label className="block text-zinc-400 mb-1.5">Capitalization</label>
                <select
                  value={ppOpts.capitalization}
                  onChange={(e) =>
                    setPpOpts({
                      ...ppOpts,
                      capitalization: e.target.value as PassphraseCapitalization,
                    })
                  }
                  className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-zinc-100"
                >
                  <option value="none">lowercase</option>
                  <option value="title">Title Case</option>
                  <option value="upper">UPPERCASE</option>
                </select>
              </div>

              <label className="flex items-center justify-between rounded-lg border border-zinc-800 bg-zinc-950/70 px-3 py-2 mt-5 cursor-pointer">
                <span className="text-zinc-300">Add Number</span>
                <input
                  type="checkbox"
                  checked={ppOpts.include_number}
                  onChange={(e) =>
                    setPpOpts({ ...ppOpts, include_number: e.target.checked })
                  }
                  className="h-4 w-4 accent-cyan-500 cursor-pointer"
                />
              </label>
            </div>
          </div>
        ) : (
          <div className="rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5 space-y-4 text-xs">
            <div>
              <label className="block text-zinc-400 mb-1.5">Offline Username Style</label>
              <div className="grid grid-cols-3 gap-2">
                {(
                  [
                    ["random_word", "Random Word", "CrispLantern482"],
                    ["plus_addressed_email", "Plus-Addressed Email", "you+github49@domain.com"],
                    ["catch_all_domain", "Catch-All Domain", "github.x9k2@yourdomain.com"],
                  ] as const
                ).map(([val, title, example]) => (
                  <button
                    key={val}
                    type="button"
                    onClick={() =>
                      setUserOpts({ ...userOpts, mode: val as UsernameGenMode })
                    }
                    className={`rounded-xl border p-2.5 text-left transition-colors cursor-pointer ${
                      userOpts.mode === val
                        ? "border-cyan-500/50 bg-cyan-500/10 text-cyan-200"
                        : "border-zinc-800 bg-zinc-950/70 text-zinc-400 hover:text-zinc-200"
                    }`}
                  >
                    <div className="font-semibold text-[11px]">{title}</div>
                    <div className="font-mono text-[10px] text-zinc-500 truncate mt-0.5">
                      {example}
                    </div>
                  </button>
                ))}
              </div>
            </div>

            {userOpts.mode === "random_word" && (
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-zinc-400 mb-1.5">Word Count</label>
                  <select
                    value={userOpts.word_count}
                    onChange={(e) =>
                      setUserOpts({ ...userOpts, word_count: Number(e.target.value) })
                    }
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-zinc-100"
                  >
                    <option value={1}>1 Word</option>
                    <option value={2}>2 Words (Default)</option>
                    <option value={3}>3 Words</option>
                  </select>
                </div>
                <div>
                  <label className="block text-zinc-400 mb-1.5">Separator (optional)</label>
                  <select
                    value={userOpts.separator}
                    onChange={(e) =>
                      setUserOpts({ ...userOpts, separator: e.target.value })
                    }
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100"
                  >
                    <option value="">None (CrispLantern482)</option>
                    <option value="-">Hyphen (-)</option>
                    <option value="_">Underscore (_)</option>
                    <option value=".">Dot (.)</option>
                  </select>
                </div>
                <label className="flex items-center justify-between rounded-lg border border-zinc-800 bg-zinc-950/70 px-3.5 py-2.5 cursor-pointer">
                  <span className="text-zinc-300">Capitalize Words</span>
                  <input
                    type="checkbox"
                    checked={userOpts.capitalize}
                    onChange={(e) =>
                      setUserOpts({ ...userOpts, capitalize: e.target.checked })
                    }
                    className="h-4 w-4 accent-cyan-500 cursor-pointer"
                  />
                </label>
                <label className="flex items-center justify-between rounded-lg border border-zinc-800 bg-zinc-950/70 px-3.5 py-2.5 cursor-pointer">
                  <span className="text-zinc-300">Include Random Number</span>
                  <input
                    type="checkbox"
                    checked={userOpts.include_number}
                    onChange={(e) =>
                      setUserOpts({ ...userOpts, include_number: e.target.checked })
                    }
                    className="h-4 w-4 accent-cyan-500 cursor-pointer"
                  />
                </label>
              </div>
            )}

            {userOpts.mode === "plus_addressed_email" && (
              <div className="space-y-3">
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-zinc-400 mb-1.5">Your Base Email Address</label>
                    <input
                      type="email"
                      value={userOpts.base_email}
                      onChange={(e) =>
                        setUserOpts({ ...userOpts, base_email: e.target.value })
                      }
                      placeholder="you@domain.com"
                      className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100 focus:border-cyan-500 focus:outline-none"
                    />
                  </div>
                  <div>
                    <label className="block text-zinc-400 mb-1.5">
                      Website / Service Tag (optional)
                    </label>
                    <input
                      type="text"
                      value={userOpts.website}
                      onChange={(e) =>
                        setUserOpts({ ...userOpts, website: e.target.value })
                      }
                      placeholder="github or https://github.com"
                      className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100 focus:border-cyan-500 focus:outline-none"
                    />
                  </div>
                </div>
                <label className="flex items-center justify-between rounded-lg border border-zinc-800 bg-zinc-950/70 px-3.5 py-2.5 cursor-pointer">
                  <span className="text-zinc-300">Use short 2-digit suffix (off = 4-char letters token)</span>
                  <input
                    type="checkbox"
                    checked={plusShortDigits}
                    onChange={(e) => setPlusShortDigits(e.target.checked)}
                    className="h-4 w-4 accent-cyan-500 cursor-pointer"
                  />
                </label>
              </div>
            )}

            {userOpts.mode === "catch_all_domain" && (
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-zinc-400 mb-1.5">Your Custom Catch-All Domain</label>
                  <input
                    type="text"
                    value={userOpts.custom_domain}
                    onChange={(e) =>
                      setUserOpts({ ...userOpts, custom_domain: e.target.value })
                    }
                    placeholder="yourdomain.com"
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100 focus:border-cyan-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-zinc-400 mb-1.5">
                    Website / Prefix (optional)
                  </label>
                  <input
                    type="text"
                    value={userOpts.website}
                    onChange={(e) =>
                      setUserOpts({ ...userOpts, website: e.target.value })
                    }
                    placeholder="github (blank = random word)"
                    className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-zinc-100 focus:border-cyan-500 focus:outline-none"
                  />
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
