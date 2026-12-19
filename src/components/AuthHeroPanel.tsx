import { EyeOff, KeyRound, ShieldCheck, Smartphone, WifiOff } from "lucide-react";
import heroImg from "../assets/ironvault-hero.jpg";

interface AuthHeroPanelProps {
  mode: "setup" | "unlock" | "totp";
}

export function AuthHeroPanel({ mode }: AuthHeroPanelProps) {
  const headline =
    mode === "totp"
      ? "Two-Factor Vault Verification"
      : mode === "setup"
        ? "Zero-Knowledge Offline Vault"
        : "Hardened Personal Vault";

  const subtext =
    mode === "totp"
      ? "Your vault payload stays encrypted in memory until your live Google Authenticator or single-use recovery code is verified inside Rust."
      : mode === "setup"
        ? "All cryptography, key derivation, and storage happen 100% offline in Rust with tamper-proof AES-256-GCM AAD headers."
        : "Protected with Argon2id (64 MiB), AES-256-GCM + AAD, Win+V clipboard exclusion, and Windows capture shield.";

  return (
    <div className="relative hidden md:flex h-full flex-col justify-between overflow-hidden border-r border-zinc-800/80 bg-[#09090b] p-7">
      {/* Subtle ambient background image */}
      <img
        src={heroImg}
        alt="IronVault Security Shield"
        className="pointer-events-none absolute inset-0 h-full w-full object-cover object-center opacity-95 select-none"
      />
      {/* Top & bottom dark gradient vignettes for crisp text legibility */}
      <div
        className="pointer-events-none absolute inset-0"
        style={{
          background:
            "linear-gradient(180deg, rgba(9,9,11,0.82) 0%, rgba(9,9,11,0.18) 38%, rgba(9,9,11,0.22) 64%, rgba(9,9,11,0.94) 100%)",
        }}
      />

      {/* Top Brand Header */}
      <div className="relative z-10 flex items-center justify-between">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-cyan-500/35 bg-zinc-950/80 backdrop-blur-sm">
            <ShieldCheck className="h-4 w-4 text-cyan-400" />
          </div>
          <div>
            <div className="text-sm font-semibold tracking-tight text-zinc-100">
              IronVault
            </div>
            <div className="text-[10px] text-zinc-400">
              Personal Offline Edition
            </div>
          </div>
        </div>

        <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/35 bg-zinc-950/75 px-2.5 py-1 text-[11px] font-medium text-emerald-300 backdrop-blur-sm">
          <WifiOff className="h-3 w-3" />
          Zero Network
        </span>
      </div>

      {/* Bottom Security Highlights */}
      <div className="relative z-10 space-y-4">
        <div>
          <h2 className="text-lg font-semibold tracking-tight text-zinc-100">
            {headline}
          </h2>
          <p className="mt-1.5 text-xs leading-relaxed text-zinc-400 max-w-md">
            {subtext}
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <span className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-950/80 px-2.5 py-1 text-[11px] text-zinc-300 backdrop-blur-sm">
            <KeyRound className="h-3 w-3 text-cyan-400" />
            Argon2id + AES-256-GCM
          </span>
          <span className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-950/80 px-2.5 py-1 text-[11px] text-zinc-300 backdrop-blur-sm">
            <Smartphone className="h-3 w-3 text-cyan-400" />
            Offline Google Auth 2FA
          </span>
          <span className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-950/80 px-2.5 py-1 text-[11px] text-zinc-300 backdrop-blur-sm">
            <EyeOff className="h-3 w-3 text-amber-400" />
            Screen & Clipboard Shield
          </span>
        </div>

        <div className="border-t border-zinc-800/80 pt-3 text-[11px] text-zinc-500">
          Made by <span className="font-medium text-zinc-300">Muhammad Aneeq Khan</span>
        </div>
      </div>
    </div>
  );
}
