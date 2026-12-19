interface ColorizedSecretProps {
  value: string;
  masked?: boolean;
  className?: string;
}

/**
 * Renders secrets in crisp monospace with color-coded characters:
 * letters white, digits cyan, symbols amber.
 */
export function ColorizedSecret({
  value,
  masked = false,
  className = "",
}: ColorizedSecretProps) {
  if (masked) {
    return (
      <span className={`font-mono tracking-widest text-zinc-400 ${className}`}>
        {"•".repeat(Math.min(Math.max(value.length, 8), 20))}
      </span>
    );
  }

  return (
    <span className={`font-mono break-all selectable ${className}`}>
      {Array.from(value).map((ch, i) => {
        if (/[0-9]/.test(ch)) {
          return (
            <span key={i} className="text-cyan-400">
              {ch}
            </span>
          );
        }
        if (/[a-zA-Z]/.test(ch)) {
          return (
            <span key={i} className="text-zinc-100">
              {ch}
            </span>
          );
        }
        return (
          <span key={i} className="text-amber-400">
            {ch}
          </span>
        );
      })}
    </span>
  );
}
