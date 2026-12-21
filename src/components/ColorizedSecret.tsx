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
  if (!value) {
    return <span className={`font-mono text-zinc-600 ${className}`}>—</span>;
  }

  if (masked) {
    // Fixed bullet count so masked rendering never leaks password length
    return (
      <span className={`font-mono tracking-widest text-zinc-400 ${className}`}>
        ••••••••••••
      </span>
    );
  }

  return (
    <span className={`font-mono break-all selectable ${className}`}>
      {Array.from(value).map((ch, i) => {
        if (/\p{N}/u.test(ch)) {
          return (
            <span key={i} className="text-cyan-400">
              {ch}
            </span>
          );
        }
        if (/\p{L}/u.test(ch)) {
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
