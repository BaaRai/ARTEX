// Sigma Orbis Strike branding (modified version of ARTEX, AGPL-3.0). See NOTICE-SIGMA-ORBIS.md.
// Visible text only: code identifiers, API paths and the ARTEX_* settings are unchanged.

export const ARTEX_SOURCE_URL = "https://github.com/BaaRai/ARTEX";
export const AGPL_URL = "https://www.gnu.org/licenses/agpl-3.0.html";

export function SigmaMark({
  size = 40,
  className = "",
  "aria-hidden": ariaHidden,
}: {
  size?: number;
  className?: string;
  "aria-hidden"?: boolean;
}) {
  return (
    // eslint-disable-next-line @next/next/no-img-element
    <img
      src="/logo.svg"
      alt={ariaHidden ? "" : "Sigma Orbis Strike"}
      aria-hidden={ariaHidden || undefined}
      width={size}
      height={size}
      className={`shrink-0 ${className}`}
      style={{ width: size, height: size }}
    />
  );
}

export function BasedOnArtex({ className = "" }: { className?: string }) {
  return (
    <p className={`text-xs text-muted-foreground ${className}`}>
      <a href={ARTEX_SOURCE_URL} target="_blank" rel="noreferrer" className="underline underline-offset-2">
        {"Based on ARTEX"}
      </a>
      , licensed{" "}
      <a href={AGPL_URL} target="_blank" rel="noreferrer" className="underline underline-offset-2">
        AGPL-3.0
      </a>
      . Modified version (Sigma Orbis Strike).
    </p>
  );
}
