export function Logo({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" aria-hidden className={className}>
      <rect x="0.5" y="0.5" width="31" height="31" rx="6.5" className="fill-card stroke-border" />
      <circle cx="16" cy="16" r="8.5" fill="none" strokeWidth="2.5" className="stroke-foreground" />
      <circle cx="16" cy="16" r="3.2" className="fill-foreground" />
    </svg>
  );
}
