export function StatusBadge({ status }: { status: string }) {
  const normalized = status.toLowerCase();
  const styles: Record<string, string> = {
    active: "bg-emerald-50 text-emerald-800 border-emerald-200",
    valid: "bg-emerald-50 text-emerald-800 border-emerald-200",
    verified: "bg-emerald-50 text-emerald-800 border-emerald-200",
    rotated: "bg-amber-50 text-amber-800 border-amber-200",
    revoked: "bg-rose-50 text-rose-800 border-rose-200",
    invalid: "bg-rose-50 text-rose-800 border-rose-200",
    claimed: "bg-amber-50 text-amber-800 border-amber-200",
    unclaimed: "bg-sky-50 text-sky-800 border-sky-200",
  };
  const cls = styles[normalized] || "bg-stone-100 text-stone-700 border-stone-200";
  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold uppercase tracking-wide border ${cls}`}
    >
      {status}
    </span>
  );
}
