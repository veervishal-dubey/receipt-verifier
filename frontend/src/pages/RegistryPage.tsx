import { Check, Copy, KeyRound, Search } from "lucide-react";
import { useEffect, useState } from "react";
import { apiFetch } from "../api";
import { StatusBadge } from "../components/StatusBadge";
import type { RegistryCharity } from "../types";

export function RegistryPage() {
  const [charities, setCharities] = useState<RegistryCharity[]>([]);
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(true);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const load = (q = "") => {
    setLoading(true);
    const suffix = q.trim() ? `?q=${encodeURIComponent(q.trim())}` : "";
    apiFetch<{ charities: RegistryCharity[] }>(`/api/registry/charities${suffix}`, {}, false)
      .then((res) => setCharities(res.charities))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    load();
  }, []);

  const copyText = (id: string, val: string) => {
    navigator.clipboard.writeText(val);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1500);
  };

  return (
    <div className="mx-auto max-w-6xl px-4 py-8 sm:px-6 space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="font-serif text-3xl font-bold text-stone-900">Public Charity Key Registry</h1>
          <p className="text-sm text-stone-600 mt-1">
            Trusted binding between Section 80G / 80GGC entities and their Ed25519 public keys. Verification always pins keys from this registry—never from keys bundled inside a receipt.
          </p>
        </div>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            load(query);
          }}
          className="flex gap-2 w-full sm:w-80"
        >
          <div className="relative flex-1">
            <Search className="h-4 w-4 text-stone-400 absolute left-3 top-3" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search name, PAN, fingerprint..."
              className="w-full rounded-xl border border-stone-300 bg-white pl-9 pr-3 py-2 text-sm focus:border-emerald-700 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            className="rounded-xl bg-stone-900 px-4 py-2 text-sm font-medium text-white hover:bg-stone-800 cursor-pointer"
          >
            Search
          </button>
        </form>
      </div>

      {loading ? (
        <div className="rounded-2xl border border-stone-200 bg-white p-8 text-center text-sm text-stone-500">
          Loading registry...
        </div>
      ) : charities.length === 0 ? (
        <div className="rounded-2xl border border-stone-200 bg-white p-8 text-center text-sm text-stone-500">
          No charities matched your query.
        </div>
      ) : (
        <div className="space-y-4">
          {charities.map((c) => (
            <div key={c.id} className="rounded-2xl border border-stone-200 bg-white p-6 shadow-sm space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="flex items-center gap-2.5">
                    <h2 className="font-serif text-xl font-bold text-stone-900">{c.name}</h2>
                    {c.verifiedStatus && <StatusBadge status={c.verifiedStatus} />}
                  </div>
                  <p className="text-sm text-stone-600 mt-1">
                    Charity ID: <code className="font-mono font-semibold text-stone-800">{c.charityNumber}</code>{" "}
                    <span className="mx-2 text-stone-300">|</span>
                    80G/80GGC Reg: <span className="font-medium text-stone-800">{c.registration80g}</span>
                  </p>
                  {c.address && <p className="text-xs text-stone-500 mt-0.5">{c.address}</p>}
                </div>
              </div>

              {c.keys.length === 0 ? (
                <p className="text-xs text-stone-500 italic">No signing keys published yet.</p>
              ) : (
                <div className="grid gap-3">
                  {c.keys.map((k) => (
                    <div
                      key={k.id}
                      className="rounded-xl border border-stone-200 bg-stone-50 p-4 flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between"
                    >
                      <div className="space-y-1 min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <KeyRound className="h-4 w-4 text-emerald-800" />
                          <StatusBadge status={k.status} />
                          <span className="text-xs text-stone-500">
                            Created {k.createdAt ? new Date(k.createdAt).toLocaleDateString() : "—"}
                          </span>
                          {k.revocationReason && (
                            <span className="text-xs text-rose-700 font-medium">
                              Reason: {k.revocationReason}
                            </span>
                          )}
                        </div>
                        <div className="text-xs text-stone-700 space-y-1">
                          <div className="flex items-center gap-2">
                            <span className="font-semibold text-stone-500 w-24 shrink-0">Fingerprint:</span>
                            <code className="font-mono truncate">{k.fingerprint}</code>
                            <button
                              type="button"
                              onClick={() => copyText(`fp-${k.id}`, k.fingerprint)}
                              className="text-stone-500 hover:text-stone-900 cursor-pointer"
                              title="Copy fingerprint"
                            >
                              {copiedId === `fp-${k.id}` ? <Check className="h-3.5 w-3.5 text-emerald-700" /> : <Copy className="h-3.5 w-3.5" />}
                            </button>
                          </div>
                          <div className="flex items-center gap-2">
                            <span className="font-semibold text-stone-500 w-24 shrink-0">Public Key:</span>
                            <code className="font-mono truncate">{k.publicKeyB64}</code>
                            <button
                              type="button"
                              onClick={() => copyText(`pk-${k.id}`, k.publicKeyB64)}
                              className="text-stone-500 hover:text-stone-900 cursor-pointer"
                              title="Copy Base64 public key"
                            >
                              {copiedId === `pk-${k.id}` ? <Check className="h-3.5 w-3.5 text-emerald-700" /> : <Copy className="h-3.5 w-3.5" />}
                            </button>
                          </div>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
