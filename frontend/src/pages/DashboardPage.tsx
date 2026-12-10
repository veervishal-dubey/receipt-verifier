import {
  Activity,
  Check,
  Copy,
  Download,
  Eye,
  FilePlus2,
  KeyRound,
  Plus,
  RefreshCw,
  ShieldOff,
} from "lucide-react";
import { FormEvent, useCallback, useEffect, useState } from "react";
import { Link, Navigate } from "react-router-dom";
import {
  ApiError,
  apiFetch,
  fetchAuthBlob,
  formatPaiseToInr,
  parseRupeesToPaiseClient,
} from "../api";
import { StatusBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import type { AuditLogItem, CharityKey, IssuedReceipt } from "../types";

function computeIndianFy(isoDate: string): string {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(isoDate)) return "2026-27";
  const [yStr, mStr] = isoDate.split("-");
  const y = Number(yStr);
  const m = Number(mStr);
  const start = m >= 4 ? y : y - 1;
  return `${start}-${String((start + 1) % 100).padStart(2, "0")}`;
}

export function DashboardPage() {
  const { user, loading: authLoading } = useAuth();
  const [tab, setTab] = useState<"issue" | "receipts" | "keys" | "audit">("issue");
  const [keys, setKeys] = useState<CharityKey[]>([]);
  const [receipts, setReceipts] = useState<IssuedReceipt[]>([]);
  const [logs, setLogs] = useState<AuditLogItem[]>([]);
  const [banner, setBanner] = useState<{ ok: boolean; text: string } | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Key actions
  const [keyPassphrase, setKeyPassphrase] = useState("");
  const [extPublicKey, setExtPublicKey] = useState("");
  const [revokeReason, setRevokeReason] = useState("Routine key retirement");
  const [revokingId, setRevokingId] = useState<number | null>(null);
  const [rotatingId, setRotatingId] = useState<number | null>(null);
  const [rotatePassphrase, setRotatePassphrase] = useState("");

  // Issue Receipt form
  const todayIso = "2026-12-10";
  const [issueForm, setIssueForm] = useState({
    receipt_number: `2026-${Math.floor(1000 + Math.random() * 9000)}`,
    donor_name: "",
    amount_rupees: "5000.00",
    donation_date: todayIso,
    financial_year: computeIndianFy(todayIso),
    section: "80G" as "80G" | "80GGC",
    passphrase: "",
  });
  const [issuing, setIssuing] = useState(false);
  const [lastIssued, setLastIssued] = useState<IssuedReceipt | null>(null);

  const loadAll = useCallback(async () => {
    if (!user?.charity) return;
    const [kRes, rRes, lRes] = await Promise.all([
      apiFetch<{ keys: CharityKey[] }>("/api/keys"),
      apiFetch<{ receipts: IssuedReceipt[] }>("/api/receipts"),
      apiFetch<{ logs: AuditLogItem[] }>("/api/audit-logs?limit=40"),
    ]);
    setKeys(kRes.keys);
    setReceipts(rRes.receipts);
    setLogs(lRes.logs);
  }, [user]);

  useEffect(() => {
    if (user?.charity) {
      loadAll().catch(() => {});
    }
  }, [user, loadAll]);

  if (authLoading) {
    return <div className="p-10 text-center text-sm text-stone-500">Loading workspace...</div>;
  }
  if (!user) {
    return <Navigate to="/login" replace />;
  }
  if (user.role === "admin") {
    return <Navigate to="/verify" replace />;
  }

  const activeKey = keys.find((k) => k.status === "active");
  const paisePreview = parseRupeesToPaiseClient(issueForm.amount_rupees);

  const handleGenerateKey = async (e: FormEvent) => {
    e.preventDefault();
    setBanner(null);
    try {
      await apiFetch("/api/keys/generate", {
        method: "POST",
        body: JSON.stringify({ passphrase: keyPassphrase }),
      });
      setKeyPassphrase("");
      setBanner({ ok: true, text: "Encrypted Ed25519 keypair generated and published to registry." });
      await loadAll();
    } catch (err) {
      setBanner({ ok: false, text: err instanceof ApiError ? err.message : "Key generation failed" });
    }
  };

  const handleRegisterExternalKey = async (e: FormEvent) => {
    e.preventDefault();
    setBanner(null);
    try {
      await apiFetch("/api/keys/register", {
        method: "POST",
        body: JSON.stringify({ public_key_b64: extPublicKey }),
      });
      setExtPublicKey("");
      setBanner({ ok: true, text: "External Ed25519 public key registered." });
      await loadAll();
    } catch (err) {
      setBanner({ ok: false, text: err instanceof ApiError ? err.message : "Key registration failed" });
    }
  };

  const handleRotateKey = async (keyId: number) => {
    setBanner(null);
    try {
      await apiFetch(`/api/keys/${keyId}/rotate`, {
        method: "POST",
        body: JSON.stringify({ passphrase: rotatePassphrase }),
      });
      setRotatingId(null);
      setRotatePassphrase("");
      setBanner({ ok: true, text: "Key rotated. Previous key marked rotated; new active key ready." });
      await loadAll();
    } catch (err) {
      setBanner({ ok: false, text: err instanceof ApiError ? err.message : "Rotation failed" });
    }
  };

  const handleRevokeKey = async (keyId: number) => {
    setBanner(null);
    try {
      await apiFetch(`/api/keys/${keyId}/revoke`, {
        method: "POST",
        body: JSON.stringify({ reason: revokeReason }),
      });
      setRevokingId(null);
      setBanner({ ok: true, text: "Key revoked. Verification of receipts under this key will now fail." });
      await loadAll();
    } catch (err) {
      setBanner({ ok: false, text: err instanceof ApiError ? err.message : "Revocation failed" });
    }
  };

  const handleIssueReceipt = async (e: FormEvent) => {
    e.preventDefault();
    setBanner(null);
    setIssuing(true);
    try {
      const res = await apiFetch<{ receipt: IssuedReceipt }>("/api/receipts", {
        method: "POST",
        body: JSON.stringify(issueForm),
      });
      setLastIssued(res.receipt);
      setIssueForm((prev) => ({
        ...prev,
        receipt_number: `2026-${Math.floor(1000 + Math.random() * 9000)}`,
        donor_name: "",
        passphrase: "",
      }));
      setBanner({
        ok: true,
        text: `Receipt ${res.receipt.receiptNumber} signed with Ed25519!`,
      });
      await loadAll();
    } catch (err) {
      setBanner({ ok: false, text: err instanceof ApiError ? err.message : "Issuance failed" });
    } finally {
      setIssuing(false);
    }
  };

  const downloadPdf = async (rec: IssuedReceipt) => {
    const blob = await fetchAuthBlob(`/api/receipts/${rec.id}/pdf`);
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `receipt_${rec.charityNumber}_${rec.receiptNumber}.pdf`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const downloadEnvelopeJson = (rec: IssuedReceipt) => {
    const blob = new Blob([JSON.stringify(rec.envelope, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `receipt_${rec.charityNumber}_${rec.receiptNumber}.crv1.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const copyVal = (id: string, val: string) => {
    navigator.clipboard.writeText(val);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1500);
  };

  return (
    <div className="mx-auto max-w-6xl px-4 py-8 sm:px-6 space-y-6">
      {/* Header */}
      <div className="rounded-2xl border border-stone-200 bg-white p-6 shadow-sm flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <p className="text-xs font-semibold uppercase tracking-wider text-emerald-800">
            Charity Signing Workspace
          </p>
          <h1 className="font-serif text-2xl font-bold text-stone-900 mt-0.5">
            {user.charity?.name || user.email}
          </h1>
          {user.charity && (
            <p className="text-xs text-stone-600 mt-1">
              Charity ID: <code className="font-mono font-semibold">{user.charity.charityNumber}</code> ·{" "}
              Reg: {user.charity.registration80g}
            </p>
          )}
        </div>
        <div className="flex flex-col sm:items-end gap-1">
          {activeKey ? (
            <>
              <div className="flex items-center gap-2">
                <StatusBadge status="active" />
                <span className="text-xs font-medium text-stone-700">Active Signing Key</span>
              </div>
              <code className="font-mono text-[11px] text-stone-500">
                fp: {activeKey.fingerprint.slice(0, 20)}…
              </code>
            </>
          ) : (
            <button
              type="button"
              onClick={() => setTab("keys")}
              className="rounded-xl bg-amber-100 border border-amber-300 px-3.5 py-2 text-xs font-semibold text-amber-900 hover:bg-amber-200 cursor-pointer"
            >
              No Active Key — Generate Key First
            </button>
          )}
        </div>
      </div>

      {/* Tabs */}
      <div className="flex flex-wrap gap-2 border-b border-stone-200 pb-3">
        {[
          { id: "issue", label: "Issue Receipt", icon: FilePlus2 },
          { id: "receipts", label: `Issued Receipts (${receipts.length})`, icon: Eye },
          { id: "keys", label: `Signing Keys (${keys.length})`, icon: KeyRound },
          { id: "audit", label: "Audit Log", icon: Activity },
        ].map((item) => {
          const Icon = item.icon;
          const active = tab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => setTab(item.id as typeof tab)}
              className={`inline-flex items-center gap-2 rounded-xl px-4 py-2 text-sm font-medium transition-colors cursor-pointer ${
                active
                  ? "bg-emerald-900 text-white"
                  : "bg-white border border-stone-200 text-stone-700 hover:bg-stone-100"
              }`}
            >
              <Icon className="h-4 w-4" />
              {item.label}
            </button>
          );
        })}
      </div>

      {banner && (
        <div
          className={`rounded-xl border px-4 py-3 text-sm ${
            banner.ok
              ? "border-emerald-200 bg-emerald-50 text-emerald-900"
              : "border-rose-200 bg-rose-50 text-rose-900"
          }`}
        >
          {banner.text}
        </div>
      )}

      {/* TAB: ISSUE RECEIPT */}
      {tab === "issue" && (
        <div className="grid gap-6 lg:grid-cols-12">
          <div className="lg:col-span-7 rounded-2xl border border-stone-200 bg-white p-6 shadow-sm space-y-5">
            <div>
              <h2 className="font-serif text-xl font-bold text-stone-900">
                Sign &amp; Issue CR-v1 Receipt
              </h2>
              <p className="text-xs text-stone-600 mt-1">
                All 7 fields are serialized by the C++ encoder into canonical <code className="font-mono">CR-v1</code> bytes and signed with your encrypted Ed25519 key.
              </p>
            </div>

            {!activeKey && (
              <div className="rounded-xl border border-amber-300 bg-amber-50 p-4 text-xs text-amber-900">
                You need an active signing key before issuing receipts.{" "}
                <button
                  type="button"
                  onClick={() => setTab("keys")}
                  className="font-semibold underline cursor-pointer"
                >
                  Go to Signing Keys tab
                </button>
              </div>
            )}

            <form onSubmit={handleIssueReceipt} className="space-y-4">
              <div className="grid gap-4 sm:grid-cols-2">
                <div>
                  <label className="block text-xs font-semibold text-stone-700 mb-1">
                    1. Charity Number (Locked)
                  </label>
                  <input
                    type="text"
                    disabled
                    value={user.charity?.charityNumber || ""}
                    className="w-full rounded-xl border border-stone-200 bg-stone-100 px-3 py-2 font-mono text-sm text-stone-600"
                  />
                </div>
                <div>
                  <label className="block text-xs font-semibold text-stone-700 mb-1">
                    2. Receipt Number (ASCII)
                  </label>
                  <input
                    type="text"
                    required
                    value={issueForm.receipt_number}
                    onChange={(e) => setIssueForm({ ...issueForm, receipt_number: e.target.value })}
                    className="w-full rounded-xl border border-stone-300 px-3 py-2 font-mono text-sm focus:border-emerald-700 focus:outline-none"
                  />
                </div>
                <div className="sm:col-span-2">
                  <label className="block text-xs font-semibold text-stone-700 mb-1">
                    3. Donor Name (UTF-8, NFC-normalized)
                  </label>
                  <input
                    type="text"
                    required
                    value={issueForm.donor_name}
                    onChange={(e) => setIssueForm({ ...issueForm, donor_name: e.target.value })}
                    placeholder="e.g. Aarav Sharma"
                    className="w-full rounded-xl border border-stone-300 px-3 py-2 text-sm focus:border-emerald-700 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-xs font-semibold text-stone-700 mb-1">
                    4. Donation Amount (INR ₹)
                  </label>
                  <input
                    type="text"
                    required
                    value={issueForm.amount_rupees}
                    onChange={(e) => setIssueForm({ ...issueForm, amount_rupees: e.target.value })}
                    placeholder="5000.00"
                    className="w-full rounded-xl border border-stone-300 px-3 py-2 font-mono text-sm focus:border-emerald-700 focus:outline-none"
                  />
                  <p className="text-[11px] text-stone-500 mt-1">
                    {paisePreview !== null
                      ? `Encoded uint64: ${paisePreview.toLocaleString()} paise`
                      : "Enter valid INR amount (max 2 decimals)"}
                  </p>
                </div>
                <div>
                  <label className="block text-xs font-semibold text-stone-700 mb-1">
                    5. Donation Date (YYYY-MM-DD)
                  </label>
                  <input
                    type="date"
                    required
                    value={issueForm.donation_date}
                    onChange={(e) =>
                      setIssueForm({
                        ...issueForm,
                        donation_date: e.target.value,
                        financial_year: computeIndianFy(e.target.value),
                      })
                    }
                    className="w-full rounded-xl border border-stone-300 px-3 py-2 font-mono text-sm focus:border-emerald-700 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-xs font-semibold text-stone-700 mb-1">
                    6. Financial Year (yyyy-yy)
                  </label>
                  <input
                    type="text"
                    required
                    value={issueForm.financial_year}
                    onChange={(e) => setIssueForm({ ...issueForm, financial_year: e.target.value })}
                    placeholder="2026-27"
                    className="w-full rounded-xl border border-stone-300 px-3 py-2 font-mono text-sm focus:border-emerald-700 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-xs font-semibold text-stone-700 mb-1">
                    7. Tax Deduction Section
                  </label>
                  <select
                    value={issueForm.section}
                    onChange={(e) =>
                      setIssueForm({ ...issueForm, section: e.target.value as "80G" | "80GGC" })
                    }
                    className="w-full rounded-xl border border-stone-300 px-3 py-2 text-sm focus:border-emerald-700 focus:outline-none"
                  >
                    <option value="80G">80G (Charitable Institution)</option>
                    <option value="80GGC">80GGC (Political Party)</option>
                  </select>
                </div>
                <div className="sm:col-span-2">
                  <label className="block text-xs font-semibold text-stone-700 mb-1">
                    Signing Key Passphrase{" "}
                    <span className="font-normal text-stone-500">
                      (Demo: <code className="font-mono">seva-demo-key-2026</code> — sent via stdin to C++ signer, never stored)
                    </span>
                  </label>
                  <input
                    type="password"
                    required
                    value={issueForm.passphrase}
                    onChange={(e) => setIssueForm({ ...issueForm, passphrase: e.target.value })}
                    placeholder="Enter key passphrase to unlock Ed25519 secret key"
                    className="w-full rounded-xl border border-stone-300 px-3 py-2 text-sm focus:border-emerald-700 focus:outline-none"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={issuing || !activeKey}
                className="w-full rounded-xl bg-emerald-900 py-2.5 text-sm font-semibold text-white hover:bg-emerald-800 disabled:opacity-50 cursor-pointer"
              >
                {issuing ? "Signing CR-v1 payload..." : "Sign & Issue Cryptographic Receipt"}
              </button>
            </form>
          </div>

          {/* Right: Last Issued Receipt Preview */}
          <div className="lg:col-span-5">
            {lastIssued ? (
              <div className="rounded-2xl border border-emerald-200 bg-white p-6 shadow-sm space-y-4">
                <div className="flex items-center justify-between">
                  <h3 className="font-serif text-lg font-bold text-stone-900">
                    Receipt Signed &amp; Ready
                  </h3>
                  <StatusBadge status="valid" />
                </div>
                <div className="text-sm space-y-1">
                  <p className="font-semibold text-stone-900">{lastIssued.donorName}</p>
                  <p className="text-lg font-bold text-emerald-900">
                    {formatPaiseToInr(lastIssued.amountPaise)}
                  </p>
                  <p className="font-mono text-xs text-stone-500">
                    #{lastIssued.receiptNumber} · {lastIssued.donationDate} · FY {lastIssued.financialYear} · {lastIssued.section}
                  </p>
                </div>

                {lastIssued.qrPngB64 && (
                  <div className="flex justify-center rounded-xl border border-stone-200 bg-stone-50 p-4">
                    <img
                      src={`data:image/png;base64,${lastIssued.qrPngB64}`}
                      alt="CR1 QR Code"
                      className="h-44 w-44"
                    />
                  </div>
                )}

                <div className="grid grid-cols-2 gap-2.5">
                  <button
                    type="button"
                    onClick={() => downloadPdf(lastIssued)}
                    className="inline-flex items-center justify-center gap-1.5 rounded-xl bg-emerald-900 px-3 py-2 text-xs font-semibold text-white hover:bg-emerald-800 cursor-pointer"
                  >
                    <Download className="h-3.5 w-3.5" />
                    Download PDF
                  </button>
                  <button
                    type="button"
                    onClick={() => downloadEnvelopeJson(lastIssued)}
                    className="inline-flex items-center justify-center gap-1.5 rounded-xl border border-stone-300 bg-white px-3 py-2 text-xs font-semibold text-stone-800 hover:bg-stone-50 cursor-pointer"
                  >
                    <Download className="h-3.5 w-3.5" />
                    JSON Envelope
                  </button>
                </div>

                <Link
                  to={`/verify?qr=${encodeURIComponent(lastIssued.compactQr)}`}
                  className="block text-center rounded-xl bg-stone-900 py-2 text-xs font-semibold text-white hover:bg-stone-800"
                >
                  Open in Public Verifier →
                </Link>
              </div>
            ) : (
              <div className="rounded-2xl border border-dashed border-stone-300 bg-white/60 p-8 text-center text-xs text-stone-500">
                Signed receipt preview, downloadable QR PDF, and CR-ENV-v1 envelope will appear here after issuance.
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB: ISSUED RECEIPTS */}
      {tab === "receipts" && (
        <div className="rounded-2xl border border-stone-200 bg-white shadow-sm overflow-hidden">
          {receipts.length === 0 ? (
            <div className="p-8 text-center text-sm text-stone-500">No receipts issued yet.</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="bg-stone-50 border-b border-stone-200 text-xs uppercase text-stone-500">
                  <tr>
                    <th className="px-4 py-3">Receipt #</th>
                    <th className="px-4 py-3">Donor</th>
                    <th className="px-4 py-3">Amount</th>
                    <th className="px-4 py-3">Date / FY</th>
                    <th className="px-4 py-3">Section</th>
                    <th className="px-4 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-stone-100">
                  {receipts.map((r) => (
                    <tr key={r.id} className="hover:bg-stone-50/70">
                      <td className="px-4 py-3 font-mono text-xs font-semibold text-stone-900">
                        {r.receiptNumber}
                      </td>
                      <td className="px-4 py-3 text-stone-800">{r.donorName}</td>
                      <td className="px-4 py-3 font-semibold text-emerald-900">
                        {formatPaiseToInr(r.amountPaise)}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-stone-600">
                        {r.donationDate} (FY {r.financialYear})
                      </td>
                      <td className="px-4 py-3">
                        <span className="rounded bg-stone-100 px-2 py-0.5 font-mono text-xs font-semibold text-stone-700">
                          {r.section}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-right space-x-2 whitespace-nowrap">
                        <Link
                          to={`/receipts/${r.id}`}
                          className="inline-flex items-center gap-1 rounded-lg border border-stone-200 px-2.5 py-1 text-xs font-medium text-stone-700 hover:bg-stone-100"
                        >
                          <Eye className="h-3.5 w-3.5" /> View
                        </Link>
                        <button
                          type="button"
                          onClick={() => downloadPdf(r)}
                          className="inline-flex items-center gap-1 rounded-lg bg-emerald-900 px-2.5 py-1 text-xs font-medium text-white hover:bg-emerald-800 cursor-pointer"
                        >
                          <Download className="h-3.5 w-3.5" /> PDF
                        </button>
                        <button
                          type="button"
                          onClick={() => downloadEnvelopeJson(r)}
                          className="inline-flex items-center gap-1 rounded-lg border border-stone-200 px-2.5 py-1 text-xs font-medium text-stone-700 hover:bg-stone-100 cursor-pointer"
                        >
                          JSON
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* TAB: SIGNING KEYS */}
      {tab === "keys" && (
        <div className="space-y-6">
          {!activeKey && (
            <div className="grid gap-6 md:grid-cols-2">
              <form
                onSubmit={handleGenerateKey}
                className="rounded-2xl border border-stone-200 bg-white p-6 shadow-sm space-y-4"
              >
                <div className="flex items-center gap-2 text-emerald-900">
                  <Plus className="h-5 w-5" />
                  <h3 className="font-serif text-lg font-bold">Generate Encrypted Signing Key</h3>
                </div>
                <p className="text-xs text-stone-600">
                  Calls <code className="font-mono">generateAndStoreKey()</code> in C++: encrypts your 64-byte Ed25519 secret key with Argon2id + XSalsa20-Poly1305 outside the repo with 0600 permissions.
                </p>
                <div>
                  <label className="block text-xs font-semibold text-stone-700 mb-1">
                    Passphrase (min 8 chars)
                  </label>
                  <input
                    type="password"
                    required
                    minLength={8}
                    value={keyPassphrase}
                    onChange={(e) => setKeyPassphrase(e.target.value)}
                    placeholder="Choose strong signing passphrase"
                    className="w-full rounded-xl border border-stone-300 px-3 py-2 text-sm"
                  />
                </div>
                <button
                  type="submit"
                  className="w-full rounded-xl bg-emerald-900 py-2.5 text-sm font-semibold text-white hover:bg-emerald-800 cursor-pointer"
                >
                  Generate Keypair
                </button>
              </form>

              <form
                onSubmit={handleRegisterExternalKey}
                className="rounded-2xl border border-stone-200 bg-white p-6 shadow-sm space-y-4"
              >
                <div className="flex items-center gap-2 text-stone-800">
                  <KeyRound className="h-5 w-5" />
                  <h3 className="font-serif text-lg font-bold">Register External Public Key</h3>
                </div>
                <p className="text-xs text-stone-600">
                  For offline-only issuers: register a 32-byte Ed25519 public key (Base64) without storing any encrypted secret key on the server.
                </p>
                <div>
                  <label className="block text-xs font-semibold text-stone-700 mb-1">
                    Ed25519 Public Key (Base64, 32 bytes)
                  </label>
                  <input
                    type="text"
                    required
                    value={extPublicKey}
                    onChange={(e) => setExtPublicKey(e.target.value)}
                    placeholder="Base64 public key..."
                    className="w-full rounded-xl border border-stone-300 px-3 py-2 font-mono text-xs"
                  />
                </div>
                <button
                  type="submit"
                  className="w-full rounded-xl bg-stone-900 py-2.5 text-sm font-semibold text-white hover:bg-stone-800 cursor-pointer"
                >
                  Register Public Key
                </button>
              </form>
            </div>
          )}

          <div className="space-y-3">
            {keys.map((k) => (
              <div key={k.id} className="rounded-2xl border border-stone-200 bg-white p-5 shadow-sm space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    <StatusBadge status={k.status} />
                    <span className="text-xs text-stone-500">
                      Created {k.createdAt ? new Date(k.createdAt).toLocaleString() : "—"}
                    </span>
                  </div>
                  <div className="flex gap-2">
                    {k.status === "active" && (
                      <button
                        type="button"
                        onClick={() => setRotatingId(rotatingId === k.id ? null : k.id)}
                        className="inline-flex items-center gap-1 rounded-lg border border-stone-300 px-3 py-1.5 text-xs font-medium text-stone-700 hover:bg-stone-100 cursor-pointer"
                      >
                        <RefreshCw className="h-3.5 w-3.5" /> Rotate Key
                      </button>
                    )}
                    {k.status !== "revoked" && (
                      <button
                        type="button"
                        onClick={() => setRevokingId(revokingId === k.id ? null : k.id)}
                        className="inline-flex items-center gap-1 rounded-lg border border-rose-200 bg-rose-50 px-3 py-1.5 text-xs font-medium text-rose-800 hover:bg-rose-100 cursor-pointer"
                      >
                        <ShieldOff className="h-3.5 w-3.5" /> Revoke Key
                      </button>
                    )}
                  </div>
                </div>

                <div className="text-xs space-y-1.5">
                  <div className="flex items-center gap-2">
                    <span className="font-semibold text-stone-500 w-24">Fingerprint:</span>
                    <code className="font-mono break-all text-stone-800">{k.fingerprint}</code>
                    <button
                      type="button"
                      onClick={() => copyVal(`kfp-${k.id}`, k.fingerprint)}
                      className="text-stone-500 hover:text-stone-900 cursor-pointer"
                    >
                      {copiedId === `kfp-${k.id}` ? <Check className="h-3.5 w-3.5 text-emerald-700" /> : <Copy className="h-3.5 w-3.5" />}
                    </button>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="font-semibold text-stone-500 w-24">Public Key:</span>
                    <code className="font-mono break-all text-stone-800">{k.publicKeyB64}</code>
                    <button
                      type="button"
                      onClick={() => copyVal(`kpk-${k.id}`, k.publicKeyB64)}
                      className="text-stone-500 hover:text-stone-900 cursor-pointer"
                    >
                      {copiedId === `kpk-${k.id}` ? <Check className="h-3.5 w-3.5 text-emerald-700" /> : <Copy className="h-3.5 w-3.5" />}
                    </button>
                  </div>
                  {k.revocationReason && (
                    <p className="text-rose-700 font-medium">Revocation Reason: {k.revocationReason}</p>
                  )}
                </div>

                {rotatingId === k.id && (
                  <div className="rounded-xl border border-amber-200 bg-amber-50 p-3 flex flex-wrap items-center gap-2">
                    <input
                      type="password"
                      minLength={8}
                      value={rotatePassphrase}
                      onChange={(e) => setRotatePassphrase(e.target.value)}
                      placeholder="New key passphrase (8+ chars)"
                      className="flex-1 rounded-lg border border-stone-300 bg-white px-3 py-1.5 text-xs"
                    />
                    <button
                      type="button"
                      onClick={() => handleRotateKey(k.id)}
                      className="rounded-lg bg-amber-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-amber-800 cursor-pointer"
                    >
                      Confirm Rotation
                    </button>
                  </div>
                )}

                {revokingId === k.id && (
                  <div className="rounded-xl border border-rose-200 bg-rose-50 p-3 flex flex-wrap items-center gap-2">
                    <input
                      type="text"
                      value={revokeReason}
                      onChange={(e) => setRevokeReason(e.target.value)}
                      placeholder="Revocation reason..."
                      className="flex-1 rounded-lg border border-stone-300 bg-white px-3 py-1.5 text-xs"
                    />
                    <button
                      type="button"
                      onClick={() => handleRevokeKey(k.id)}
                      className="rounded-lg bg-rose-800 px-3 py-1.5 text-xs font-semibold text-white hover:bg-rose-700 cursor-pointer"
                    >
                      Confirm Revoke
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* TAB: AUDIT LOG */}
      {tab === "audit" && (
        <div className="rounded-2xl border border-stone-200 bg-white shadow-sm overflow-hidden">
          {logs.length === 0 ? (
            <div className="p-8 text-center text-sm text-stone-500">No audit events recorded yet.</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-stone-50 border-b border-stone-200 uppercase text-stone-500">
                  <tr>
                    <th className="px-4 py-3">Timestamp</th>
                    <th className="px-4 py-3">Event</th>
                    <th className="px-4 py-3">Actor</th>
                    <th className="px-4 py-3">Fingerprint</th>
                    <th className="px-4 py-3">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-stone-100">
                  {logs.map((l) => (
                    <tr key={l.id}>
                      <td className="px-4 py-2.5 font-mono text-stone-500 whitespace-nowrap">
                        {l.createdAt ? new Date(l.createdAt).toLocaleString() : "—"}
                      </td>
                      <td className="px-4 py-2.5 font-mono font-semibold text-stone-800">
                        {l.eventType}
                      </td>
                      <td className="px-4 py-2.5 text-stone-600">{l.actorEmail || "public-verifier"}</td>
                      <td className="px-4 py-2.5 font-mono text-stone-500">
                        {l.keyFingerprint ? `${l.keyFingerprint.slice(0, 12)}…` : "—"}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-stone-600">
                        {JSON.stringify(l.details)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
