import { ArrowLeft, Check, Copy, Download, Printer, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, Navigate, useParams } from "react-router-dom";
import { apiFetch, fetchAuthBlob, formatPaiseToInr } from "../api";
import { useAuth } from "../context/AuthContext";
import type { IssuedReceipt } from "../types";

export function ReceiptDetailPage() {
  const { id } = useParams();
  const { user, loading: authLoading } = useAuth();
  const [receipt, setReceipt] = useState<IssuedReceipt | null>(null);
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!user || !id) return;
    apiFetch<{ receipt: IssuedReceipt }>(`/api/receipts/${id}`)
      .then((res) => setReceipt(res.receipt))
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load receipt"));
  }, [user, id]);

  if (authLoading) return <div className="p-10 text-center text-sm text-stone-500">Loading...</div>;
  if (!user) return <Navigate to="/login" replace />;

  const handleDownloadPdf = async () => {
    if (!receipt) return;
    const blob = await fetchAuthBlob(`/api/receipts/${receipt.id}/pdf`);
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `receipt_${receipt.charityNumber}_${receipt.receiptNumber}.pdf`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleDownloadJson = () => {
    if (!receipt) return;
    const blob = new Blob([JSON.stringify(receipt.envelope, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `receipt_${receipt.charityNumber}_${receipt.receiptNumber}.crv1.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (error) {
    return (
      <div className="mx-auto max-w-3xl px-4 py-10">
        <div className="rounded-xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-800">{error}</div>
      </div>
    );
  }

  if (!receipt) {
    return <div className="p-10 text-center text-sm text-stone-500">Loading receipt...</div>;
  }

  return (
    <div className="mx-auto max-w-4xl px-4 py-8 sm:px-6 space-y-6">
      <div className="no-print flex flex-wrap items-center justify-between gap-3">
        <Link to="/dashboard" className="inline-flex items-center gap-1.5 text-sm font-medium text-stone-600 hover:text-stone-900">
          <ArrowLeft className="h-4 w-4" /> Back to Dashboard
        </Link>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => window.print()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-stone-300 bg-white px-3.5 py-2 text-xs font-semibold text-stone-800 hover:bg-stone-50 cursor-pointer"
          >
            <Printer className="h-3.5 w-3.5" /> Print
          </button>
          <button
            type="button"
            onClick={handleDownloadJson}
            className="inline-flex items-center gap-1.5 rounded-xl border border-stone-300 bg-white px-3.5 py-2 text-xs font-semibold text-stone-800 hover:bg-stone-50 cursor-pointer"
          >
            <Download className="h-3.5 w-3.5" /> Envelope (.crv1.json)
          </button>
          <button
            type="button"
            onClick={handleDownloadPdf}
            className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-900 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-800 cursor-pointer"
          >
            <Download className="h-3.5 w-3.5" /> Download PDF with QR
          </button>
        </div>
      </div>

      {/* Printable Receipt Certificate */}
      <div className="rounded-2xl border border-stone-300 bg-white shadow-sm overflow-hidden">
        <div className="bg-emerald-950 px-8 py-6 text-white flex flex-wrap items-center justify-between gap-4">
          <div>
            <p className="font-mono text-xs uppercase tracking-wider text-emerald-300">
              Section {receipt.section} Cryptographic Donation Receipt
            </p>
            <h1 className="font-serif text-2xl font-bold mt-1">{receipt.charityName}</h1>
            <p className="text-xs text-stone-300 mt-1">
              PAN/ID: <code className="font-mono text-emerald-200">{receipt.charityNumber}</code> · Reg: {receipt.registration80g}
            </p>
          </div>
          <div className="rounded-xl border border-emerald-500/40 bg-emerald-900/60 px-4 py-2 text-center">
            <div className="text-xs font-bold text-emerald-200">CR-v1 SIGNED</div>
            <div className="font-mono text-[11px] text-emerald-100">Ed25519 / RFC 8032</div>
          </div>
        </div>

        <div className="p-8 space-y-8">
          <div className="grid gap-4 sm:grid-cols-2 rounded-xl border border-stone-200 bg-stone-50 p-6">
            <div>
              <p className="text-xs text-stone-500">Receipt Number</p>
              <p className="font-mono text-base font-bold text-stone-900">{receipt.receiptNumber}</p>
            </div>
            <div>
              <p className="text-xs text-stone-500">Donor Name</p>
              <p className="text-base font-bold text-stone-900">{receipt.donorName}</p>
            </div>
            <div>
              <p className="text-xs text-stone-500">Donation Amount</p>
              <p className="text-xl font-bold text-emerald-900">
                {formatPaiseToInr(receipt.amountPaise)}{" "}
                <span className="font-mono text-xs font-normal text-stone-500">
                  ({receipt.amountPaise} paise)
                </span>
              </p>
            </div>
            <div>
              <p className="text-xs text-stone-500">Tax Deduction Section</p>
              <p className="text-base font-semibold text-stone-900">Section {receipt.section}</p>
            </div>
            <div>
              <p className="text-xs text-stone-500">Donation Date</p>
              <p className="font-mono text-sm font-semibold text-stone-900">{receipt.donationDate}</p>
            </div>
            <div>
              <p className="text-xs text-stone-500">Financial Year</p>
              <p className="font-mono text-sm font-semibold text-stone-900">FY {receipt.financialYear}</p>
            </div>
          </div>

          <div className="flex flex-col sm:flex-row items-center gap-6 border-t border-stone-200 pt-6">
            {receipt.qrPngB64 && (
              <div className="rounded-xl border border-stone-200 bg-white p-3 shrink-0">
                <img
                  src={`data:image/png;base64,${receipt.qrPngB64}`}
                  alt="Offline Verification QR"
                  className="h-44 w-44"
                />
              </div>
            )}
            <div className="space-y-3 min-w-0 flex-1">
              <div className="flex items-center gap-2 text-emerald-900 font-semibold text-sm">
                <ShieldCheck className="h-4 w-4" />
                Offline Cryptographic Proof
              </div>
              <div className="text-xs space-y-1.5">
                <div>
                  <span className="font-semibold text-stone-600">Key Fingerprint (SHA-256):</span>
                  <p className="font-mono break-all text-stone-800">{receipt.keyFingerprint}</p>
                </div>
                <div>
                  <span className="font-semibold text-stone-600">Ed25519 Signature (Base64):</span>
                  <p className="font-mono break-all text-stone-800">{receipt.signatureB64}</p>
                </div>
                <div>
                  <span className="font-semibold text-stone-600">CR-v1 Canonical Payload (Base64):</span>
                  <p className="font-mono break-all text-stone-800">{receipt.payloadB64}</p>
                </div>
              </div>

              <div className="no-print flex flex-wrap gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => {
                    navigator.clipboard.writeText(receipt.compactQr);
                    setCopied(true);
                    setTimeout(() => setCopied(false), 1500);
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-stone-300 px-3 py-1.5 text-xs font-medium text-stone-700 hover:bg-stone-100 cursor-pointer"
                >
                  {copied ? <Check className="h-3.5 w-3.5 text-emerald-700" /> : <Copy className="h-3.5 w-3.5" />}
                  {copied ? "Copied QR String" : "Copy Compact QR String"}
                </button>
                <Link
                  to={`/verify?qr=${encodeURIComponent(receipt.compactQr)}`}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-stone-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-stone-800"
                >
                  Verify on Public Verifier →
                </Link>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
