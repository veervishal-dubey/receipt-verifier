import jsQR from "jsqr";
import {
  AlertTriangle,
  CheckCircle2,
  FlaskConical,
  ImageUp,
  KeyRound,
  Repeat,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Upload,
  XCircle,
} from "lucide-react";
import { ChangeEvent, useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { ApiError, apiFetch, formatPaiseToInr } from "../api";
import { StatusBadge } from "../components/StatusBadge";
import { useAuth } from "../context/AuthContext";
import type { ReceiptEnvelope, ReceiptStruct, VerifyResponse } from "../types";

/** Client-side CR-v1 byte builder ONLY used inside the interactive Tamper Lab to mutate fields without re-signing. */
function encodeCrV1BytesClient(r: ReceiptStruct): string {
  const enc = new TextEncoder();
  const chunks: Uint8Array[] = [enc.encode("CR-v1")];
  const pushStr = (s: string) => {
    const b = enc.encode(s);
    const len = new Uint8Array(4);
    new DataView(len.buffer).setUint32(0, b.length, false);
    chunks.push(len, b);
  };
  const pushU64 = (v: number) => {
    const buf = new Uint8Array(8);
    new DataView(buf.buffer).setBigUint64(0, BigInt(v), false);
    chunks.push(buf);
  };

  pushStr(r.charityNumber);
  pushStr(r.receiptNumber);
  pushStr(r.donorName);
  pushU64(r.amountPaise);
  pushStr(r.donationDate);
  pushStr(r.financialYear);
  pushStr(r.section);

  const total = chunks.reduce((acc, c) => acc + c.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  let bin = "";
  for (const byte of out) bin += String.fromCharCode(byte);
  return btoa(bin);
}

export function VerifyPage() {
  const { user, loading: authLoading, logout } = useAuth();
  const [searchParams] = useSearchParams();
  const [rawInput, setRawInput] = useState("");
  const [result, setResult] = useState<VerifyResponse | null>(null);
  const [error, setError] = useState("");
  const [verifying, setVerifying] = useState(false);

  const [claimMessage, setClaimMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const [claiming, setClaiming] = useState(false);

  // Tamper Lab state
  const [activeEnvelope, setActiveEnvelope] = useState<ReceiptEnvelope | null>(null);
  const [tamperOpen, setTamperOpen] = useState(false);
  const [tamperDraft, setTamperDraft] = useState<ReceiptStruct | null>(null);
  const [corruptSig, setCorruptSig] = useState(false);

  const buildVerifyBody = (inputStr: string): Record<string, unknown> => {
    const trimmed = inputStr.trim();
    if (!trimmed) throw new Error("Paste a CR-ENV-v1 JSON envelope or CR1 QR payload first.");
    if (trimmed.startsWith("CR1.")) {
      return { compact_qr: trimmed };
    }
    const parsed = JSON.parse(trimmed);
    if (parsed && typeof parsed === "object" && "payloadB64" in parsed && "signatureB64" in parsed) {
      return { envelope: parsed };
    }
    throw new Error("Unrecognized JSON format. Expected CR-ENV-v1 envelope with payloadB64 & signatureB64.");
  };

  const runVerify = async (inputOverride?: string) => {
    const text = inputOverride ?? rawInput;
    setError("");
    setClaimMessage(null);
    setVerifying(true);
    try {
      const body = buildVerifyBody(text);
      const res = await apiFetch<VerifyResponse>(
        "/api/verify",
        { method: "POST", body: JSON.stringify(body) },
        true
      );
      setResult(res);
      if (res.receipt) {
        setTamperDraft({ ...res.receipt });
      }
      if ("envelope" in body && body.envelope) {
        setActiveEnvelope(body.envelope as ReceiptEnvelope);
      } else if (text.trim().startsWith("CR1.")) {
        const parts = text.trim().split(".");
        if (parts.length === 4) {
          const b64 = (s: string) => {
            const norm = s.replace(/-/g, "+").replace(/_/g, "/");
            return norm + "=".repeat((4 - (norm.length % 4)) % 4);
          };
          setActiveEnvelope({
            format: "CR-ENV-v1",
            payloadB64: b64(parts[1]),
            signatureB64: b64(parts[2]),
            keyFingerprint: parts[3],
          });
        }
      }
    } catch (err) {
      setResult(null);
      setError(err instanceof Error ? err.message : "Verification request failed");
    } finally {
      setVerifying(false);
    }
  };

  useEffect(() => {
    const qrParam = searchParams.get("qr");
    if (qrParam && user?.role === "admin") {
      setRawInput(qrParam);
      runVerify(qrParam);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searchParams, user]);

  const loadDemoSample = async () => {
    setError("");
    try {
      const demo = await apiFetch<{ compactQr: string; envelope: ReceiptEnvelope }>(
        "/api/registry/demo-sample",
        {},
        false
      );
      const pretty = JSON.stringify(demo.envelope, null, 2);
      setRawInput(pretty);
      setActiveEnvelope(demo.envelope);
      setCorruptSig(false);
      await runVerify(pretty);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load demo sample");
    }
  };

  const handleJsonUpload = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const content = String(reader.result || "");
      setRawInput(content);
      runVerify(content);
    };
    reader.readAsText(file);
  };

  const handleQrImageUpload = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setError("");
    const img = new Image();
    img.onload = () => {
      const canvas = document.createElement("canvas");
      canvas.width = img.width;
      canvas.height = img.height;
      const ctx = canvas.getContext("2d");
      if (!ctx) return;
      ctx.drawImage(img, 0, 0);
      const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const code = jsQR(imageData.data, imageData.width, imageData.height);
      if (!code) {
        setError("No QR code detected in the uploaded image. Try a clearer crop of the QR code.");
        return;
      }
      setRawInput(code.data);
      runVerify(code.data);
    };
    img.src = URL.createObjectURL(file);
  };

  const handleClaim = async () => {
    setClaimMessage(null);
    setClaiming(true);
    try {
      const body = buildVerifyBody(rawInput);
      const res = await apiFetch<{ claimed: boolean; message: string; claimedAt: string }>(
        "/api/claims",
        { method: "POST", body: JSON.stringify(body) },
        true
      );
      setClaimMessage({ ok: true, text: `${res.message} (Recorded at ${new Date(res.claimedAt).toLocaleString()})` });
      await runVerify(rawInput);
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : "Claim failed";
      setClaimMessage({ ok: false, text: msg });
      await runVerify(rawInput);
    } finally {
      setClaiming(false);
    }
  };

  const runTamperedTest = async () => {
    if (!activeEnvelope || !tamperDraft) return;
    setError("");
    setClaimMessage(null);
    setVerifying(true);
    try {
      const tamperedPayloadB64 = encodeCrV1BytesClient(tamperDraft);
      let sigB64 = activeEnvelope.signatureB64;
      if (corruptSig) {
        const raw = atob(sigB64);
        const flipped = String.fromCharCode(raw.charCodeAt(0) ^ 0x01) + raw.slice(1);
        sigB64 = btoa(flipped);
      }
      const tamperedEnvelope: ReceiptEnvelope = {
        ...activeEnvelope,
        payloadB64: tamperedPayloadB64,
        signatureB64: sigB64,
      };
      const pretty = JSON.stringify(tamperedEnvelope, null, 2);
      setRawInput(pretty);
      const res = await apiFetch<VerifyResponse>(
        "/api/verify",
        { method: "POST", body: JSON.stringify({ envelope: tamperedEnvelope }) },
        true
      );
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Tamper test failed");
    } finally {
      setVerifying(false);
    }
  };

  if (authLoading) {
    return <div className="p-12 text-center text-sm text-stone-500">Checking admin session...</div>;
  }

  if (!user || user.role !== "admin") {
    return (
      <div className="mx-auto max-w-lg px-4 py-14">
        <div className="rounded-2xl border border-indigo-200 bg-white p-8 shadow-sm text-center space-y-5">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-indigo-50 text-indigo-800">
            <ShieldAlert className="h-6 w-6" />
          </div>
          <div className="space-y-2">
            <p className="text-xs font-semibold uppercase tracking-wider text-indigo-800">
              Restricted to Admin / Tax Verifier Accounts
            </p>
            <h1 className="font-serif text-2xl font-bold text-stone-900">
              Admin Sign-In Required to Verify &amp; Claim
            </h1>
            <p className="text-sm text-stone-600">
              {user?.role === "charity"
                ? `You are currently signed in as a Charity (${user.email}). Only dedicated Admin accounts are authorized to verify receipts and claim tax deductions.`
                : "Verifying donation receipts and claiming Section 80G / 80GGC deductions requires an authenticated Admin account."}
            </p>
          </div>

          <div className="flex flex-wrap justify-center gap-3 pt-1">
            {user?.role === "charity" ? (
              <>
                <button
                  type="button"
                  onClick={logout}
                  className="rounded-xl bg-indigo-900 px-5 py-2.5 text-sm font-semibold text-white hover:bg-indigo-800 cursor-pointer"
                >
                  Sign Out &amp; Switch to Admin
                </button>
                <Link
                  to="/dashboard"
                  className="rounded-xl border border-stone-300 px-4 py-2.5 text-sm font-medium text-stone-700 hover:bg-stone-100"
                >
                  Back to Charity Dashboard
                </Link>
              </>
            ) : (
              <>
                <Link
                  to="/login?role=admin"
                  className="rounded-xl bg-indigo-900 px-5 py-2.5 text-sm font-semibold text-white hover:bg-indigo-800"
                >
                  Sign In as Admin
                </Link>
                <Link
                  to="/register?role=admin"
                  className="rounded-xl border border-indigo-300 bg-indigo-50 px-5 py-2.5 text-sm font-semibold text-indigo-900 hover:bg-indigo-100"
                >
                  Register as Admin
                </Link>
              </>
            )}
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-6xl px-4 py-8 sm:px-6 space-y-8">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <div className="inline-flex items-center gap-1.5 rounded-full bg-indigo-50 border border-indigo-200 px-2.5 py-0.5 text-[11px] font-semibold text-indigo-800 mb-1.5">
            Admin Verifier: {user.email}
          </div>
          <h1 className="font-serif text-3xl font-bold text-stone-900">
            Admin Receipt Verifier &amp; Claim Portal
          </h1>
          <p className="text-sm text-stone-600 mt-1">
            Paste a <code className="font-mono text-xs bg-stone-100 px-1 py-0.5 rounded">CR-ENV-v1</code> JSON envelope, paste a <code className="font-mono text-xs bg-stone-100 px-1 py-0.5 rounded">CR1</code> QR string, or upload a QR image to verify and claim tax deductions.
          </p>
        </div>
        <button
          type="button"
          onClick={loadDemoSample}
          className="inline-flex items-center gap-2 rounded-xl bg-emerald-900 px-4 py-2.5 text-sm font-semibold text-white hover:bg-emerald-800 cursor-pointer shrink-0"
        >
          <Sparkles className="h-4 w-4" />
          Load Demo Signed Receipt
        </button>
      </div>

      <div className="grid gap-6 lg:grid-cols-12">
        {/* Left: Input & Tamper Lab */}
        <div className="lg:col-span-6 space-y-5">
          <div className="rounded-2xl border border-stone-200 bg-white p-5 shadow-sm space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-sm font-semibold text-stone-800">Receipt Envelope / QR Payload</span>
              <div className="flex flex-wrap gap-2">
                <label className="inline-flex items-center gap-1.5 rounded-lg border border-stone-300 bg-stone-50 px-3 py-1.5 text-xs font-medium text-stone-700 hover:bg-stone-100 cursor-pointer">
                  <Upload className="h-3.5 w-3.5" />
                  Upload .json
                  <input type="file" accept=".json,application/json" onChange={handleJsonUpload} className="hidden" />
                </label>
                <label className="inline-flex items-center gap-1.5 rounded-lg border border-stone-300 bg-stone-50 px-3 py-1.5 text-xs font-medium text-stone-700 hover:bg-stone-100 cursor-pointer">
                  <ImageUp className="h-3.5 w-3.5" />
                  Scan QR Image
                  <input type="file" accept="image/*" onChange={handleQrImageUpload} className="hidden" />
                </label>
              </div>
            </div>

            <textarea
              rows={9}
              value={rawInput}
              onChange={(e) => setRawInput(e.target.value)}
              placeholder={'Paste CR1.<payload>.<sig>.<fingerprint> OR JSON envelope:\n{\n  "format": "CR-ENV-v1",\n  "payloadB64": "...",\n  "signatureB64": "...",\n  "keyFingerprint": "..."\n}'}
              className="w-full rounded-xl border border-stone-300 bg-stone-50 p-3 font-mono text-xs text-stone-800 focus:border-emerald-700 focus:bg-white focus:outline-none"
            />

            {error && (
              <div className="rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-sm text-rose-800">
                {error}
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-3">
              <button
                type="button"
                onClick={() => runVerify()}
                disabled={verifying}
                className="inline-flex items-center gap-2 rounded-xl bg-stone-900 px-5 py-2.5 text-sm font-semibold text-white hover:bg-stone-800 disabled:opacity-50 cursor-pointer"
              >
                <ShieldCheck className="h-4 w-4" />
                {verifying ? "Verifying with C++ core..." : "Verify Signature & Check Claims"}
              </button>

              {activeEnvelope && tamperDraft && (
                <button
                  type="button"
                  onClick={() => setTamperOpen(!tamperOpen)}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-amber-300 bg-amber-50 px-3.5 py-2 text-xs font-semibold text-amber-900 hover:bg-amber-100 cursor-pointer"
                >
                  <FlaskConical className="h-3.5 w-3.5" />
                  {tamperOpen ? "Hide Tamper Lab" : "Open Tamper Lab"}
                </button>
              )}
            </div>
          </div>

          {/* Interactive Tamper Lab */}
          {tamperOpen && tamperDraft && (
            <div className="rounded-2xl border border-amber-300 bg-amber-50/70 p-5 space-y-4">
              <div className="flex items-start gap-2.5">
                <AlertTriangle className="h-5 w-5 text-amber-700 shrink-0 mt-0.5" />
                <div>
                  <h2 className="font-serif text-lg font-bold text-stone-900">
                    Interactive Tamper Lab (Adversary A1 Simulation)
                  </h2>
                  <p className="text-xs text-stone-700">
                    Modify any of the 7 signed fields below (without possessing the charity&apos;s secret key) and verify to prove that even a 1-paise or 1-character change is rejected as <strong>INVALID</strong>.
                  </p>
                </div>
              </div>

              <div className="grid gap-3 sm:grid-cols-2 text-xs">
                <div>
                  <label className="block font-semibold text-stone-700 mb-1">Donor Name</label>
                  <input
                    type="text"
                    value={tamperDraft.donorName}
                    onChange={(e) => setTamperDraft({ ...tamperDraft, donorName: e.target.value })}
                    className="w-full rounded-lg border border-stone-300 bg-white px-2.5 py-1.5"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-stone-700 mb-1">Amount (Paise)</label>
                  <input
                    type="number"
                    min={1}
                    value={tamperDraft.amountPaise}
                    onChange={(e) => setTamperDraft({ ...tamperDraft, amountPaise: Number(e.target.value) || 1 })}
                    className="w-full rounded-lg border border-stone-300 bg-white px-2.5 py-1.5 font-mono"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-stone-700 mb-1">Receipt Number</label>
                  <input
                    type="text"
                    value={tamperDraft.receiptNumber}
                    onChange={(e) => setTamperDraft({ ...tamperDraft, receiptNumber: e.target.value })}
                    className="w-full rounded-lg border border-stone-300 bg-white px-2.5 py-1.5 font-mono"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-stone-700 mb-1">Section</label>
                  <select
                    value={tamperDraft.section}
                    onChange={(e) =>
                      setTamperDraft({ ...tamperDraft, section: e.target.value as "80G" | "80GGC" })
                    }
                    className="w-full rounded-lg border border-stone-300 bg-white px-2.5 py-1.5"
                  >
                    <option value="80G">80G</option>
                    <option value="80GGC">80GGC</option>
                  </select>
                </div>
                <div>
                  <label className="block font-semibold text-stone-700 mb-1">Donation Date</label>
                  <input
                    type="text"
                    value={tamperDraft.donationDate}
                    onChange={(e) => setTamperDraft({ ...tamperDraft, donationDate: e.target.value })}
                    className="w-full rounded-lg border border-stone-300 bg-white px-2.5 py-1.5 font-mono"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-stone-700 mb-1">Financial Year</label>
                  <input
                    type="text"
                    value={tamperDraft.financialYear}
                    onChange={(e) => setTamperDraft({ ...tamperDraft, financialYear: e.target.value })}
                    className="w-full rounded-lg border border-stone-300 bg-white px-2.5 py-1.5 font-mono"
                  />
                </div>
              </div>

              <label className="flex items-center gap-2 text-xs text-stone-800 cursor-pointer">
                <input
                  type="checkbox"
                  checked={corruptSig}
                  onChange={(e) => setCorruptSig(e.target.checked)}
                />
                Also flip 1 bit inside the 64-byte Ed25519 signature (T-06)
              </label>

              <button
                type="button"
                onClick={runTamperedTest}
                className="w-full rounded-xl bg-amber-900 py-2 text-xs font-semibold text-white hover:bg-amber-800 cursor-pointer"
              >
                Re-encode Tampered CR-v1 &amp; Verify
              </button>
            </div>
          )}
        </div>

        {/* Right: Verification Result */}
        <div className="lg:col-span-6 space-y-5">
          {!result ? (
            <div className="rounded-2xl border border-dashed border-stone-300 bg-white/70 p-10 text-center space-y-2">
              <ShieldCheck className="h-10 w-10 text-stone-400 mx-auto" />
              <p className="font-serif text-lg font-semibold text-stone-700">
                Awaiting Receipt Payload
              </p>
              <p className="text-xs text-stone-500 max-w-sm mx-auto">
                Click &ldquo;Load Demo Signed Receipt&rdquo; above or paste any CR-ENV-v1 envelope / CR1 QR code to inspect cryptographic verification and Claimed-ID status.
              </p>
            </div>
          ) : (
            <div className="space-y-5">
              {/* Verdict Banner */}
              <div
                className={`rounded-2xl border p-5 shadow-sm ${
                  result.valid
                    ? "border-emerald-300 bg-emerald-50"
                    : "border-rose-300 bg-rose-50"
                }`}
              >
                <div className="flex items-start gap-3">
                  {result.valid ? (
                    <CheckCircle2 className="h-7 w-7 text-emerald-700 shrink-0 mt-0.5" />
                  ) : (
                    <XCircle className="h-7 w-7 text-rose-700 shrink-0 mt-0.5" />
                  )}
                  <div className="space-y-1">
                    <div className="flex items-center gap-2.5">
                      <span
                        className={`text-xl font-bold tracking-tight ${
                          result.valid ? "text-emerald-900" : "text-rose-900"
                        }`}
                      >
                        {result.valid ? "VALID RECEIPT" : "INVALID RECEIPT"}
                      </span>
                      <StatusBadge status={result.valid ? "valid" : "invalid"} />
                    </div>
                    <p className={`text-sm ${result.valid ? "text-emerald-900" : "text-rose-900"}`}>
                      {result.reason}
                    </p>
                  </div>
                </div>
              </div>

              {/* Charity & Key Binding */}
              {(result.charity || result.key) && (
                <div className="rounded-2xl border border-stone-200 bg-white p-5 shadow-sm space-y-3">
                  <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-stone-500">
                    <KeyRound className="h-4 w-4 text-emerald-800" />
                    Trusted Registry Key Binding
                  </div>
                  {result.charity && (
                    <div>
                      <p className="font-serif text-lg font-bold text-stone-900">{result.charity.name}</p>
                      <p className="text-xs text-stone-600">
                        PAN/ID: <code className="font-mono font-semibold">{result.charity.charityNumber}</code> · Reg: {result.charity.registration80g}
                      </p>
                    </div>
                  )}
                  {result.key && (
                    <div className="rounded-xl bg-stone-50 border border-stone-200 p-3 text-xs space-y-1.5">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-stone-600">Key Status</span>
                        <StatusBadge status={result.key.status} />
                      </div>
                      <div>
                        <span className="font-semibold text-stone-600">Fingerprint: </span>
                        <code className="font-mono break-all text-stone-800">{result.key.fingerprint}</code>
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* Decoded Receipt Fields */}
              {result.receipt && (
                <div className="rounded-2xl border border-stone-200 bg-white p-5 shadow-sm space-y-3">
                  <h2 className="text-xs font-semibold uppercase tracking-wider text-stone-500">
                    Decoded CR-v1 Receipt Fields
                  </h2>
                  <dl className="grid grid-cols-2 gap-x-4 gap-y-3 text-sm">
                    <div>
                      <dt className="text-xs text-stone-500">Donor Name</dt>
                      <dd className="font-semibold text-stone-900">{result.receipt.donorName}</dd>
                    </div>
                    <div>
                      <dt className="text-xs text-stone-500">Donation Amount</dt>
                      <dd className="font-bold text-emerald-900">
                        {formatPaiseToInr(result.receipt.amountPaise)}{" "}
                        <span className="font-mono text-[11px] font-normal text-stone-500">
                          ({result.receipt.amountPaise} paise)
                        </span>
                      </dd>
                    </div>
                    <div>
                      <dt className="text-xs text-stone-500">Receipt Number</dt>
                      <dd className="font-mono text-stone-900">{result.receipt.receiptNumber}</dd>
                    </div>
                    <div>
                      <dt className="text-xs text-stone-500">Tax Section</dt>
                      <dd className="font-semibold text-stone-900">Section {result.receipt.section}</dd>
                    </div>
                    <div>
                      <dt className="text-xs text-stone-500">Donation Date</dt>
                      <dd className="font-mono text-stone-900">{result.receipt.donationDate}</dd>
                    </div>
                    <div>
                      <dt className="text-xs text-stone-500">Financial Year</dt>
                      <dd className="font-mono text-stone-900">FY {result.receipt.financialYear}</dd>
                    </div>
                  </dl>
                </div>
              )}

              {/* Claimed-ID Anti-Replay Box */}
              {result.valid && result.claimStatus && (
                <div className="rounded-2xl border border-stone-200 bg-white p-5 shadow-sm space-y-3">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-stone-500">
                      <Repeat className="h-4 w-4 text-emerald-800" />
                      Claimed-ID Store (Anti-Replay)
                    </div>
                    <StatusBadge status={result.claimStatus.claimed ? "claimed" : "unclaimed"} />
                  </div>

                  <p className="text-xs text-stone-600">
                    HMAC-SHA256 Keyed Claim Token Prefix:{" "}
                    <code className="font-mono bg-stone-100 px-1.5 py-0.5 rounded">
                      {result.claimStatus.claimHashPrefix}…
                    </code>
                    {result.claimStatus.claimedAt && (
                      <> · Claimed at {new Date(result.claimStatus.claimedAt).toLocaleString()}</>
                    )}
                  </p>

                  {claimMessage && (
                    <div
                      className={`rounded-xl border px-3.5 py-2.5 text-xs font-medium flex items-start gap-2 ${
                        claimMessage.ok
                          ? "border-emerald-200 bg-emerald-50 text-emerald-900"
                          : "border-rose-200 bg-rose-50 text-rose-900"
                      }`}
                    >
                      <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5" />
                      <span>{claimMessage.text}</span>
                    </div>
                  )}

                  <button
                    type="button"
                    onClick={handleClaim}
                    disabled={claiming}
                    className="w-full rounded-xl bg-emerald-900 py-2.5 text-sm font-semibold text-white hover:bg-emerald-800 disabled:opacity-50 cursor-pointer"
                  >
                    {claiming
                      ? "Recording claim..."
                      : result.claimStatus.claimed
                      ? "Attempt Duplicate Claim (Will Be Rejected)"
                      : "Claim Tax Deduction (Mark Receipt Redeemed)"}
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
