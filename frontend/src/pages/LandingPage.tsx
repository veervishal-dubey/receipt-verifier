import { ArrowRight, CheckCircle2, FileWarning, KeyRound, QrCode, Repeat, ShieldAlert, ShieldCheck } from "lucide-react";
import { Link } from "react-router-dom";

export function LandingPage() {
  return (
    <div className="mx-auto max-w-6xl px-4 py-10 sm:px-6 lg:py-14 space-y-16">
      {/* Hero */}
      <section className="grid gap-10 lg:grid-cols-12 lg:items-center">
        <div className="lg:col-span-7 space-y-6">
          <div className="inline-flex items-center gap-2 rounded-full border border-emerald-200 bg-emerald-50 px-3 py-1 text-xs font-semibold text-emerald-900">
            <ShieldCheck className="h-3.5 w-3.5" />
            RFC 8032 Ed25519 + Canonical CR-v1 Binary Wire Format
          </div>
          <h1 className="font-serif text-4xl font-bold tracking-tight text-stone-900 sm:text-5xl leading-[1.12]">
            Tamper-evident Section 80G &amp; 80GGC donation receipts.
          </h1>
          <p className="text-lg text-stone-600 leading-relaxed">
            Conventional PDF donation receipts carry zero cryptographic proof of origin—anyone can
            edit an amount or donor name in seconds, or claim the same genuine receipt twice.{" "}
            <strong className="font-semibold text-stone-900">Unforged</strong> binds every receipt
            to a charity&apos;s Ed25519 signature over canonical <code className="font-mono text-sm bg-stone-100 px-1.5 py-0.5 rounded">CR-v1</code> bytes,
            enabling offline verification via QR code and duplicate-claim rejection via an HMAC
            Claimed-ID store.
          </p>
          <div className="flex flex-wrap gap-3 pt-1">
            <Link
              to="/login?role=admin"
              className="inline-flex items-center gap-2 rounded-xl bg-indigo-900 px-5 py-3 text-sm font-semibold text-white shadow-sm hover:bg-indigo-800 transition-colors"
            >
              Admin Verify &amp; Claim
              <ArrowRight className="h-4 w-4" />
            </Link>
            <Link
              to="/login?role=charity"
              className="inline-flex items-center gap-2 rounded-xl border border-stone-300 bg-white px-5 py-3 text-sm font-semibold text-stone-800 hover:bg-stone-100 transition-colors"
            >
              Charity Portal (Issue Receipts)
            </Link>
            <Link
              to="/registry"
              className="inline-flex items-center gap-2 rounded-xl border border-stone-200 bg-stone-100 px-4 py-3 text-sm font-medium text-stone-700 hover:bg-stone-200 transition-colors"
            >
              Public Key Registry
            </Link>
          </div>
        </div>

        {/* Visual Trust Card */}
        <div className="lg:col-span-5">
          <div className="rounded-2xl border border-stone-200 bg-white p-6 shadow-sm space-y-4">
            <div className="flex items-center justify-between border-b border-stone-100 pb-3">
              <span className="font-mono text-xs font-semibold text-stone-500">CR-v1 WIRE INVARIANTS</span>
              <span className="rounded-full bg-emerald-50 px-2.5 py-0.5 text-xs font-semibold text-emerald-800 border border-emerald-200">
                1-Bit Tamper Detection
              </span>
            </div>
            <div className="space-y-3 text-sm">
              <div className="flex items-start gap-3">
                <CheckCircle2 className="h-5 w-5 text-emerald-700 shrink-0 mt-0.5" />
                <div>
                  <p className="font-semibold text-stone-900">Canonical Binary Encoding</p>
                  <p className="text-stone-600 text-xs">
                    5-byte <code className="font-mono">CR-v1</code> tag, 4-byte BE length prefixes, and 8-byte integer paise—eliminating float rounding and field-boundary ambiguity.
                  </p>
                </div>
              </div>
              <div className="flex items-start gap-3">
                <KeyRound className="h-5 w-5 text-emerald-700 shrink-0 mt-0.5" />
                <div>
                  <p className="font-semibold text-stone-900">Encrypted Keys &amp; Registry Pinning</p>
                  <p className="text-stone-600 text-xs">
                    Secret keys stay encrypted at rest (Argon2id + XSalsa20-Poly1305) and never leave the C++ signer. Verifiers pin keys from the registry—never trusting bundled keys.
                  </p>
                </div>
              </div>
              <div className="flex items-start gap-3">
                <Repeat className="h-5 w-5 text-emerald-700 shrink-0 mt-0.5" />
                <div>
                  <p className="font-semibold text-stone-900">Keyed-HMAC Claimed-ID Store</p>
                  <p className="text-stone-600 text-xs">
                    Atomic <code className="font-mono">UNIQUE</code> constraint over HMAC-SHA256 receipt IDs stops double-claims without leaking raw receipt numbers.
                  </p>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Problem vs Solution */}
      <section className="grid gap-6 md:grid-cols-3">
        <div className="rounded-2xl border border-stone-200 bg-white p-6 space-y-2.5">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-rose-50 text-rose-700">
            <FileWarning className="h-5 w-5" />
          </div>
          <h2 className="font-serif text-xl font-bold text-stone-900">Why Static PDFs Fail</h2>
          <p className="text-sm text-stone-600 leading-relaxed">
            Anyone can edit a PDF receipt to inflate ₹5,000 to ₹5,00,000 or alter the donor name. Plain SHA-256 checksums fail too—an attacker can recompute an unkeyed hash.
          </p>
        </div>

        <div className="rounded-2xl border border-stone-200 bg-white p-6 space-y-2.5">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-50 text-emerald-800">
            <QrCode className="h-5 w-5" />
          </div>
          <h2 className="font-serif text-xl font-bold text-stone-900">Offline-Verifiable QR</h2>
          <p className="text-sm text-stone-600 leading-relaxed">
            Each PDF embeds a compact <code className="font-mono text-xs">CR1</code> QR code containing the signed <code className="font-mono text-xs">CR-v1</code> payload and 64-byte Ed25519 signature—verifiable offline using only the charity&apos;s 32-byte public key.
          </p>
        </div>

        <div className="rounded-2xl border border-stone-200 bg-white p-6 space-y-2.5">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-amber-50 text-amber-800">
            <ShieldAlert className="h-5 w-5" />
          </div>
          <h2 className="font-serif text-xl font-bold text-stone-900">Anti-Replay Claim Check</h2>
          <p className="text-sm text-stone-600 leading-relaxed">
            Even an unmodified genuine receipt can only be redeemed once. Checking and claiming records a keyed HMAC in an atomic registry so duplicate claims are rejected immediately.
          </p>
        </div>
      </section>

      {/* Guided Demo Strip */}
      <section className="rounded-2xl border border-emerald-900/15 bg-emerald-950 text-stone-100 p-6 sm:p-8 flex flex-col md:flex-row md:items-center md:justify-between gap-6">
        <div className="space-y-2 max-w-2xl">
          <p className="font-mono text-xs uppercase tracking-wider text-emerald-300">
            Interactive Evaluation Ready
          </p>
          <h3 className="font-serif text-2xl font-bold text-white">
            Test the full lifecycle in 60 seconds
          </h3>
          <p className="text-sm text-stone-300">
            Sign in as seeded demo charity <strong>Seva Foundation India</strong> (<code className="font-mono text-xs text-emerald-200">AAATS1234F</code>), issue a receipt, download its QR PDF, verify it publicly, tamper a single field in the Tamper Lab, and test duplicate-claim rejection.
          </p>
        </div>
        <div className="flex flex-wrap gap-3 shrink-0">
          <Link
            to="/login?role=admin"
            className="rounded-xl bg-emerald-400 px-4 py-2.5 text-sm font-semibold text-emerald-950 hover:bg-emerald-300 transition-colors"
          >
            Admin Sign In (Verify &amp; Claim)
          </Link>
          <Link
            to="/login?role=charity"
            className="rounded-xl border border-emerald-700 bg-emerald-900/60 px-4 py-2.5 text-sm font-semibold text-white hover:bg-emerald-900 transition-colors"
          >
            Demo Charity Sign In
          </Link>
        </div>
      </section>
    </div>
  );
}
