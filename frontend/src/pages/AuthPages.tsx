import { Building2, Lock, ShieldCheck, Sparkles, UserCheck } from "lucide-react";
import { FormEvent, useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { ApiError } from "../api";
import { useAuth } from "../context/AuthContext";

type RoleChoice = "charity" | "admin";

export function LoginPage({ defaultRole = "charity" }: { defaultRole?: RoleChoice }) {
  const { login, adminLogin } = useAuth();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();

  const initialRole: RoleChoice =
    searchParams.get("role") === "admin" ? "admin" : defaultRole;
  const [role, setRole] = useState<RoleChoice>(initialRole);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    const paramRole = searchParams.get("role");
    if (paramRole === "admin" || paramRole === "charity") {
      setRole(paramRole);
    } else {
      setRole(defaultRole);
    }
  }, [defaultRole, searchParams]);

  const switchRole = (next: RoleChoice) => {
    setRole(next);
    setError("");
    setEmail("");
    setPassword("");
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      if (role === "admin") {
        await adminLogin(email, password);
        navigate("/verify");
      } else {
        await login(email, password);
        navigate("/dashboard");
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Sign in failed");
    } finally {
      setSubmitting(false);
    }
  };

  const fillDemo = () => {
    if (role === "admin") {
      setEmail("admin@unforged.in");
      setPassword("AdminPassword123!");
    } else {
      setEmail("treasurer@sevafoundation.org");
      setPassword("DemoPassword123!");
    }
  };

  const isAdmin = role === "admin";

  return (
    <div className="mx-auto max-w-md px-4 py-12">
      <div
        className={`rounded-2xl border bg-white p-7 shadow-sm space-y-6 ${
          isAdmin ? "border-indigo-200" : "border-stone-200"
        }`}
      >
        <div className="space-y-1.5">
          <div
            className={`flex items-center gap-2 ${
              isAdmin ? "text-indigo-800" : "text-emerald-800"
            }`}
          >
            {isAdmin ? <ShieldCheck className="h-5 w-5" /> : <Lock className="h-5 w-5" />}
            <span className="text-xs font-semibold uppercase tracking-wider">
              {isAdmin ? "Admin / Tax Verifier Portal" : "Charity Portal"}
            </span>
          </div>
          <h1 className="font-serif text-2xl font-bold text-stone-900">Sign in to Unforged</h1>
          <p className="text-sm text-stone-600">
            {isAdmin
              ? "Admin accounts verify CR-v1 receipts and claim Section 80G / 80GGC deductions."
              : "Charity accounts manage signing keys and issue signed 80G / 80GGC receipts."}
          </p>
        </div>

        {/* Role Selector */}
        <div>
          <label className="block text-xs font-semibold uppercase tracking-wider text-stone-500 mb-2">
            Account Type
          </label>
          <div className="grid grid-cols-2 gap-2 rounded-xl bg-stone-100 p-1">
            <button
              type="button"
              onClick={() => switchRole("charity")}
              className={`flex items-center justify-center gap-1.5 rounded-lg py-2 text-xs font-semibold transition-colors cursor-pointer ${
                !isAdmin
                  ? "bg-emerald-900 text-white shadow-sm"
                  : "text-stone-700 hover:text-stone-900"
              }`}
            >
              <Building2 className="h-3.5 w-3.5" />
              Charity
            </button>
            <button
              type="button"
              onClick={() => switchRole("admin")}
              className={`flex items-center justify-center gap-1.5 rounded-lg py-2 text-xs font-semibold transition-colors cursor-pointer ${
                isAdmin
                  ? "bg-indigo-900 text-white shadow-sm"
                  : "text-stone-700 hover:text-stone-900"
              }`}
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              Admin
            </button>
          </div>
        </div>

        {/* Demo Helper */}
        <div
          className={`rounded-xl border p-3.5 text-xs space-y-2 ${
            isAdmin
              ? "border-indigo-200 bg-indigo-50/70 text-indigo-950"
              : "border-emerald-200 bg-emerald-50/70 text-emerald-950"
          }`}
        >
          <div className="flex items-center justify-between gap-2">
            <span className="font-semibold flex items-center gap-1.5">
              <Sparkles
                className={`h-3.5 w-3.5 ${isAdmin ? "text-indigo-700" : "text-emerald-700"}`}
              />
              {isAdmin ? "Seeded Demo Admin" : "Seeded Demo Charity"}
            </span>
            <button
              type="button"
              onClick={fillDemo}
              className={`rounded-lg px-2.5 py-1 text-[11px] font-semibold text-white cursor-pointer ${
                isAdmin ? "bg-indigo-900 hover:bg-indigo-800" : "bg-emerald-900 hover:bg-emerald-800"
              }`}
            >
              Fill Demo
            </button>
          </div>
          {isAdmin ? (
            <p className="font-mono text-[11px] text-indigo-900">
              Email: admin@unforged.in<br />
              Password: AdminPassword123!
            </p>
          ) : (
            <p className="font-mono text-[11px] text-emerald-900">
              Email: treasurer@sevafoundation.org<br />
              Password: DemoPassword123!<br />
              Key Passphrase: seva-demo-key-2026
            </p>
          )}
        </div>

        {error && (
          <div className="rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-sm text-rose-800">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-sm font-medium text-stone-700 mb-1">
              {isAdmin ? "Admin Email" : "Charity Email"}
            </label>
            <input
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder={isAdmin ? "admin@unforged.in" : "treasurer@charity.org"}
              className="w-full rounded-xl border border-stone-300 px-3.5 py-2.5 text-sm focus:border-emerald-700 focus:outline-none"
            />
          </div>
          <div>
            <label className="block text-sm font-medium text-stone-700 mb-1">Password</label>
            <input
              type="password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="••••••••"
              className="w-full rounded-xl border border-stone-300 px-3.5 py-2.5 text-sm focus:border-emerald-700 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            disabled={submitting}
            className={`w-full rounded-xl py-2.5 text-sm font-semibold text-white disabled:opacity-50 cursor-pointer ${
              isAdmin ? "bg-indigo-900 hover:bg-indigo-800" : "bg-emerald-900 hover:bg-emerald-800"
            }`}
          >
            {submitting
              ? "Signing in..."
              : isAdmin
              ? "Sign in as Admin"
              : "Sign in as Charity"}
          </button>
        </form>

        <p className="text-center text-sm text-stone-600">
          New here?{" "}
          <Link
            to={`/register?role=${role}`}
            className={`font-semibold hover:underline ${
              isAdmin ? "text-indigo-900" : "text-emerald-900"
            }`}
          >
            Create a {isAdmin ? "Admin" : "Charity"} account
          </Link>
        </p>
      </div>
    </div>
  );
}

export function RegisterPage({ defaultRole = "charity" }: { defaultRole?: RoleChoice }) {
  const { register, adminRegister } = useAuth();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();

  const initialRole: RoleChoice =
    searchParams.get("role") === "admin" ? "admin" : defaultRole;
  const [role, setRole] = useState<RoleChoice>(initialRole);

  const [charityForm, setCharityForm] = useState({
    email: "",
    password: "",
    charity_name: "",
    charity_number: "",
    registration_80g: "",
    address: "",
  });
  const [adminForm, setAdminForm] = useState({
    full_name: "",
    email: "",
    password: "",
  });
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    const paramRole = searchParams.get("role");
    if (paramRole === "admin" || paramRole === "charity") {
      setRole(paramRole);
    } else {
      setRole(defaultRole);
    }
  }, [defaultRole, searchParams]);

  const isAdmin = role === "admin";

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      if (isAdmin) {
        await adminRegister(adminForm);
        navigate("/verify");
      } else {
        await register(charityForm);
        navigate("/dashboard");
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Registration failed");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="mx-auto max-w-lg px-4 py-10">
      <div
        className={`rounded-2xl border bg-white p-7 shadow-sm space-y-6 ${
          isAdmin ? "border-indigo-200" : "border-stone-200"
        }`}
      >
        <div className="space-y-1.5">
          <div
            className={`flex items-center gap-2 ${
              isAdmin ? "text-indigo-800" : "text-emerald-800"
            }`}
          >
            {isAdmin ? <UserCheck className="h-5 w-5" /> : <ShieldCheck className="h-5 w-5" />}
            <span className="text-xs font-semibold uppercase tracking-wider">
              {isAdmin ? "Admin Onboarding" : "Charity Onboarding"}
            </span>
          </div>
          <h1 className="font-serif text-2xl font-bold text-stone-900">
            Create an Unforged account
          </h1>
          <p className="text-sm text-stone-600">
            {isAdmin
              ? "Admin accounts are restricted solely to verifying receipts and claiming tax deductions."
              : "Creates your organization account so you can generate signing keys and issue CR-v1 receipts."}
          </p>
        </div>

        {/* Role Selector */}
        <div>
          <label className="block text-xs font-semibold uppercase tracking-wider text-stone-500 mb-2">
            Account Type
          </label>
          <div className="grid grid-cols-2 gap-2 rounded-xl bg-stone-100 p-1">
            <button
              type="button"
              onClick={() => {
                setRole("charity");
                setError("");
              }}
              className={`flex items-center justify-center gap-1.5 rounded-lg py-2 text-xs font-semibold transition-colors cursor-pointer ${
                !isAdmin
                  ? "bg-emerald-900 text-white shadow-sm"
                  : "text-stone-700 hover:text-stone-900"
              }`}
            >
              <Building2 className="h-3.5 w-3.5" />
              Charity
            </button>
            <button
              type="button"
              onClick={() => {
                setRole("admin");
                setError("");
              }}
              className={`flex items-center justify-center gap-1.5 rounded-lg py-2 text-xs font-semibold transition-colors cursor-pointer ${
                isAdmin
                  ? "bg-indigo-900 text-white shadow-sm"
                  : "text-stone-700 hover:text-stone-900"
              }`}
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              Admin
            </button>
          </div>
        </div>

        {error && (
          <div className="rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-sm text-rose-800">
            {error}
          </div>
        )}

        {isAdmin ? (
          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="block text-sm font-medium text-stone-700 mb-1">
                Verifier / Officer Name
              </label>
              <input
                type="text"
                required
                value={adminForm.full_name}
                onChange={(e) => setAdminForm({ ...adminForm, full_name: e.target.value })}
                placeholder="e.g. Assessing Officer / CA"
                className="w-full rounded-xl border border-stone-300 px-3.5 py-2.5 text-sm focus:border-indigo-700 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-sm font-medium text-stone-700 mb-1">Admin Email</label>
              <input
                type="email"
                required
                value={adminForm.email}
                onChange={(e) => setAdminForm({ ...adminForm, email: e.target.value })}
                placeholder="verifier@taxauthority.in"
                className="w-full rounded-xl border border-stone-300 px-3.5 py-2.5 text-sm focus:border-indigo-700 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-sm font-medium text-stone-700 mb-1">
                Password (8+ chars)
              </label>
              <input
                type="password"
                required
                minLength={8}
                value={adminForm.password}
                onChange={(e) => setAdminForm({ ...adminForm, password: e.target.value })}
                placeholder="••••••••"
                className="w-full rounded-xl border border-stone-300 px-3.5 py-2.5 text-sm focus:border-indigo-700 focus:outline-none"
              />
            </div>
            <button
              type="submit"
              disabled={submitting}
              className="w-full rounded-xl bg-indigo-900 py-2.5 text-sm font-semibold text-white hover:bg-indigo-800 disabled:opacity-50 cursor-pointer"
            >
              {submitting ? "Creating admin account..." : "Register as Admin"}
            </button>
          </form>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-4">
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="sm:col-span-2">
                <label className="block text-sm font-medium text-stone-700 mb-1">
                  Charity / Party Name
                </label>
                <input
                  type="text"
                  required
                  value={charityForm.charity_name}
                  onChange={(e) =>
                    setCharityForm({ ...charityForm, charity_name: e.target.value })
                  }
                  placeholder="e.g. Asha Education Trust"
                  className="w-full rounded-xl border border-stone-300 px-3.5 py-2.5 text-sm focus:border-emerald-700 focus:outline-none"
                />
              </div>
              <div>
                <label className="block text-sm font-medium text-stone-700 mb-1">
                  Charity PAN / ID <span className="text-xs text-stone-400">(ASCII)</span>
                </label>
                <input
                  type="text"
                  required
                  value={charityForm.charity_number}
                  onChange={(e) =>
                    setCharityForm({
                      ...charityForm,
                      charity_number: e.target.value.toUpperCase(),
                    })
                  }
                  placeholder="AAATA1234F"
                  className="w-full rounded-xl border border-stone-300 px-3.5 py-2.5 font-mono text-sm focus:border-emerald-700 focus:outline-none"
                />
              </div>
              <div>
                <label className="block text-sm font-medium text-stone-700 mb-1">
                  80G / 80GGC Reg. No.
                </label>
                <input
                  type="text"
                  required
                  value={charityForm.registration_80g}
                  onChange={(e) =>
                    setCharityForm({ ...charityForm, registration_80g: e.target.value })
                  }
                  placeholder="CIT(E)/DEL/80G/2026-27/102"
                  className="w-full rounded-xl border border-stone-300 px-3.5 py-2.5 text-sm focus:border-emerald-700 focus:outline-none"
                />
              </div>
              <div className="sm:col-span-2">
                <label className="block text-sm font-medium text-stone-700 mb-1">
                  Registered Address
                </label>
                <input
                  type="text"
                  value={charityForm.address}
                  onChange={(e) => setCharityForm({ ...charityForm, address: e.target.value })}
                  placeholder="City, State, PIN"
                  className="w-full rounded-xl border border-stone-300 px-3.5 py-2.5 text-sm focus:border-emerald-700 focus:outline-none"
                />
              </div>
              <div>
                <label className="block text-sm font-medium text-stone-700 mb-1">
                  Treasurer Email
                </label>
                <input
                  type="email"
                  required
                  value={charityForm.email}
                  onChange={(e) => setCharityForm({ ...charityForm, email: e.target.value })}
                  placeholder="finance@charity.org"
                  className="w-full rounded-xl border border-stone-300 px-3.5 py-2.5 text-sm focus:border-emerald-700 focus:outline-none"
                />
              </div>
              <div>
                <label className="block text-sm font-medium text-stone-700 mb-1">
                  Account Password (8+ chars)
                </label>
                <input
                  type="password"
                  required
                  minLength={8}
                  value={charityForm.password}
                  onChange={(e) => setCharityForm({ ...charityForm, password: e.target.value })}
                  placeholder="••••••••"
                  className="w-full rounded-xl border border-stone-300 px-3.5 py-2.5 text-sm focus:border-emerald-700 focus:outline-none"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="w-full rounded-xl bg-emerald-900 py-2.5 text-sm font-semibold text-white hover:bg-emerald-800 disabled:opacity-50 cursor-pointer"
            >
              {submitting ? "Creating account..." : "Register Charity"}
            </button>
          </form>
        )}

        <p className="text-center text-sm text-stone-600">
          Already have an account?{" "}
          <Link
            to={`/login?role=${role}`}
            className={`font-semibold hover:underline ${
              isAdmin ? "text-indigo-900" : "text-emerald-900"
            }`}
          >
            Sign in
          </Link>
        </p>
      </div>
    </div>
  );
}
