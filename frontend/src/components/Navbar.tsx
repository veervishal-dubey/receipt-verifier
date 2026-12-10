import { ShieldCheck, Menu, X, LogOut } from "lucide-react";
import { useState } from "react";
import { Link, NavLink, useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";

export function Navbar() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);

  const linkClass = ({ isActive }: { isActive: boolean }) =>
    `px-3 py-1.5 rounded-lg text-sm font-medium transition-colors ${
      isActive
        ? "bg-emerald-900 text-white"
        : "text-stone-700 hover:bg-stone-200/70 hover:text-stone-900"
    }`;

  const adminLinkClass = ({ isActive }: { isActive: boolean }) =>
    `px-3 py-1.5 rounded-lg text-sm font-medium transition-colors ${
      isActive
        ? "bg-indigo-900 text-white"
        : "text-indigo-900 hover:bg-indigo-50"
    }`;

  return (
    <header className="no-print sticky top-0 z-30 border-b border-stone-200 bg-white/90 backdrop-blur">
      <div className="mx-auto flex max-w-6xl items-center justify-between px-4 py-3 sm:px-6">
        <Link to="/" className="flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-emerald-900 text-emerald-100 shadow-sm">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="font-serif text-lg font-bold tracking-tight text-stone-900">
                Unforged
              </span>
              <span className="rounded bg-stone-100 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-stone-600 border border-stone-200">
                CR-v1
              </span>
            </div>
            <p className="text-[11px] text-stone-500 hidden sm:block">
              Ed25519 80G / 80GGC Receipt Verifier
            </p>
          </div>
        </Link>

        <nav className="hidden md:flex items-center gap-2">
          <NavLink to="/registry" className={linkClass}>
            Public Key Registry
          </NavLink>

          {user ? (
            user.role === "admin" ? (
              <>
                <NavLink to="/verify" className={adminLinkClass}>
                  Verify &amp; Claim
                </NavLink>
                <span className="ml-1 rounded-full border border-indigo-200 bg-indigo-50 px-2.5 py-0.5 text-[11px] font-semibold uppercase text-indigo-800">
                  Admin
                </span>
                <button
                  onClick={() => {
                    logout();
                    navigate("/");
                  }}
                  className="ml-1 inline-flex items-center gap-1.5 rounded-lg border border-stone-200 px-3 py-1.5 text-sm font-medium text-stone-700 hover:bg-stone-100 cursor-pointer"
                >
                  <LogOut className="h-4 w-4" />
                  Sign out
                </button>
              </>
            ) : (
              <>
                <NavLink to="/dashboard" className={linkClass}>
                  Charity Dashboard
                </NavLink>
                <span className="ml-1 rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-0.5 text-[11px] font-semibold uppercase text-emerald-800">
                  Charity
                </span>
                <button
                  onClick={() => {
                    logout();
                    navigate("/");
                  }}
                  className="ml-1 inline-flex items-center gap-1.5 rounded-lg border border-stone-200 px-3 py-1.5 text-sm font-medium text-stone-700 hover:bg-stone-100 cursor-pointer"
                >
                  <LogOut className="h-4 w-4" />
                  Sign out
                </button>
              </>
            )
          ) : (
            <Link
              to="/login"
              className="rounded-lg bg-emerald-900 px-4 py-1.5 text-sm font-medium text-white hover:bg-emerald-800 transition-colors"
            >
              Sign in
            </Link>
          )}
        </nav>

        <button
          onClick={() => setOpen(!open)}
          className="md:hidden rounded-lg p-2 text-stone-700 hover:bg-stone-100"
          aria-label="Toggle menu"
        >
          {open ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
        </button>
      </div>

      {open && (
        <div className="md:hidden border-t border-stone-200 bg-white px-4 py-3 space-y-1.5">
          <NavLink to="/registry" onClick={() => setOpen(false)} className="block px-3 py-2 rounded-lg text-sm font-medium text-stone-700 hover:bg-stone-100">
            Public Key Registry
          </NavLink>
          {user ? (
            <>
              {user.role === "admin" ? (
                <NavLink to="/verify" onClick={() => setOpen(false)} className="block px-3 py-2 rounded-lg text-sm font-medium text-indigo-900 hover:bg-indigo-50">
                  Verify &amp; Claim (Admin)
                </NavLink>
              ) : (
                <NavLink to="/dashboard" onClick={() => setOpen(false)} className="block px-3 py-2 rounded-lg text-sm font-medium text-stone-700 hover:bg-stone-100">
                  Charity Dashboard
                </NavLink>
              )}
              <button
                onClick={() => {
                  logout();
                  setOpen(false);
                  navigate("/");
                }}
                className="w-full text-left px-3 py-2 rounded-lg text-sm font-medium text-rose-700 hover:bg-rose-50"
              >
                Sign out
              </button>
            </>
          ) : (
            <NavLink to="/login" onClick={() => setOpen(false)} className="block px-3 py-2 rounded-lg text-sm font-medium text-emerald-900 hover:bg-emerald-50">
              Sign in
            </NavLink>
          )}
        </div>
      )}
    </header>
  );
}
