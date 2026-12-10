import React, { createContext, useContext, useEffect, useState } from "react";
import { apiFetch, getStoredToken, setStoredToken } from "../api";
import type { UserProfile } from "../types";

interface AuthContextValue {
  user: UserProfile | null;
  loading: boolean;
  login: (email: string, password: string) => Promise<void>;
  register: (payload: {
    email: string;
    password: string;
    charity_name: string;
    charity_number: string;
    registration_80g: string;
    address: string;
  }) => Promise<void>;
  adminLogin: (email: string, password: string) => Promise<void>;
  adminRegister: (payload: {
    email: string;
    password: string;
    full_name: string;
  }) => Promise<void>;
  logout: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const token = getStoredToken();
    if (!token) {
      setLoading(false);
      return;
    }
    apiFetch<{ user: UserProfile }>("/api/auth/me")
      .then((res) => setUser(res.user))
      .catch(() => {
        setStoredToken(null);
        setUser(null);
      })
      .finally(() => setLoading(false));
  }, []);

  const login = async (email: string, password: string) => {
    const res = await apiFetch<{ accessToken: string; user: UserProfile }>(
      "/api/auth/login",
      {
        method: "POST",
        body: JSON.stringify({ email, password }),
      },
      false
    );
    setStoredToken(res.accessToken);
    setUser(res.user);
  };

  const register = async (payload: {
    email: string;
    password: string;
    charity_name: string;
    charity_number: string;
    registration_80g: string;
    address: string;
  }) => {
    const res = await apiFetch<{ accessToken: string; user: UserProfile }>(
      "/api/auth/register",
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
      false
    );
    setStoredToken(res.accessToken);
    setUser(res.user);
  };

  const adminLogin = async (email: string, password: string) => {
    const res = await apiFetch<{ accessToken: string; user: UserProfile }>(
      "/api/auth/admin/login",
      {
        method: "POST",
        body: JSON.stringify({ email, password }),
      },
      false
    );
    setStoredToken(res.accessToken);
    setUser(res.user);
  };

  const adminRegister = async (payload: {
    email: string;
    password: string;
    full_name: string;
  }) => {
    const res = await apiFetch<{ accessToken: string; user: UserProfile }>(
      "/api/auth/admin/register",
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
      false
    );
    setStoredToken(res.accessToken);
    setUser(res.user);
  };

  const logout = () => {
    setStoredToken(null);
    setUser(null);
  };

  return (
    <AuthContext.Provider value={{ user, loading, login, register, adminLogin, adminRegister, logout }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used within AuthProvider");
  return ctx;
}
