import React, { createContext, useContext, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, setOnUnauthorized } from "../api/client";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const navigate = useNavigate();
  const [user, setUser] = useState(null);
  const [authLoading, setAuthLoading] = useState(true);

  useEffect(() => {
    setOnUnauthorized(() => {
      setUser(null);
      navigate("/login", { replace: true });
    });

    let active = true;
    api
      .me()
      .then((u) => {
        if (active) setUser(u);
      })
      .catch(() => {
        if (active) setUser(null);
      })
      .finally(() => {
        if (active) setAuthLoading(false);
      });
    return () => {
      active = false;
    };
  }, [navigate]);

  const login = async (usernameOrEmail, password) => {
    const res = await api.login({ username_or_email: usernameOrEmail, password });
    setUser(res.user);
    return res;
  };

  const register = async (username, email, password) => {
    const res = await api.register({ username, email, password });
    setUser(res.user);
    return res;
  };

  const refreshUser = async () => {
    const u = await api.me();
    setUser(u);
    return u;
  };

  const logout = async () => {
    try {
      await api.logout();
    } catch {
      // ignore network failure during logout cleanup
    }
    setUser(null);
    navigate("/login", { replace: true });
  };

  const deleteAccount = async () => {
    await api.deleteAccount();
    setUser(null);
    navigate("/login", { replace: true });
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        authLoading,
        isAuthenticated: Boolean(user),
        login,
        register,
        refreshUser,
        logout,
        deleteAccount,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used within AuthProvider");
  return ctx;
}
