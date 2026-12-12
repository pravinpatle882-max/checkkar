import React, { createContext, useContext, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  api,
  clearAuthSession,
  getStoredUser,
  getToken,
  setAuthSession,
  setOnUnauthorized,
} from "../api/client";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const navigate = useNavigate();
  const [token, setToken] = useState(() => getToken());
  const [user, setUser] = useState(() => getStoredUser());

  useEffect(() => {
    setOnUnauthorized(() => {
      setToken(null);
      setUser(null);
      navigate("/login", { replace: true });
    });
  }, [navigate]);

  const login = async (usernameOrEmail, password) => {
    const res = await api.login({ username_or_email: usernameOrEmail, password });
    setAuthSession(res.access_token, res.user);
    setToken(res.access_token);
    setUser(res.user);
    return res;
  };

  const register = async (username, email, password) => {
    const res = await api.register({ username, email, password });
    setAuthSession(res.access_token, res.user);
    setToken(res.access_token);
    setUser(res.user);
    return res;
  };

  const logout = () => {
    clearAuthSession();
    setToken(null);
    setUser(null);
    navigate("/login", { replace: true });
  };

  return (
    <AuthContext.Provider
      value={{
        token,
        user,
        isAuthenticated: Boolean(token),
        login,
        register,
        logout,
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
