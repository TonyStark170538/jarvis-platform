import { createContext, useContext, useEffect, useState, type ReactNode } from 'react';
import { DEMO_MODE } from '@/demo/config';

const API = (import.meta.env.VITE_API_URL ?? '').replace(/\/$/, '');
export interface AuthUser { id: string; email: string; name: string; role: string; }
interface AuthContextValue { user: AuthUser | null; loading: boolean; signIn: (email: string, password: string) => Promise<void>; signUp: (name: string, email: string, password: string) => Promise<void>; signOut: () => Promise<void>; }
const AuthContext = createContext<AuthContextValue | null>(null);
const demoUser: AuthUser = { id: 'public-demo', email: 'demo@jarvis.local', name: 'Public Demo', role: 'demo' };

async function call(path: string, body?: unknown) {
  const response = await fetch(`${API}/api/auth${path}`, { method: body ? 'POST' : 'GET', credentials: 'include', headers: body ? { 'Content-Type': 'application/json' } : undefined, body: body ? JSON.stringify(body) : undefined });
  const payload = await response.json().catch(() => null);
  if (!response.ok) throw new Error(payload?.error ?? 'Authentication request failed');
  return payload?.data;
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(DEMO_MODE ? demoUser : null);
  const [loading, setLoading] = useState(!DEMO_MODE);
  useEffect(() => {
    if (DEMO_MODE) { setUser(demoUser); setLoading(false); return; }
    call('/me').then(setUser).catch(() => setUser(null)).finally(() => setLoading(false));
  }, []);
  const signIn = async (email: string, password: string) => {
    if (DEMO_MODE) return;
    setUser(await call('/signin', { email, password }));
  };
  const signUp = async (name: string, email: string, password: string) => {
    if (DEMO_MODE) return;
    setUser(await call('/signup', { name, email, password }));
  };
  const signOut = async () => {
    if (DEMO_MODE) return;
    await call('/logout', {});
    setUser(null);
  };
  return <AuthContext.Provider value={{ user, loading, signIn, signUp, signOut }}>{children}</AuthContext.Provider>;
}
export function useAuth() { const value = useContext(AuthContext); if (!value) throw new Error('useAuth must be used inside AuthProvider'); return value; }
