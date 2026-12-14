import { useEffect, type ReactNode } from 'react';
import { Toaster } from '@/components/ui/sonner';
import { TooltipProvider } from '@/components/ui/tooltip';
import NotFound from '@/pages/NotFound';
import { Route, Switch, Redirect } from 'wouter';
import ErrorBoundary from './components/ErrorBoundary';
import { ThemeProvider } from './contexts/ThemeContext';
import { AuthProvider, useAuth } from './contexts/AuthContext';
import { DEMO_MODE } from './demo/config';
import Dashboard from './pages/Dashboard';
import AttackLab from './pages/AttackLab';
import Monitoring from './pages/Monitoring';
import Incidents from './pages/Incidents';
import Assets from './pages/Assets';
import Reports from './pages/Reports';
import Intelligence from './pages/Intelligence';
import IocInvestigation from './pages/IocInvestigation';
import DetectionCenter from './pages/DetectionCenter';
import ResponseCenter from './pages/ResponseCenter';
import Settings from './pages/Settings';
import UserManagement from './pages/UserManagement';
import Login from './pages/Login';
import { securityStore } from './security/securityStore';

function Router() {
  return <Switch>
    <Route path="/login">{DEMO_MODE ? <Redirect to="/" /> : <Login />}</Route>
    <Route path="/"><Protected><Dashboard /></Protected></Route>
    <Route path="/attack-lab"><Protected><AttackLab /></Protected></Route>
    <Route path="/monitoring"><Protected><Monitoring /></Protected></Route>
    <Route path="/incidents"><Protected><Incidents /></Protected></Route>
    <Route path="/response"><Protected><ResponseCenter /></Protected></Route>
    <Route path="/assets"><Protected><Assets /></Protected></Route>
    <Route path="/reports"><Protected><Reports /></Protected></Route>
    <Route path="/intelligence/ioc/:id"><Protected><IocInvestigation /></Protected></Route>
    <Route path="/intelligence"><Protected><Intelligence /></Protected></Route>
    <Route path="/detections"><Protected><DetectionCenter /></Protected></Route>
    <Route path="/settings"><Protected><Settings /></Protected></Route>
    <Route path="/users"><Protected><UserManagement /></Protected></Route>
    <Route path="/404" component={NotFound} />
    <Route component={NotFound} />
  </Switch>;
}

function Protected({ children }: { children: ReactNode }) {
  const { user, loading } = useAuth();
  if (loading) return <div className="min-h-screen bg-background flex items-center justify-center font-mono text-accent">INITIALIZING J.A.R.V.I.S...</div>;
  return user ? children : <Redirect to="/login" />;
}

function App() {
  useEffect(() => {
    securityStore.startBackendPolling();
    return () => securityStore.stopBackendPolling();
  }, []);
  return <ErrorBoundary><ThemeProvider defaultTheme="dark" switchable><TooltipProvider><Toaster /><Router /></TooltipProvider></ThemeProvider></ErrorBoundary>;
}

export default function AppWithAuth() {
  return <AuthProvider><App /></AuthProvider>;
}
