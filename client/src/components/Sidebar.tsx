import { useLocation } from 'wouter';
import { LayoutDashboard, Zap, Eye, AlertTriangle, Database, BarChart3, Globe, Crosshair, Settings, ShieldAlert, Users, LogOut } from 'lucide-react';
import { Card } from '@/components/ui/card';
import { useAuth } from '@/contexts/AuthContext';
import { DEMO_MODE } from '@/demo/config';

const navItems = [
  { path: '/', label: 'Dashboard', icon: LayoutDashboard },
  { path: '/attack-lab', label: 'Attack Lab', icon: Zap },
  { path: '/monitoring', label: 'Monitoring', icon: Eye },
  { path: '/incidents', label: 'Incidents', icon: AlertTriangle },
  { path: '/response', label: 'Response Center', icon: ShieldAlert },
  { path: '/assets', label: 'Assets', icon: Database },
  { path: '/reports', label: 'Reports', icon: BarChart3 },
  { path: '/intelligence', label: 'Intelligence', icon: Globe },
  { path: '/detections', label: 'Detections', icon: Crosshair },
  { path: '/settings', label: 'Settings', icon: Settings },
];

export default function Sidebar() {
  const [location, navigate] = useLocation();
  const { user, signOut } = useAuth();
  const items = !DEMO_MODE && user?.role === 'admin' ? [...navItems, { path: '/users', label: 'User Management', icon: Users }] : navItems;

  return <aside className="w-64 shrink-0 bg-sidebar border-r border-sidebar-border glass flex flex-col min-h-screen">
    <div className="p-6 border-b border-sidebar-border">
      <div className="flex items-center gap-3">
        <div className="w-10 h-10 rounded-lg bg-gradient-to-br from-cyan-500 to-blue-500 flex items-center justify-center border border-accent/50"><span className="text-white font-mono font-bold text-sm">J</span></div>
        <div><p className="font-mono font-bold text-sm text-foreground">J.A.R.V.I.S.</p><p className="text-xs text-muted-foreground">Command Center</p></div>
      </div>
    </div>
    <nav className="flex-1 overflow-y-auto px-4 py-6 space-y-2">
      {items.map(item => {
        const Icon = item.icon;
        return <button key={item.path} onClick={() => navigate(item.path)} className={`w-full flex items-center gap-3 px-4 py-3 rounded-lg transition-all ${location === item.path ? 'bg-accent/20 text-accent border border-accent/50' : 'text-sidebar-foreground hover:bg-sidebar-accent/10 border border-transparent'}`}>
          <Icon className="w-5 h-5 flex-shrink-0" /><span className="text-sm font-medium">{item.label}</span>
        </button>;
      })}
    </nav>
    <div className="p-4 border-t border-sidebar-border space-y-3">
      <Card className="glass p-3 text-xs">
        <p className="text-muted-foreground mb-1">{DEMO_MODE ? 'Access mode' : 'Signed in as'}</p>
        <p className="font-mono truncate">{DEMO_MODE ? 'Public Demo' : user?.name}</p>
        <p className="text-[10px] text-muted-foreground uppercase mt-1">{DEMO_MODE ? 'SIMULATED DATA' : user?.role}</p>
      </Card>
      {!DEMO_MODE && <button onClick={async () => { await signOut(); navigate('/login'); }} className="w-full flex items-center gap-2 px-4 py-2 rounded-lg text-sidebar-foreground hover:bg-destructive/20 hover:text-destructive transition-all text-sm"><LogOut className="w-4 h-4" /><span>Logout</span></button>}
    </div>
  </aside>;
}
