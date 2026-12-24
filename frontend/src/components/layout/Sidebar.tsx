import React from 'react';
import { NavLink } from 'react-router-dom';
import {
  CheckSquare,
  Crosshair,
  LayoutDashboard,
  ShieldAlert,
  AlertTriangle,
  Network,
  Activity,
  Bot,
  Radar,
  Cpu,
  FileText,
  Users,
  Server,
  Settings,
  ShieldCheck,
} from 'lucide-react';
import { useAuth } from '../../features/auth/AuthProvider';
import { cn } from '../../lib/utils';

export interface SidebarProps {
  className?: string;
  onNavigate?: () => void;
}

interface NavItem {
  title: string;
  href: string;
  icon: React.ComponentType<{ className?: string }>;
  adminOnly?: boolean;
}

export const Sidebar: React.FC<SidebarProps> = ({ className, onNavigate }) => {
  const { user } = useAuth();
  const isAdmin = user?.role === 'ADMINISTRATOR';

  const navItems: NavItem[] = [
    { title: 'Dashboard', href: '/dashboard', icon: LayoutDashboard },
    { title: 'Events', href: '/events', icon: ShieldAlert },
    { title: 'Incidents', href: '/incidents', icon: AlertTriangle },
    { title: 'Correlation Center', href: '/correlations', icon: Network },
    { title: 'Risk Analytics', href: '/risk', icon: Activity },
    { title: 'AI Copilot', href: '/agents', icon: Bot },
    { title: 'Approvals', href: '/approvals', icon: CheckSquare },
    { title: 'Attack Simulator', href: '/simulate', icon: Crosshair, adminOnly: true },
    { title: 'Detectors', href: '/detectors', icon: Radar },
    { title: 'ML Status', href: '/ml', icon: Cpu },
    { title: 'Audit Log', href: '/audit', icon: FileText, adminOnly: true },
    { title: 'User Management', href: '/users', icon: Users, adminOnly: true },
    { title: 'System Health', href: '/system', icon: Server },
    { title: 'Settings', href: '/settings', icon: Settings },
  ];

  return (
    <aside
      className={cn(
        'flex h-full w-64 flex-col border-r border-border bg-card/95 backdrop-blur px-3 py-4',
        className
      )}
    >
      {/* Brand */}
      <div className="flex items-center gap-3 px-3 py-2 mb-4 border-b border-border/50 pb-4">
        <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-primary/10 border border-primary/30 text-primary shadow-[0_0_15px_rgba(59,130,246,0.3)]">
          <ShieldCheck className="h-6 w-6" />
        </div>
        <div>
          <div className="font-bold tracking-wider text-sm text-foreground flex items-center gap-1.5">
            NETSHIELD <span className="text-[10px] text-primary px-1 py-0.2 rounded bg-primary/10 border border-primary/20">AI</span>
          </div>
          <p className="text-[10px] text-muted-foreground tracking-widest uppercase">
            SOC PLATFORM
          </p>
        </div>
      </div>

      {/* Navigation */}
      <nav className="flex-1 space-y-1 overflow-y-auto pr-1">
        <div className="px-3 py-1.5 text-[10px] font-semibold text-muted-foreground uppercase tracking-wider">
          Core Operations
        </div>
        {navItems
          .filter((item) => !item.adminOnly || isAdmin)
          .map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.href}
                to={item.href}
                onClick={onNavigate}
                className={({ isActive }) =>
                  cn(
                    'flex items-center gap-3 rounded-lg px-3 py-2 text-xs font-medium transition-all duration-150',
                    isActive
                      ? 'bg-primary text-primary-foreground shadow-sm'
                      : 'text-muted-foreground hover:bg-secondary hover:text-foreground'
                  )
                }
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span className="truncate">{item.title}</span>
              </NavLink>
            );
          })}
      </nav>

      {/* Footer Info */}
      <div className="mt-auto border-t border-border/50 pt-3 px-3">
        <div className="flex items-center justify-between text-[11px] text-muted-foreground">
          <span>Engine v0.1.0</span>
          <span className="inline-block h-1.5 w-1.5 rounded-full bg-green-500" />
        </div>
        <div className="mt-1 text-[10px] text-muted-foreground/70 truncate">
          User: {user?.username || 'Analyst'} ({user?.role || 'ANALYST'})
        </div>
      </div>
    </aside>
  );
};
