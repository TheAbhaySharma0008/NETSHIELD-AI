import React from 'react';
import { useNavigate } from 'react-router-dom';
import { Breadcrumb } from './Breadcrumb';
import { useAuth } from '../../features/auth/AuthProvider';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '../ui/dropdown-menu';
import { Button } from '../ui/button';
import { Shield, User, LogOut, Menu, Settings } from 'lucide-react';
import { cn } from '../../lib/utils';

export interface HeaderProps {
  onToggleSidebar?: () => void;
  isRealtimeConnected?: boolean;
}

export const Header: React.FC<HeaderProps> = ({
  onToggleSidebar,
  isRealtimeConnected = false,
}) => {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  const handleLogout = async () => {
    try {
      await logout();
      navigate('/login');
    } catch (e) {
      console.error('Logout error:', e);
      navigate('/login');
    }
  };

  return (
    <header className="sticky top-0 z-30 flex h-14 w-full items-center justify-between border-b border-border bg-card/80 px-4 backdrop-blur-md">
      <div className="flex items-center gap-3">
        {onToggleSidebar && (
          <Button
            variant="ghost"
            size="icon"
            onClick={onToggleSidebar}
            className="md:hidden"
            aria-label="Toggle navigation menu"
          >
            <Menu className="h-5 w-5" />
          </Button>
        )}
        <Breadcrumb />
      </div>

      <div className="flex items-center gap-4">
        {/* Realtime Connection Pill */}
        <div
          className={cn(
            'flex items-center gap-2 rounded-full border px-2.5 py-1 text-xs font-mono transition-all',
            isRealtimeConnected
              ? 'border-green-500/30 bg-green-500/10 text-green-400'
              : 'border-destructive/30 bg-destructive/10 text-destructive'
          )}
        >
          <span
            className={cn(
              'h-2 w-2 rounded-full',
              isRealtimeConnected
                ? 'bg-green-500 glow-live'
                : 'bg-destructive glow-alert'
            )}
          />
          <span className="hidden sm:inline">
            {isRealtimeConnected ? 'SSE CONNECTED' : 'SSE OFFLINE'}
          </span>
        </div>

        {/* User Profile Menu */}
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button
              variant="ghost"
              size="sm"
              className="flex items-center gap-2 border border-border/50 px-2 py-1 h-8 rounded-lg hover:bg-secondary"
            >
              <div className="flex h-5 w-5 items-center justify-center rounded-full bg-primary/20 text-primary text-xs font-bold">
                {user?.username?.charAt(0).toUpperCase() || 'A'}
              </div>
              <span className="text-xs font-medium max-w-[100px] truncate hidden md:inline">
                {user?.username || 'Analyst'}
              </span>
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-56">
            <DropdownMenuLabel>
              <div className="flex flex-col space-y-1">
                <p className="text-sm font-semibold leading-none">{user?.username}</p>
                <p className="text-xs text-muted-foreground leading-none">{user?.email || 'analyst@netshield.local'}</p>
                <span className="inline-block mt-1 w-fit text-[10px] font-mono px-1.5 py-0.5 rounded bg-primary/10 text-primary border border-primary/20">
                  ROLE: {user?.role || 'ANALYST'}
                </span>
              </div>
            </DropdownMenuLabel>
            <DropdownMenuSeparator />
            <DropdownMenuItem onClick={() => navigate('/settings')}>
              <Settings className="h-4 w-4 mr-2" />
              <span>Platform Settings</span>
            </DropdownMenuItem>
            <DropdownMenuItem onClick={() => navigate('/system')}>
              <Shield className="h-4 w-4 mr-2" />
              <span>System Health</span>
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem onClick={handleLogout} className="text-destructive focus:text-destructive">
              <LogOut className="h-4 w-4 mr-2" />
              <span>Sign Out</span>
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>
    </header>
  );
};
