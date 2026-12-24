import React, { useState } from 'react';
import { Outlet } from 'react-router-dom';
import { Sidebar } from './Sidebar';
import { Header } from './Header';
import { ErrorBoundary } from '../common/ErrorBoundary';
import { RealtimeProvider, useRealtime } from '../../features/realtime/RealtimeProvider';

// One shared live-event stream for the whole app (pages used to open their own).
export const AppShell: React.FC = () => (
  <RealtimeProvider>
    <AppShellInner />
  </RealtimeProvider>
);

const AppShellInner: React.FC = () => {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const { isConnected } = useRealtime();

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-background text-foreground">
      {/* Desktop Sidebar */}
      <div className="hidden md:flex md:shrink-0">
        <Sidebar />
      </div>

      {/* Mobile Sidebar Overlay */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/60 backdrop-blur-sm md:hidden"
          onClick={() => setSidebarOpen(false)}
        >
          <div
            className="fixed inset-y-0 left-0 z-50 w-64 bg-card shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <Sidebar onNavigate={() => setSidebarOpen(false)} />
          </div>
        </div>
      )}

      {/* Main Content Viewport */}
      <div className="flex flex-1 flex-col overflow-hidden">
        <Header
          onToggleSidebar={() => setSidebarOpen(!sidebarOpen)}
          isRealtimeConnected={isConnected}
        />

        <main className="flex-1 overflow-y-auto overflow-x-hidden bg-background/50">
          <ErrorBoundary>
            <Outlet />
          </ErrorBoundary>
        </main>
      </div>
    </div>
  );
};
