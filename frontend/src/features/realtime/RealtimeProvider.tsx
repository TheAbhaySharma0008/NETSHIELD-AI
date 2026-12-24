import React, { createContext, useContext, useState, useEffect, useCallback } from 'react';
import { useSSE } from '../../hooks/useSSE';
import { RealtimeEvent } from '../../api/types';

interface RealtimeContextType {
  isConnected: boolean;
  lastEvent: RealtimeEvent | null;
  recentEvents: RealtimeEvent[];
  reconnectCount: number;
  connect: () => void;
  disconnect: () => void;
}

const RealtimeContext = createContext<RealtimeContextType | null>(null);

export const RealtimeProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [recentEvents, setRecentEvents] = useState<RealtimeEvent[]>([]);
  const [lastEvent, setLastEvent] = useState<RealtimeEvent | null>(null);

  const handleEvent = useCallback((event: RealtimeEvent) => {
    setLastEvent(event);
    setRecentEvents((prev) => [event, ...prev.slice(0, 99)]); // Keep last 100
  }, []);

  const sse = useSSE({
    onEvent: handleEvent,
  });

  return (
    <RealtimeContext.Provider
      value={{
        isConnected: sse.isConnected,
        lastEvent,
        recentEvents,
        reconnectCount: sse.reconnectCount,
        connect: sse.connect,
        disconnect: sse.disconnect,
      }}
    >
      {children}
    </RealtimeContext.Provider>
  );
};

export const useRealtime = () => {
  const context = useContext(RealtimeContext);
  if (!context) {
    throw new Error('useRealtime must be used within RealtimeProvider');
  }
  return context;
};
