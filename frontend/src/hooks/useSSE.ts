import { useEffect, useRef, useState, useCallback } from 'react';
import { useAuth } from '../features/auth/AuthProvider';
import { RealtimeEvent } from '../api/types';

type EventHandler = (event: RealtimeEvent) => void;

interface SSEOptions {
  onEvent?: (event: RealtimeEvent) => void;
  onConnected?: () => void;
  onDisconnected?: () => void;
  onError?: (error: Event) => void;
  reconnectDelay?: number;
  maxReconnectAttempts?: number;
}

export const useSSE = (options: SSEOptions = {}) => {
  const { getToken, isAuthenticated } = useAuth();
  const [isConnected, setIsConnected] = useState(false);
  const [lastEventId, setLastEventId] = useState<string | null>(null);
  const [reconnectCount, setReconnectCount] = useState(0);
  const eventSourceRef = useRef<EventSource | null>(null);
  const reconnectTimeoutRef = useRef<NodeJS.Timeout | null>(null);
  const mountedRef = useRef(true);
  const handlersRef = useRef<Map<string, EventHandler>>(new Map());

  const {
    onEvent,
    onConnected,
    onDisconnected,
    onError,
    reconnectDelay = 3000,
    maxReconnectAttempts = 10,
  } = options;

  const cleanup = useCallback(() => {
    if (reconnectTimeoutRef.current) {
      clearTimeout(reconnectTimeoutRef.current);
      reconnectTimeoutRef.current = null;
    }
    if (eventSourceRef.current) {
      eventSourceRef.current.close();
      eventSourceRef.current = null;
    }
    setIsConnected(false);
  }, []);

  const connect = useCallback(() => {
    cleanup();

    if (!isAuthenticated) {
      return;
    }

    const token = getToken();
    if (!token) {
      return;
    }

    const url = `${import.meta.env.VITE_API_BASE_URL || '/api/v1'}/realtime/events`;
    
    try {
      // Browsers' EventSource cannot send headers, so the token goes in the query string.
      const sep = url.includes('?') ? '&' : '?';
      const eventSource = new EventSource(`${url}${sep}token=${encodeURIComponent(token ?? '')}`, {
        withCredentials: true,
      });

      eventSourceRef.current = eventSource;

      eventSource.onopen = () => {
        if (!mountedRef.current) return;
        setIsConnected(true);
        setReconnectCount(0);
        onConnected?.();
      };

      eventSource.onerror = (error) => {
        if (!mountedRef.current) return;
        setIsConnected(false);
        onError?.(error);

        // Attempt reconnect
        if (reconnectCount < maxReconnectAttempts) {
          setReconnectCount((prev) => prev + 1);
          reconnectTimeoutRef.current = setTimeout(() => {
            if (mountedRef.current) {
              connect();
            }
          }, reconnectDelay);
        } else {
          cleanup();
        }
      };

      // Handle messages
      eventSource.onmessage = (event) => {
        if (!mountedRef.current) return;
        try {
          const data = JSON.parse(event.data);
          const realtimeEvent: RealtimeEvent = {
            event_type: event.type || 'MESSAGE',
            event_id: event.lastEventId || '',
            timestamp: new Date().toISOString(),
            data,
          };
          setLastEventId(event.lastEventId || null);
          onEvent?.(realtimeEvent);
        } catch (e) {
          // Silent parse error
        }
      };

      // Handle typed events
      const eventTypes = [
        'SECURITY_EVENT_CREATED',
        'INCIDENT_CREATED',
        'INCIDENT_UPDATED',
        'INCIDENT_STATUS_CHANGED',
        'RISK_ASSESSMENT_CREATED',
        'ALERT_CREATED',
        'ML_DETECTION',
        'SYSTEM_STATUS',
        'HEARTBEAT',
      ];

      eventTypes.forEach((type) => {
        eventSource.addEventListener(type, (event: MessageEvent) => {
          if (!mountedRef.current) return;
          try {
            const data = JSON.parse(event.data);
            const realtimeEvent: RealtimeEvent = {
              event_type: type,
              event_id: event.lastEventId || '',
              timestamp: new Date().toISOString(),
              data,
            };
            setLastEventId(event.lastEventId || null);
            onEvent?.(realtimeEvent);
          } catch (e) {
            // Silent parse error
          }
        });
      });

      return () => {
        cleanup();
      };
    } catch (error) {
      // Connection failed
      setIsConnected(false);
      onError?.(error as Event);
    }
  }, [getToken, isAuthenticated, cleanup, reconnectDelay, maxReconnectAttempts, onEvent, onConnected, onDisconnected, onError, reconnectCount]);

  // Register custom event handler
  const registerHandler = useCallback((eventType: string, handler: EventHandler) => {
    handlersRef.current.set(eventType, handler);
  }, []);

  // Unregister event handler
  const unregisterHandler = useCallback((eventType: string) => {
    handlersRef.current.delete(eventType);
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    if (isAuthenticated) {
      connect();
    }

    return () => {
      mountedRef.current = false;
      cleanup();
    };
  }, [isAuthenticated, connect, cleanup]);

  return {
    isConnected,
    lastEventId,
    reconnectCount,
    connect,
    disconnect: cleanup,
    registerHandler,
    unregisterHandler,
  };
};
