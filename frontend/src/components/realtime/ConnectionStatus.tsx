import React from 'react';
import { useRealtime } from '../../features/realtime/RealtimeProvider';
import { cn } from '../../lib/utils';
import { Wifi, WifiOff } from 'lucide-react';

export interface ConnectionStatusProps {
  className?: string;
  showText?: boolean;
}

export const ConnectionStatus: React.FC<ConnectionStatusProps> = ({
  className,
  showText = true,
}) => {
  const { isConnected, reconnectCount } = useRealtime();

  return (
    <div
      className={cn(
        'inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-mono',
        isConnected
          ? 'border-green-500/30 bg-green-500/10 text-green-400'
          : 'border-destructive/30 bg-destructive/10 text-destructive',
        className
      )}
    >
      {isConnected ? (
        <>
          <span className="relative flex h-2 w-2">
            <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-green-400 opacity-75"></span>
            <span className="relative inline-flex rounded-full h-2 w-2 bg-green-500"></span>
          </span>
          {showText && <span>LIVE STREAM</span>}
        </>
      ) : (
        <>
          <WifiOff className="h-3 w-3 text-destructive" />
          {showText && (
            <span>
              {reconnectCount > 0
                ? `RECONNECTING (${reconnectCount})...`
                : 'STREAM DISCONNECTED'}
            </span>
          )}
        </>
      )}
    </div>
  );
};
