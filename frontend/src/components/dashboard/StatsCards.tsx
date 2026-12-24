import { Card, CardContent, CardHeader, CardTitle } from '../ui/card';
import { AlertTriangle, Shield, Activity, Server } from 'lucide-react';

interface StatsCardsProps {
  totalEvents: number;
  activeIncidents: number;
  criticalIncidents: number;
  detectorStatus: { total: number; enabled: number };
  mlStatus: { available: boolean };
  realtimeConnected: boolean;
  isLoading?: boolean;
}

export const StatsCards = ({
  totalEvents,
  activeIncidents,
  criticalIncidents,
  detectorStatus,
  mlStatus,
  realtimeConnected,
  isLoading = false,
}: StatsCardsProps) => {
  const stats = [
    {
      title: 'Total Events',
      value: totalEvents.toLocaleString(),
      icon: Activity,
      color: 'text-primary',
    },
    {
      title: 'Active Incidents',
      value: activeIncidents,
      icon: AlertTriangle,
      color: 'text-yellow-500',
    },
    {
      title: 'Critical Incidents',
      value: criticalIncidents,
      icon: AlertTriangle,
      color: 'text-destructive',
    },
    {
      title: 'Detectors',
      value: `${detectorStatus.enabled}/${detectorStatus.total}`,
      icon: Shield,
      color: 'text-green-500',
    },
  ];

  return (
    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
      {stats.map((stat, index) => (
        <Card key={index} className="bg-card/50">
          <CardHeader className="flex flex-row items-center justify-between pb-2 space-y-0">
            <CardTitle className="text-sm font-medium text-muted-foreground">
              {stat.title}
            </CardTitle>
            <stat.icon className={`h-4 w-4 ${stat.color}`} />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">
              {isLoading ? (
                <div className="h-8 w-20 bg-muted animate-pulse rounded" />
              ) : (
                stat.value
              )}
            </div>
            {stat.title === 'Detectors' && (
              <div className="text-xs text-muted-foreground mt-1">
                {detectorStatus.enabled} enabled · {detectorStatus.total - detectorStatus.enabled} disabled
              </div>
            )}
          </CardContent>
        </Card>
      ))}
      <Card className="bg-card/50">
        <CardHeader className="flex flex-row items-center justify-between pb-2 space-y-0">
          <CardTitle className="text-sm font-medium text-muted-foreground">
            Realtime
          </CardTitle>
          <Activity className="h-4 w-4 text-primary" />
        </CardHeader>
        <CardContent>
          <div className="flex items-center gap-2">
            <div className={`h-2 w-2 rounded-full ${realtimeConnected ? 'bg-green-500' : 'bg-destructive'}`} />
            <span className="text-sm font-medium">
              {realtimeConnected ? 'Connected' : 'Disconnected'}
            </span>
          </div>
          {mlStatus.available && (
            <div className="text-xs text-muted-foreground mt-1">ML: Available</div>
          )}
        </CardContent>
      </Card>
    </div>
  );
};
