import { useQuery } from '@tanstack/react-query';
import { useRealtime } from '../features/realtime/RealtimeProvider';
import { StatsCards } from '../components/dashboard/StatsCards';
import { ActivityChart } from '../components/dashboard/ActivityChart';
import { SeverityChart } from '../components/dashboard/SeverityChart';
import { RecentEvents } from '../components/dashboard/RecentEvents';
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card';
import { eventsApi } from '../api/events';
import { incidentsApi } from '../api/incidents';
import { detectorsApi } from '../api/detectors';
import { mlApi } from '../api/ml';
import { systemApi } from '../api/system';

export const Dashboard = () => {
  // Live status comes from the app-wide stream opened in AppShell.
  const { isConnected } = useRealtime();

  // Query: Events
  const { data: eventsData, isLoading: eventsLoading } = useQuery({
    queryKey: ['events', 'recent'],
    queryFn: () => eventsApi.list({ limit: 1000 }),
    refetchInterval: 30000,
  });

  // Query: Incidents
  const { data: incidentsData, isLoading: incidentsLoading } = useQuery({
    queryKey: ['incidents', 'active'],
    queryFn: () => incidentsApi.list({ limit: 100 }),
    refetchInterval: 30000,
  });

  // Query: Detectors
  const { data: detectorsData, isLoading: detectorsLoading } = useQuery({
    queryKey: ['detectors'],
    queryFn: () => detectorsApi.list(),
    refetchInterval: 60000,
  });

  // Query: ML Status
  const { data: mlData, isLoading: mlLoading } = useQuery({
    queryKey: ['ml', 'status'],
    queryFn: () => mlApi.getStatus(),
    refetchInterval: 60000,
  });

  // Query: System Health
  const { data: healthData } = useQuery({
    queryKey: ['system', 'health'],
    queryFn: () => systemApi.health(),
    refetchInterval: 30000,
  });

  const isLoading = eventsLoading || incidentsLoading || detectorsLoading || mlLoading;

  // Calculate stats
  const events = eventsData?.items || [];
  const incidents = incidentsData?.items || [];
  const activeIncidents = incidents.filter(i => i.status !== 'CLOSED' && i.status !== 'FALSE_POSITIVE');
  const criticalIncidents = incidents.filter(i => i.severity === 'CRITICAL' && i.status !== 'CLOSED');

  const detectors = detectorsData || [];
  const enabledDetectors = detectors.filter(d => d.enabled);

  // Activity counted from the stored events and incidents, in local time.
  // Normally: events and incidents per hour over the last 24 hours, so an
  // attack shows up as a spike. If nothing happened in the last 24 hours
  // (old demo data), it falls back to the 7 most recent days that have data.
  const toDate = (v?: string) => {
    if (!v) return null;
    const d = new Date(/[zZ]|[+-]\d\d:?\d\d$/.test(v) ? v : `${v}Z`);
    return isNaN(d.getTime()) ? null : d;
  };
  const now = new Date();
  const hourStart = new Date(now); hourStart.setMinutes(0, 0, 0);
  const firstHour = hourStart.getTime() - 23 * 3600 * 1000;
  const perHour = Array.from({ length: 24 }, (_, i) => {
    const t = new Date(firstHour + i * 3600 * 1000);
    return { date: `${String(t.getHours()).padStart(2, '0')}:00`, events: 0, incidents: 0 };
  });
  let recent = 0;
  const addHour = (d: Date | null, key: 'events' | 'incidents') => {
    if (!d) return;
    const i = Math.floor((d.getTime() - firstHour) / (3600 * 1000));
    if (i >= 0 && i < 24) { perHour[i][key] += 1; recent += 1; }
  };
  events.forEach((e: any) => addHour(toDate(e.event_timestamp || e.created_at), 'events'));
  incidents.forEach((i: any) => addHour(toDate(i.created_at), 'incidents'));

  const localDay = (d: Date) =>
    `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
  const perDay: Record<string, { events: number; incidents: number }> = {};
  events.forEach((e: any) => {
    const d = toDate(e.event_timestamp || e.created_at);
    if (d) (perDay[localDay(d)] ||= { events: 0, incidents: 0 }).events += 1;
  });
  incidents.forEach((i: any) => {
    const d = toDate(i.created_at);
    if (d) (perDay[localDay(d)] ||= { events: 0, incidents: 0 }).incidents += 1;
  });
  const dailyData = Object.keys(perDay).sort().slice(-7).map((k) => ({
    date: new Date(`${k}T00:00:00`).toLocaleDateString(undefined, { month: 'short', day: 'numeric' }),
    ...perDay[k],
  }));
  const activityData = recent > 0 ? perHour : dailyData;
  const activityTitle = recent > 0 ? 'Activity (last 24 hours, per hour)' : 'Activity (recent days)';

  // Severity distribution
  const severityCounts: Record<string, number> = {};
  events.forEach(e => {
    severityCounts[e.severity] = (severityCounts[e.severity] || 0) + 1;
  });
  const severityData = Object.entries(severityCounts).map(([severity, count]) => ({
    severity,
    count,
  }));

  return (
    <div className="p-6 space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-3xl font-bold">SOC Dashboard</h1>
        <div className="flex items-center gap-2 text-sm text-muted-foreground">
          <div className={`h-2 w-2 rounded-full ${isConnected ? 'bg-green-500' : 'bg-destructive'}`} />
          <span>{isConnected ? 'Live' : 'Offline'}</span>
          <span className="mx-2">|</span>
          <span>v{healthData?.version || '0.1.0'}</span>
        </div>
      </div>

      <StatsCards
        totalEvents={eventsData?.total || 0}
        activeIncidents={activeIncidents.length}
        criticalIncidents={criticalIncidents.length}
        detectorStatus={{
          total: detectors.length,
          enabled: enabledDetectors.length,
        }}
        mlStatus={{ available: !!mlData?.initialized }}
        realtimeConnected={isConnected}
        isLoading={isLoading}
      />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <ActivityChart data={activityData} title={activityTitle} isLoading={isLoading} />
        <SeverityChart data={severityData} isLoading={isLoading} />
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Recent Security Events</CardTitle>
        </CardHeader>
        <CardContent>
          <RecentEvents events={events} isLoading={isLoading} />
        </CardContent>
      </Card>
    </div>
  );
};
