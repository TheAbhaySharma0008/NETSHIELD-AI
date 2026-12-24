import { useQuery } from '@tanstack/react-query';
import { Activity } from 'lucide-react';
import { systemApi } from '../api/system';
import { agentsApi } from '../api/agents';
import { mlApi } from '../api/ml';
import { recommendationsApi } from '../api/recommendations';
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card';
import { Badge } from '../components/ui/badge';

const ok = 'bg-green-500/20 text-green-500 border-green-500/30';
const bad = 'bg-red-500/20 text-red-500 border-red-500/30';

const Stat = ({ label, value }: { label: string; value: any }) => (
  <div className="flex justify-between text-sm py-1"><span className="text-muted-foreground">{label}</span><span>{value ?? '—'}</span></div>
);

export const SystemStatus = () => {
  const health = useQuery({ queryKey: ['health'], queryFn: systemApi.health, refetchInterval: 10000 });
  const rt = useQuery({ queryKey: ['realtime'], queryFn: systemApi.realtimeStatus, refetchInterval: 10000 });
  const agents = useQuery({ queryKey: ['agents-status'], queryFn: agentsApi.getStatus });
  const ml = useQuery({ queryKey: ['ml-status'], queryFn: mlApi.getStatus });
  const recs = useQuery({ queryKey: ['rec-stats'], queryFn: recommendationsApi.statistics });
  const a: any = agents.data || {};
  const healthy = health.data?.status === 'ok';
  return (
    <div className="p-6 space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold">System Health</h1>
          <p className="text-sm text-muted-foreground">Live status of each backend service. Refreshes every 10 seconds.</p>
        </div>
        <Activity className="h-8 w-8 text-muted-foreground" />
      </div>
      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0"><CardTitle className="text-lg">API</CardTitle>
            <Badge variant="outline" className={healthy ? ok : bad}>{healthy ? 'Healthy' : 'Down'}</Badge></CardHeader>
          <CardContent><Stat label="Service" value={health.data?.service} /><Stat label="Version" value={health.data?.version} /></CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0"><CardTitle className="text-lg">Real-time stream</CardTitle>
            <Badge variant="outline" className={rt.data?.is_running ? ok : bad}>{rt.data?.is_running ? 'Running' : 'Stopped'}</Badge></CardHeader>
          <CardContent>
            <Stat label="WebSocket clients" value={rt.data?.current_connections} />
            <Stat label="Events published" value={rt.data?.events_published} />
            <Stat label="Events delivered" value={rt.data?.events_delivered} />
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0"><CardTitle className="text-lg">AI agents</CardTitle>
            <Badge variant="outline" className={a.enabled ? ok : bad}>{a.enabled ? 'Enabled' : 'Disabled'}</Badge></CardHeader>
          <CardContent>
            <Stat label="Provider" value={a.provider} />
            <Stat label="Tools available" value={a.tools_available} />
            <Stat label="Max concurrent runs" value={a.max_concurrent} />
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0"><CardTitle className="text-lg">ML model</CardTitle>
            <Badge variant="outline" className={(ml.data as any)?.available ? ok : bad}>{(ml.data as any)?.available ? 'Loaded' : 'Not loaded'}</Badge></CardHeader>
          <CardContent>
            <Stat label="Model" value={(ml.data as any)?.status?.model?.model_name} />
            <Stat label="Features" value={(ml.data as any)?.status?.model?.feature_count} />
          </CardContent>
        </Card>
        <Card>
          <CardHeader><CardTitle className="text-lg">Recommendations</CardTitle></CardHeader>
          <CardContent>
            <Stat label="Total" value={recs.data?.total} />
            <Stat label="Pending approval" value={recs.data?.pending} />
            <Stat label="Approved" value={recs.data?.approved} />
            <Stat label="Rejected" value={recs.data?.rejected} />
          </CardContent>
        </Card>
      </div>
    </div>
  );
};
