import { useQuery } from '@tanstack/react-query';
import { Radar } from 'lucide-react';
import { detectorsApi } from '../api/detectors';
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card';
import { Badge } from '../components/ui/badge';
import { LoadingSpinner } from '../components/common/LoadingSpinner';

export const Detectors = () => {
  const { data, isLoading } = useQuery({ queryKey: ['detectors'], queryFn: detectorsApi.list });
  const items: any[] = (data as any) || [];
  return (
    <div className="p-6 space-y-6">
      <div>
        <h1 className="text-3xl font-bold">Detectors</h1>
        <p className="text-sm text-muted-foreground">Rule-based detectors that turn network flows into security events.</p>
      </div>
      {isLoading ? <div className="flex justify-center p-8"><LoadingSpinner /></div> : (
        <div className="grid gap-4 md:grid-cols-2">
          {items.map((d) => (
            <Card key={d.name}>
              <CardHeader className="flex flex-row items-center justify-between space-y-0">
                <CardTitle className="flex items-center gap-2 text-lg"><Radar className="h-5 w-5" />{d.name}</CardTitle>
                <Badge variant="outline" className={d.enabled ? 'bg-green-500/20 text-green-500 border-green-500/30' : ''}>
                  {d.enabled ? 'Enabled' : 'Disabled'}
                </Badge>
              </CardHeader>
              <CardContent className="space-y-2 text-sm">
                <p className="text-muted-foreground">{d.description}</p>
                <div className="grid grid-cols-2 gap-2 pt-2">
                  <div><span className="text-muted-foreground">Version:</span> {d.version}</div>
                  <div><span className="text-muted-foreground">Type:</span> {d.type}</div>
                  {d.time_window_seconds != null && <div><span className="text-muted-foreground">Window:</span> {d.time_window_seconds}s</div>}
                  {d.port_threshold != null && <div><span className="text-muted-foreground">Port threshold:</span> {d.port_threshold}</div>}
                  {d.failure_threshold != null && <div><span className="text-muted-foreground">Failure threshold:</span> {d.failure_threshold}</div>}
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
};
