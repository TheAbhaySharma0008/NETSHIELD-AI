import { useQuery } from '@tanstack/react-query';
import { Brain } from 'lucide-react';
import { mlApi } from '../api/ml';
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card';
import { Badge } from '../components/ui/badge';
import { LoadingSpinner } from '../components/common/LoadingSpinner';

export const MLStatus = () => {
  const { data, isLoading } = useQuery({ queryKey: ['ml-status'], queryFn: mlApi.getStatus });
  const d: any = data || {};
  const model = d.status?.model || {};
  return (
    <div className="p-6 space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold">ML Status</h1>
          <p className="text-sm text-muted-foreground">The Decision Tree flow classifier from the paper (Section 7), loaded from ai/models/decision_tree.</p>
        </div>
        <Brain className="h-8 w-8 text-muted-foreground" />
      </div>
      {isLoading ? <div className="flex justify-center p-8"><LoadingSpinner /></div> : (
        <div className="grid gap-4 md:grid-cols-2">
          <Card>
            <CardHeader><CardTitle>Service</CardTitle></CardHeader>
            <CardContent className="space-y-3 text-sm">
              <div className="flex justify-between"><span className="text-muted-foreground">Available</span>
                <Badge variant="outline" className={d.available ? 'bg-green-500/20 text-green-500 border-green-500/30' : 'bg-red-500/20 text-red-500 border-red-500/30'}>{d.available ? 'Yes' : 'No'}</Badge></div>
              <div className="flex justify-between"><span className="text-muted-foreground">Initialized</span><span>{String(d.status?.initialized ?? false)}</span></div>
              <div className="flex justify-between"><span className="text-muted-foreground">Flows classified this run</span><span>{d.status?.flow_count ?? 0}</span></div>
              {!d.available && <p className="text-muted-foreground">{d.message || d.reason || 'The model is not loaded.'}</p>}
            </CardContent>
          </Card>
          <Card>
            <CardHeader><CardTitle>Model</CardTitle></CardHeader>
            <CardContent className="space-y-3 text-sm">
              <div className="flex justify-between"><span className="text-muted-foreground">Name</span><span>{model.model_name ?? '—'}</span></div>
              <div className="flex justify-between"><span className="text-muted-foreground">Version</span><span>{model.model_version ?? '—'}</span></div>
              <div className="flex justify-between"><span className="text-muted-foreground">Feature schema</span><span>{model.feature_schema_version ?? '—'}</span></div>
              <div className="flex justify-between"><span className="text-muted-foreground">Features</span><span>{model.feature_count ?? '—'}</span></div>
              <div>
                <div className="text-muted-foreground mb-2">Classes</div>
                <div className="flex flex-wrap gap-2">{(model.class_labels || []).map((c: string) => <Badge key={c} variant="secondary">{c}</Badge>)}</div>
              </div>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
};
