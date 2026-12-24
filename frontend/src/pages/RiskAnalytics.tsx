import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { apiClient } from '../api/client';
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card';
import { Badge } from '../components/ui/badge';
import { Progress } from '../components/ui/progress';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../components/ui/table';
import { LoadingSpinner } from '../components/common/LoadingSpinner';
import { fmtDate, severityClass, shortId } from '../lib/badges';

interface RiskSummary {
  assessed_incidents: number;
  average_score: number;
  max_score: number;
  levels: Record<string, number>;
  factors: { reason_code: string; average_contribution: number }[];
  recent: { incident_id: string; risk_score: number; risk_level: string; confidence: number; calculated_at: string }[];
}

const label = (code: string) => code.toLowerCase().replace(/_/g, ' ').replace(/^\w/, (c) => c.toUpperCase());

export const RiskAnalytics = () => {
  const { data, isLoading } = useQuery({
    queryKey: ['risk-summary'],
    queryFn: async () => (await apiClient.get<RiskSummary>('/risk-summary', { params: { limit: 50 } })).data,
  });
  if (isLoading || !data) return <div className="p-8 flex justify-center"><LoadingSpinner /></div>;

  return (
    <div className="p-6 space-y-6">
      <div>
        <h1 className="text-3xl font-bold">Risk Analytics</h1>
        <p className="text-sm text-muted-foreground">
          Latest stored risk score (0–100) for each of {data.assessed_incidents} assessed incidents.
        </p>
      </div>
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <Card>
          <CardHeader><CardTitle>Average risk</CardTitle></CardHeader>
          <CardContent>
            <div className="text-4xl font-bold">{data.average_score.toFixed(1)}</div>
            <div className="text-sm text-muted-foreground">Highest: {data.max_score.toFixed(1)}</div>
            <Progress value={data.average_score} className="mt-2" />
          </CardContent>
        </Card>
        <Card>
          <CardHeader><CardTitle>Risk levels</CardTitle></CardHeader>
          <CardContent className="space-y-2">
            {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((l) => (
              <div key={l} className="flex justify-between text-sm">
                <Badge variant="outline" className={severityClass(l)}>{l}</Badge>
                <span>{data.levels[l] ?? 0}</span>
              </div>
            ))}
          </CardContent>
        </Card>
        <Card>
          <CardHeader><CardTitle>Average factor contribution</CardTitle></CardHeader>
          <CardContent className="space-y-2">
            {data.factors.length === 0 && <p className="text-sm text-muted-foreground">No factors recorded.</p>}
            {data.factors.slice(0, 6).map((f) => (
              <div key={f.reason_code} className="flex justify-between text-sm">
                <span>{label(f.reason_code)}</span>
                <span className="text-muted-foreground">{f.average_contribution.toFixed(1)} pts</span>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>
      <Card>
        <CardHeader><CardTitle>Most recent assessments</CardTitle></CardHeader>
        <CardContent className="p-0">
          <Table>
            <TableHeader><TableRow>
              <TableHead>Incident</TableHead><TableHead>Score</TableHead><TableHead>Level</TableHead>
              <TableHead>Confidence</TableHead><TableHead>Calculated</TableHead>
            </TableRow></TableHeader>
            <TableBody>
              {data.recent.map((r) => (
                <TableRow key={r.incident_id}>
                  <TableCell><Link className="font-mono text-sm text-primary hover:underline" to={`/incidents/${r.incident_id}`}>{shortId(r.incident_id)}</Link></TableCell>
                  <TableCell className="font-semibold">{r.risk_score.toFixed(1)}</TableCell>
                  <TableCell><Badge variant="outline" className={severityClass(r.risk_level)}>{r.risk_level}</Badge></TableCell>
                  <TableCell>{r.confidence != null ? `${(Number(r.confidence) * 100).toFixed(0)}%` : '—'}</TableCell>
                  <TableCell className="text-sm text-muted-foreground">{fmtDate(r.calculated_at)}</TableCell>
                </TableRow>
              ))}
              {data.recent.length === 0 && <TableRow><TableCell colSpan={5} className="text-center text-muted-foreground py-8">No risk assessments yet.</TableCell></TableRow>}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
};
