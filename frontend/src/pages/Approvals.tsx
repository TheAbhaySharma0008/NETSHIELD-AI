import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { toast } from 'sonner';
import { CheckCircle2, ShieldCheck, XCircle } from 'lucide-react';
import { recommendationsApi, ResponseRecommendation } from '../api/recommendations';
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { Input } from '../components/ui/input';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../components/ui/table';
import { LoadingSpinner } from '../components/common/LoadingSpinner';
import { fmtDate, severityClass, shortId } from '../lib/badges';

const errorText = (e: any) => e?.response?.data?.detail || e?.response?.data?.message || e?.message || 'Request failed';

export const Approvals = () => {
  const queryClient = useQueryClient();
  const [notes, setNotes] = useState<Record<string, string>>({});

  const { data: stats } = useQuery({ queryKey: ['recommendation-stats'], queryFn: recommendationsApi.statistics });
  const { data, isLoading } = useQuery({ queryKey: ['recommendations-pending'], queryFn: () => recommendationsApi.pending(100) });

  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: ['recommendations-pending'] });
    queryClient.invalidateQueries({ queryKey: ['recommendation-stats'] });
  };

  const decide = useMutation({
    mutationFn: ({ rec, approve }: { rec: ResponseRecommendation; approve: boolean }) =>
      approve ? recommendationsApi.approve(rec.id, notes[rec.id]) : recommendationsApi.reject(rec.id, notes[rec.id]),
    onSuccess: (_d, { rec, approve }) => {
      toast.success(`${approve ? 'Approved' : 'Rejected'}: ${rec.action} (${shortId(rec.id)})`);
      refresh();
    },
    onError: (e) => toast.error(errorText(e)),
  });

  const items = data?.items || [];

  return (
    <div className="p-6 space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold">Approvals</h1>
          <p className="text-sm text-muted-foreground">
            Response recommendations wait here for a human decision. Approving only records the decision; nothing is executed automatically.
          </p>
        </div>
        <ShieldCheck className="h-8 w-8 text-muted-foreground" />
      </div>

      <div className="grid gap-4 md:grid-cols-4">
        {[
          ['Total', stats?.total],
          ['Pending', stats?.pending],
          ['Approved', stats?.approved],
          ['Rejected', stats?.rejected],
        ].map(([label, value]) => (
          <Card key={label as string}>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium text-muted-foreground">{label}</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="text-2xl font-bold">{value ?? '—'}</div>
            </CardContent>
          </Card>
        ))}
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Pending recommendations ({items.length})</CardTitle>
        </CardHeader>
        <CardContent className="p-0">
          {isLoading ? (
            <div className="p-8 flex justify-center"><LoadingSpinner /></div>
          ) : items.length === 0 ? (
            <div className="p-8 text-center text-muted-foreground">Nothing is waiting for approval.</div>
          ) : (
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Action</TableHead>
                    <TableHead>Severity</TableHead>
                    <TableHead>Reason</TableHead>
                    <TableHead>Incident</TableHead>
                    <TableHead>Created</TableHead>
                    <TableHead className="min-w-[180px]">Notes</TableHead>
                    <TableHead className="text-right">Decision</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {items.map((rec) => (
                    <TableRow key={rec.id}>
                      <TableCell className="font-mono text-sm">{rec.action}</TableCell>
                      <TableCell>
                        <Badge variant="outline" className={severityClass(rec.severity)}>{rec.severity}</Badge>
                      </TableCell>
                      <TableCell className="max-w-[280px] text-sm">{rec.reason}</TableCell>
                      <TableCell>
                        {rec.incident_id ? (
                          <Link className="font-mono text-sm text-primary hover:underline" to={`/incidents/${rec.incident_id}`}>
                            {shortId(rec.incident_id)}
                          </Link>
                        ) : '—'}
                      </TableCell>
                      <TableCell className="text-sm text-muted-foreground">{fmtDate(rec.created_at)}</TableCell>
                      <TableCell>
                        <Input
                          placeholder="Optional note"
                          value={notes[rec.id] || ''}
                          onChange={(e) => setNotes({ ...notes, [rec.id]: e.target.value })}
                        />
                      </TableCell>
                      <TableCell className="text-right whitespace-nowrap space-x-2">
                        <Button size="sm" disabled={decide.isPending} onClick={() => decide.mutate({ rec, approve: true })}>
                          <CheckCircle2 className="h-4 w-4 mr-1" /> Approve
                        </Button>
                        <Button size="sm" variant="outline" disabled={decide.isPending} onClick={() => decide.mutate({ rec, approve: false })}>
                          <XCircle className="h-4 w-4 mr-1" /> Reject
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
};
