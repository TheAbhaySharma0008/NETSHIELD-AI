import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Network } from 'lucide-react';
import { correlationsApi } from '../api/correlations';
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../components/ui/table';
import { LoadingSpinner } from '../components/common/LoadingSpinner';
import { fmtDate, shortId, statusClass } from '../lib/badges';

export const Correlations = () => {
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<string | null>(null);
  const limit = 25;

  const { data, isLoading } = useQuery({
    queryKey: ['correlations', offset],
    queryFn: () => correlationsApi.list({ limit, offset } as any),
  });
  const { data: relationships, isLoading: relLoading } = useQuery({
    queryKey: ['correlation-relationships', selected],
    queryFn: () => correlationsApi.getRelationships(selected as string),
    enabled: !!selected,
  });

  const items: any[] = (data as any)?.items || [];
  const total: number = (data as any)?.total ?? items.length;
  const rels: any[] = Array.isArray(relationships) ? relationships : (relationships as any)?.items || [];

  return (
    <div className="p-6 space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold">Correlation Center</h1>
          <p className="text-sm text-muted-foreground">
            Groups of related events, matched by IP address and closeness in time. Groups with 3 or more events become incidents.
          </p>
        </div>
        <Network className="h-8 w-8 text-muted-foreground" />
      </div>

      <Card>
        <CardHeader className="flex flex-row items-center justify-between">
          <CardTitle>Correlation groups ({total})</CardTitle>
          <div className="space-x-2">
            <Button size="sm" variant="outline" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - limit))}>Previous</Button>
            <Button size="sm" variant="outline" disabled={offset + limit >= total} onClick={() => setOffset(offset + limit)}>Next</Button>
          </div>
        </CardHeader>
        <CardContent className="p-0">
          {isLoading ? (
            <div className="p-8 flex justify-center"><LoadingSpinner /></div>
          ) : (
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Group</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Source IP</TableHead>
                    <TableHead>Destination IP</TableHead>
                    <TableHead>Score</TableHead>
                    <TableHead>Correlation types</TableHead>
                    <TableHead>Updated</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {items.map((g) => (
                    <TableRow
                      key={g.id}
                      className={`cursor-pointer ${selected === g.id ? 'bg-muted/60' : ''}`}
                      onClick={() => setSelected(selected === g.id ? null : g.id)}
                    >
                      <TableCell className="font-mono text-sm">{shortId(g.id)}</TableCell>
                      <TableCell><Badge variant="outline" className={statusClass(g.status)}>{g.status}</Badge></TableCell>
                      <TableCell className="font-mono text-sm">{g.primary_source_ip || '—'}</TableCell>
                      <TableCell className="font-mono text-sm">{g.primary_destination_ip || '—'}</TableCell>
                      <TableCell>{typeof g.correlation_score === 'number' ? g.correlation_score.toFixed(2) : '—'}</TableCell>
                      <TableCell className="text-xs">{(g.correlation_types || []).join(', ')}</TableCell>
                      <TableCell className="text-sm text-muted-foreground">{fmtDate(g.updated_at)}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>

      {selected && (
        <Card>
          <CardHeader>
            <CardTitle>Relationships in group {shortId(selected)}</CardTitle>
          </CardHeader>
          <CardContent className="p-0">
            {relLoading ? (
              <div className="p-8 flex justify-center"><LoadingSpinner /></div>
            ) : rels.length === 0 ? (
              <div className="p-6 text-muted-foreground text-sm">No relationships stored for this group.</div>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Type</TableHead>
                    <TableHead>From event</TableHead>
                    <TableHead>To event</TableHead>
                    <TableHead>Score</TableHead>
                    <TableHead>Reason</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {rels.map((r, i) => (
                    <TableRow key={r.id || i}>
                      <TableCell className="text-sm">{r.relationship_type || r.correlation_type || r.type}</TableCell>
                      <TableCell className="font-mono text-sm">{shortId(r.source_event_id)}</TableCell>
                      <TableCell className="font-mono text-sm">{shortId(r.target_event_id)}</TableCell>
                      <TableCell>{typeof r.score === 'number' ? r.score.toFixed(2) : (r.correlation_score ?? '—')}</TableCell>
                      <TableCell className="text-xs text-muted-foreground">{r.reason || (r.reason_codes || []).join(', ')}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>
      )}
    </div>
  );
};
