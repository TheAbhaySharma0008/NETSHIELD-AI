import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { auditApi } from '../api/audit';
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { Input } from '../components/ui/input';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../components/ui/table';
import { LoadingSpinner } from '../components/common/LoadingSpinner';
import { fmtDate, shortId, statusClass } from '../lib/badges';

export const AuditLog = () => {
  const [offset, setOffset] = useState(0);
  const [action, setAction] = useState('');
  const limit = 50;
  const { data, isLoading } = useQuery({
    queryKey: ['audit', offset, action],
    queryFn: () => auditApi.list({ limit, offset, action: action || undefined }),
  });
  const items: any[] = (data as any)?.items || [];
  const total: number = (data as any)?.total ?? items.length;
  return (
    <div className="p-6 space-y-6">
      <div>
        <h1 className="text-3xl font-bold">Audit Log</h1>
        <p className="text-sm text-muted-foreground">Every login, agent run and approval decision is recorded here.</p>
      </div>
      <Card>
        <CardHeader className="flex flex-row items-center justify-between gap-4">
          <CardTitle>Entries ({total})</CardTitle>
          <div className="flex items-center gap-2">
            <Input placeholder="Filter by exact action, e.g. response:approve" value={action}
              onChange={(e) => { setAction(e.target.value); setOffset(0); }} className="w-72" />
            <Button size="sm" variant="outline" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - limit))}>Previous</Button>
            <Button size="sm" variant="outline" disabled={offset + limit >= total} onClick={() => setOffset(offset + limit)}>Next</Button>
          </div>
        </CardHeader>
        <CardContent className="p-0">
          {isLoading ? <div className="p-8 flex justify-center"><LoadingSpinner /></div> : (
            <div className="overflow-x-auto">
              <Table>
                <TableHeader><TableRow>
                  <TableHead>Time</TableHead><TableHead>Actor</TableHead><TableHead>Action</TableHead>
                  <TableHead>Resource</TableHead><TableHead>Outcome</TableHead><TableHead>Source IP</TableHead>
                </TableRow></TableHeader>
                <TableBody>
                  {items.map((a) => (
                    <TableRow key={a.id}>
                      <TableCell className="text-sm whitespace-nowrap">{fmtDate(a.timestamp || a.created_at)}</TableCell>
                      <TableCell className="text-sm">{a.actor_username || a.actor_type}</TableCell>
                      <TableCell className="font-mono text-xs">{a.action}</TableCell>
                      <TableCell className="text-xs">{a.resource_type}{a.resource_id ? ` / ${shortId(a.resource_id)}` : ''}</TableCell>
                      <TableCell><Badge variant="outline" className={statusClass(a.outcome)}>{a.outcome}</Badge></TableCell>
                      <TableCell className="font-mono text-xs">{a.source_ip || '—'}</TableCell>
                    </TableRow>
                  ))}
                  {items.length === 0 && <TableRow><TableCell colSpan={6} className="text-center text-muted-foreground py-8">No audit entries.</TableCell></TableRow>}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
};
