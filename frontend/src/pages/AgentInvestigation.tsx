import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router-dom';
import { Activity, Bot, Search } from 'lucide-react';
import { toast } from 'sonner';
import { agentsApi, AgentInvestigateRequest } from '../api/agents';
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { Input } from '../components/ui/input';
import { LoadingSpinner } from '../components/common/LoadingSpinner';
import { fmtDate, shortId, statusClass } from '../lib/badges';

const PURPOSES: { value: string; label: string; needs: 'incident' | 'event' | 'query' | 'none' }[] = [
  { value: 'investigate_incident', label: 'Investigate an incident', needs: 'incident' },
  { value: 'investigate_event', label: 'Investigate an event', needs: 'event' },
  { value: 'search_events', label: 'Search events', needs: 'query' },
  { value: 'search_incidents', label: 'Search incidents', needs: 'query' },
  { value: 'summarize', label: 'Summarize current activity', needs: 'none' },
];

const errMsg = (e: any) => e?.response?.data?.detail || e?.response?.data?.message || e?.message || 'Investigation failed';

export const AgentInvestigation = () => {
  const [params] = useSearchParams();
  const [purpose, setPurpose] = useState(params.get('incident') ? 'investigate_incident' : params.get('event') ? 'investigate_event' : 'investigate_incident');
  const [incidentId, setIncidentId] = useState(params.get('incident') || '');
  const [eventId, setEventId] = useState(params.get('event') || '');
  const [query, setQuery] = useState('');
  const needs = PURPOSES.find((p) => p.value === purpose)?.needs ?? 'none';

  const { data: status } = useQuery({ queryKey: ['agents-status'], queryFn: agentsApi.getStatus });
  const { data: tools } = useQuery({ queryKey: ['agent-tools'], queryFn: agentsApi.listTools });
  const { data: history, refetch: refetchHistory } = useQuery({
    queryKey: ['agent-executions'],
    queryFn: () => agentsApi.listExecutions(10, 0),
  });

  const investigate = useMutation({
    mutationFn: (req: AgentInvestigateRequest) => agentsApi.investigate(req),
    onSuccess: () => { toast.success('Investigation finished'); refetchHistory(); },
    onError: (e) => toast.error(String(errMsg(e))),
  });

  const start = () => {
    const req: AgentInvestigateRequest = { purpose };
    if (needs === 'incident') {
      if (!incidentId.trim()) return toast.error('Enter an incident ID (copy one from the Incidents page)');
      req.incident_id = incidentId.trim();
    }
    if (needs === 'event') {
      if (!eventId.trim()) return toast.error('Enter an event ID (copy one from the Events page)');
      req.event_id = eventId.trim();
    }
    if (needs === 'query') {
      if (!query.trim()) return toast.error('Enter something to search for, e.g. an IP address');
      req.query = query.trim();
    }
    investigate.mutate(req);
  };

  const r: any = investigate.data;
  const toolNames: string[] = ((tools as any)?.items || []).map((t: any) => t.name || t);
  const runs: any[] = (history as any)?.items || [];

  return (
    <div className="p-6 space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold">AI Investigation</h1>
          <p className="text-sm text-muted-foreground">
            The agent can only call read-only tools. Any response it suggests goes to Approvals for a human decision.
          </p>
        </div>
        <Badge variant="outline">Provider: {(status as any)?.provider ?? '—'}</Badge>
      </div>

      <div className="grid gap-6 lg:grid-cols-3">
        <Card className="lg:col-span-1">
          <CardHeader><CardTitle>Start investigation</CardTitle></CardHeader>
          <CardContent className="space-y-4">
            <div>
              <label className="text-sm font-medium block mb-1">What should the agent do?</label>
              <select value={purpose} onChange={(e) => setPurpose(e.target.value)}
                className="w-full h-10 rounded-md border border-input bg-background px-3 text-sm">
                {PURPOSES.map((p) => <option key={p.value} value={p.value}>{p.label}</option>)}
              </select>
            </div>
            {needs === 'incident' && (
              <div>
                <label className="text-sm font-medium block mb-1">Incident ID</label>
                <Input value={incidentId} onChange={(e) => setIncidentId(e.target.value)} placeholder="e.g. 575a9311-6232-…" />
                <p className="text-xs text-muted-foreground mt-1">Tip: open an incident and press “Investigate with Agent”.</p>
              </div>
            )}
            {needs === 'event' && (
              <div>
                <label className="text-sm font-medium block mb-1">Event ID</label>
                <Input value={eventId} onChange={(e) => setEventId(e.target.value)} placeholder="Event ID from the Events page" />
              </div>
            )}
            {needs === 'query' && (
              <div>
                <label className="text-sm font-medium block mb-1">Search for</label>
                <Input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="e.g. 192.168.1.150" />
              </div>
            )}
            <Button className="w-full" onClick={start} disabled={investigate.isPending}>
              <Activity className="h-4 w-4 mr-2" />
              {investigate.isPending ? 'Investigating…' : 'Start investigation'}
            </Button>
          </CardContent>
        </Card>

        <Card className="lg:col-span-2">
          <CardHeader><CardTitle>Result</CardTitle></CardHeader>
          <CardContent>
            {investigate.isPending ? (
              <div className="flex justify-center py-12"><LoadingSpinner /></div>
            ) : !r ? (
              <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                <Search className="h-10 w-10 mb-3" />
                <p>Start an investigation to see the agent's findings here.</p>
              </div>
            ) : (
              <div className="space-y-5">
                <div className="flex items-center gap-3 flex-wrap">
                  <Badge variant="outline" className={statusClass(r.status === 'COMPLETED' ? 'SUCCESS' : r.status)}>{r.status}</Badge>
                  <span className="text-sm text-muted-foreground">confidence {(Number(r.confidence) * 100).toFixed(0)}%</span>
                  <span className="text-xs font-mono text-muted-foreground">run {shortId(r.execution_id)}</span>
                </div>
                <p>{r.summary}</p>
                {r.findings?.length > 0 && (
                  <div>
                    <h3 className="font-semibold mb-2">Findings</h3>
                    <ul className="list-disc pl-5 space-y-1 text-sm">
                      {r.findings.map((f: any, i: number) => (
                        <li key={i}>{f.description || f.finding || f.title || JSON.stringify(f)}</li>
                      ))}
                    </ul>
                  </div>
                )}
                {r.recommended_next_steps?.length > 0 && (
                  <div>
                    <h3 className="font-semibold mb-2">Recommended next steps</h3>
                    <ul className="list-disc pl-5 space-y-1 text-sm">
                      {r.recommended_next_steps.map((s: string, i: number) => <li key={i}>{s}</li>)}
                    </ul>
                    <p className="text-xs text-muted-foreground mt-2">
                      Proposed actions wait in <Link to="/approvals" className="underline">Approvals</Link>; nothing runs automatically.
                    </p>
                  </div>
                )}
                {r.tool_calls?.length > 0 && (
                  <div>
                    <h3 className="font-semibold mb-2">Tools the agent called ({r.tool_calls.length})</h3>
                    <div className="space-y-2">
                      {r.tool_calls.map((c: any, i: number) => (
                        <div key={i} className="rounded border border-border p-2 text-xs flex items-center justify-between gap-2">
                          <span className="font-mono">{c.tool || c.tool_name || c.name}</span>
                          <span className="text-muted-foreground truncate">{JSON.stringify(c.arguments || {})}</span>
                          <Badge variant="outline" className={statusClass(c.status === "success" || c.success ? "SUCCESS" : "FAILURE")}>
                            {c.status || c.policy_decision || "ok"}
                          </Badge>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
                {r.evidence?.length > 0 && (
                  <details>
                    <summary className="cursor-pointer font-semibold">Evidence ({r.evidence.length})</summary>
                    <pre className="text-xs bg-muted/40 rounded p-3 overflow-auto max-h-72 mt-2">{JSON.stringify(r.evidence, null, 2)}</pre>
                  </details>
                )}
                {r.limitations?.length > 0 && (
                  <div className="text-xs text-muted-foreground">
                    <span className="font-semibold">Limitations: </span>{r.limitations.join(' ')}
                  </div>
                )}
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader><CardTitle className="flex items-center gap-2"><Bot className="h-5 w-5" />Available tools ({toolNames.length})</CardTitle></CardHeader>
          <CardContent className="flex flex-wrap gap-2">
            {toolNames.map((t) => <Badge key={t} variant="secondary" className="font-mono">{t}</Badge>)}
          </CardContent>
        </Card>
        <Card>
          <CardHeader><CardTitle>Recent runs</CardTitle></CardHeader>
          <CardContent className="space-y-2 text-sm">
            {runs.length === 0 && <p className="text-muted-foreground">No runs yet.</p>}
            {runs.map((e) => (
              <div key={e.execution_id} className="flex items-center justify-between gap-2 border-b border-border pb-2 last:border-0">
                <span className="font-mono text-xs">{shortId(e.execution_id)}</span>
                <span className="text-xs">{e.purpose}</span>
                <Badge variant="outline" className={statusClass(e.status === 'COMPLETED' ? 'SUCCESS' : e.status)}>{e.status}</Badge>
                <span className="text-xs text-muted-foreground">{fmtDate(e.completed_at || e.created_at)}</span>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>
    </div>
  );
};
