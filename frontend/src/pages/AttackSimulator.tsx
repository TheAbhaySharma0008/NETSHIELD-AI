import { useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { Brain, Crosshair, Zap } from 'lucide-react';
import { toast } from 'sonner';
import { apiClient } from '../api/client';
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { Input } from '../components/ui/input';
import { severityClass, shortId } from '../lib/badges';

type Attack = 'port_scan' | 'brute_force' | 'real_ftp_flows' | 'real_ssh_flows' | 'real_benign_flows';
const isReal = (a: Attack) => a.startsWith('real_');

interface SimResult {
  attack: Attack;
  source_ip: string;
  target_ip: string;
  observations: number;
  events_created: number;
  events_by_type?: Record<string, number>;
  events_by_detector?: Record<string, number>;
  ml_verdicts?: Record<string, number> | null;
  dataset_label?: string | null;
  incident_id: string | null;
  incident_title: string | null;
  risk: { risk_score: number; risk_level: string } | null;
}

const LABEL: Record<Attack, string> = {
  port_scan: 'Port scan', brute_force: 'SSH brute force',
  real_ftp_flows: 'Real FTP brute-force flows', real_ssh_flows: 'Real SSH brute-force flows', real_benign_flows: 'Real benign flows',
};
const errMsg = (e: any) => e?.response?.data?.detail || e?.response?.data?.message || e?.message || 'Simulation failed';

const randomAttacker = () => `203.0.113.${Math.floor(Math.random() * 250) + 2}`;

export const AttackSimulator = () => {
  const qc = useQueryClient();
  const [attacker, setAttacker] = useState(randomAttacker());
  const [target, setTarget] = useState('10.0.0.10');
  const [intensity, setIntensity] = useState(20);
  const [results, setResults] = useState<SimResult[]>([]);

  const run = async (attack: Attack): Promise<SimResult> => {
    // Real flows use the attacker address CIC published for that attack
    const { data } = await apiClient.post<SimResult>('/simulate/attack', {
      attack, source_ip: isReal(attack) ? undefined : attacker, target_ip: target, intensity,
    });
    return data;
  };

  const sim = useMutation({
    mutationFn: async (attacks: Attack[]) => {
      const out: SimResult[] = [];
      for (const a of attacks) out.push(await run(a));
      return out;
    },
    onSuccess: (out) => {
      setResults((prev) => [...out.reverse(), ...prev].slice(0, 10));
      const events = out.reduce((n, r) => n + r.events_created, 0);
      toast.success(`${events} security events created`);
      ['events', 'incidents', 'correlations', 'risk-summary'].forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
    },
    onError: (e) => toast.error(String(errMsg(e))),
  });

  const latest = results[0];

  return (
    <div className="p-6 space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold">Attack Simulator</h1>
          <p className="text-sm text-muted-foreground max-w-3xl">
            Feeds synthetic network traffic into the real pipeline: detection, SecurityEvent, correlation, incident and risk score.
            No packets leave this computer. The default attacker comes from 203.0.113.0/24, a range reserved for documentation.
          </p>
        </div>
        <Crosshair className="h-8 w-8 text-muted-foreground" />
      </div>

      <div className="grid gap-6 lg:grid-cols-3">
        <Card className="lg:col-span-1">
          <CardHeader><CardTitle>Attack settings</CardTitle></CardHeader>
          <CardContent className="space-y-4">
            <div>
              <label className="text-sm font-medium block mb-1">Attacker IP</label>
              <div className="flex gap-2">
                <Input value={attacker} onChange={(e) => setAttacker(e.target.value)} />
                <Button variant="outline" size="sm" onClick={() => setAttacker(randomAttacker())}>New</Button>
              </div>
              <p className="text-xs text-muted-foreground mt-1">Keep the same IP to show one attacker's attacks being correlated.</p>
            </div>
            <div>
              <label className="text-sm font-medium block mb-1">Target IP</label>
              <Input value={target} onChange={(e) => setTarget(e.target.value)} />
            </div>
            <div>
              <label className="text-sm font-medium block mb-1">Intensity (ports scanned, or failed logins)</label>
              <Input type="number" min={3} max={200} value={intensity}
                onChange={(e) => setIntensity(Math.max(3, Math.min(200, Number(e.target.value) || 3)))} />
            </div>
            <div className="space-y-2 pt-2">
              <Button className="w-full" disabled={sim.isPending} onClick={() => sim.mutate(['port_scan'])}>
                Run port scan
              </Button>
              <Button className="w-full" variant="outline" disabled={sim.isPending} onClick={() => sim.mutate(['brute_force'])}>
                Run SSH brute force
              </Button>
              <Button className="w-full" variant="secondary" disabled={sim.isPending} onClick={() => sim.mutate(['port_scan', 'brute_force'])}>
                <Zap className="h-4 w-4 mr-2" />Multi-stage: scan, then brute force
              </Button>
            </div>
            <div className="space-y-2 pt-4 border-t border-border">
              <p className="text-sm font-medium flex items-center gap-2"><Brain className="h-4 w-4" />Real CICIDS2018 flows (ML detector)</p>
              <p className="text-xs text-muted-foreground">
                Replays held-out test flows the Decision Tree never saw in training. Intensity = number of flows (up to 200).
                Attack flows use the attacker IPs published by CIC.
              </p>
              <Button className="w-full" variant="outline" disabled={sim.isPending} onClick={() => sim.mutate(['real_ftp_flows'])}>
                Replay real FTP brute force
              </Button>
              <Button className="w-full" variant="outline" disabled={sim.isPending} onClick={() => sim.mutate(['real_ssh_flows'])}>
                Replay real SSH brute force
              </Button>
              <Button className="w-full" variant="outline" disabled={sim.isPending} onClick={() => sim.mutate(['real_benign_flows'])}>
                Replay real benign traffic
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="lg:col-span-2">
          <CardHeader><CardTitle>What the pipeline did</CardTitle></CardHeader>
          <CardContent>
            {sim.isPending ? (
              <p className="text-muted-foreground py-8 text-center">Running the attack through the pipeline…</p>
            ) : !latest ? (
              <div className="text-sm text-muted-foreground space-y-2 py-4">
                <p>Pick an attack. Then open Events, Correlation Center and Incidents to follow it.</p>
                <p>Events from attacks within about 10 minutes of each other are correlated into one incident:
                  that is the time and attack-progression rules at work.</p>
              </div>
            ) : (
              <div className="space-y-5">
                <ol className="space-y-3 text-sm">
                  <li><span className="font-semibold">1. Traffic:</span>{' '}
                    {isReal(latest.attack)
                      ? <>{latest.observations} real {latest.dataset_label} flow records from CICIDS2018 {latest.attack === 'real_benign_flows' ? 'from internal hosts' : `from ${latest.source_ip}`} to {latest.target_ip}</>
                      : <>{latest.observations} network observations from {latest.source_ip} to {latest.target_ip}</>}
                  </li>
                  {latest.ml_verdicts && (
                    <li><span className="font-semibold">ML detector (Decision Tree):</span>{' '}
                      {Object.entries(latest.ml_verdicts).map(([t, n]) => `${n} classified ${t}`).join(', ')}
                      <span className="block text-xs text-muted-foreground mt-1">Flows classified Benign create no ML event.</span>
                    </li>
                  )}
                  <li><span className="font-semibold">2. Detection:</span> {latest.events_created} SecurityEvents created
                    {latest.events_by_type && Object.keys(latest.events_by_type).length > 0 && (
                      <> ({Object.entries(latest.events_by_type).map(([t, n]) => `${n} ${t}`).join(', ')})</>
                    )}
                    {latest.events_by_detector && Object.keys(latest.events_by_detector).length > 0 && (
                      <span className="block text-xs text-muted-foreground mt-1">
                        By detector: {Object.entries(latest.events_by_detector).map(([d, n]) => `${n} from ${d}`).join(', ')}
                      </span>
                    )}
                    {(latest.attack === 'brute_force' || isReal(latest.attack)) && (
                      <span className="block text-xs text-muted-foreground mt-1">
                        Each {latest.attack === 'brute_force' ? 'login attempt' : 'flow'} is also a connection, and the port-scan threshold is 1 port, so the port-scan detector fires too.
                      </span>
                    )}
                  </li>
                  <li><span className="font-semibold">3. Correlation and incident:</span>{' '}
                    {latest.incident_id ? (
                      <><Link className="text-primary underline" to={`/incidents/${latest.incident_id}`}>{latest.incident_title}</Link> ({shortId(latest.incident_id)})</>
                    ) : 'events joined an existing correlation group (open Incidents to see it)'}
                  </li>
                  <li><span className="font-semibold">4. Risk:</span>{' '}
                    {latest.risk ? (
                      <>score {Number(latest.risk.risk_score).toFixed(1)} <Badge variant="outline" className={severityClass(latest.risk.risk_level)}>{latest.risk.risk_level}</Badge></>
                    ) : 'scored with the incident'}
                  </li>
                </ol>
                <div className="flex flex-wrap gap-2">
                  <Button size="sm" variant="outline" asChild><Link to="/events">Events</Link></Button>
                  <Button size="sm" variant="outline" asChild><Link to="/correlations">Correlation Center</Link></Button>
                  <Button size="sm" variant="outline" asChild><Link to="/incidents">Incidents</Link></Button>
                  {latest.incident_id && (
                    <Button size="sm" asChild><Link to={`/agents?incident=${latest.incident_id}`}>Investigate with AI</Link></Button>
                  )}
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {results.length > 0 && (
        <Card>
          <CardHeader><CardTitle>Recent simulations</CardTitle></CardHeader>
          <CardContent className="space-y-2 text-sm">
            {results.map((r, i) => (
              <div key={i} className="flex flex-wrap items-center gap-3 border-b border-border pb-2 last:border-0">
                <Badge variant="secondary">{LABEL[r.attack]}</Badge>
                <span className="font-mono text-xs">{r.source_ip} → {r.target_ip}</span>
                <span>{r.events_created} events</span>
                {r.incident_id && <Link className="text-primary underline font-mono text-xs" to={`/incidents/${r.incident_id}`}>{shortId(r.incident_id)}</Link>}
              </div>
            ))}
          </CardContent>
        </Card>
      )}
    </div>
  );
};
