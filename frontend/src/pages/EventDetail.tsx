import { useParams, Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { ArrowLeft } from 'lucide-react';
import { eventsApi } from '../api/events';
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card';
import { Badge } from '../components/ui/badge';
import { LoadingSpinner } from '../components/common/LoadingSpinner';
import { fmtDate, severityClass } from '../lib/badges';

const Row = ({ label, value }: { label: string; value: any }) => (
  <div className="flex justify-between gap-4 py-2 border-b border-border last:border-0">
    <span className="text-muted-foreground text-sm">{label}</span>
    <span className="text-sm font-mono text-right break-all">{value ?? '—'}</span>
  </div>
);

const Json = ({ data }: { data: any }) => (
  <pre className="text-xs bg-muted/40 rounded p-3 overflow-auto max-h-80">{JSON.stringify(data ?? {}, null, 2)}</pre>
);

export const EventDetail = () => {
  const { eventId } = useParams();
  const { data: e, isLoading, error } = useQuery({
    queryKey: ['event', eventId],
    queryFn: () => eventsApi.get(eventId as string),
    enabled: !!eventId,
  });

  if (isLoading) return <div className="p-8 flex justify-center"><LoadingSpinner /></div>;
  if (error || !e) return <div className="p-8 text-muted-foreground">Event not found.</div>;

  return (
    <div className="p-6 space-y-6">
      <Link to="/events" className="inline-flex items-center text-sm text-muted-foreground hover:text-foreground">
        <ArrowLeft className="h-4 w-4 mr-1" /> Back to events
      </Link>
      <div className="flex items-center gap-3 flex-wrap">
        <h1 className="text-2xl font-bold">{e.event_type}</h1>
        <Badge variant="outline" className={severityClass(e.severity)}>{e.severity}</Badge>
        <span className="text-sm text-muted-foreground">confidence {(Number(e.confidence) * 100).toFixed(0)}%</span>
      </div>
      <p className="text-muted-foreground">{e.description}</p>
      <div className="grid gap-6 md:grid-cols-2">
        <Card>
          <CardHeader><CardTitle>Details</CardTitle></CardHeader>
          <CardContent>
            <Row label="Event ID" value={e.event_id} />
            <Row label="Time" value={fmtDate(e.event_timestamp)} />
            <Row label="Source" value={`${e.source_ip ?? '—'}${e.source_port ? ':' + e.source_port : ''}`} />
            <Row label="Destination" value={`${e.destination_ip ?? '—'}${e.destination_port ? ':' + e.destination_port : ''}`} />
            <Row label="Protocol" value={e.protocol} />
            <Row label="Detector" value={e.detector} />
            <Row label="Method" value={e.detection_method} />
            <Row label="Attack category" value={e.attack_category} />
            <Row label="Technique" value={e.attack_technique} />
          </CardContent>
        </Card>
        <Card>
          <CardHeader><CardTitle>Evidence</CardTitle></CardHeader>
          <CardContent className="space-y-4">
            <Json data={e.evidence} />
            <div>
              <div className="text-sm text-muted-foreground mb-1">Provenance</div>
              <Json data={e.provenance} />
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
};
