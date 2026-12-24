import { useParams, useNavigate } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { incidentsApi } from '../api/incidents';
import { riskApi } from '../api/risk';
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../components/ui/tabs';
import { format } from 'date-fns';
import { ArrowLeft, AlertTriangle, Shield, Clock, User, Activity } from 'lucide-react';
import { serverDate } from '../utils/format';

const getStatusColor = (status: string) => {
  const colors: Record<string, string> = {
    NEW: 'bg-blue-500/20 text-blue-500 border-blue-500/30',
    OPEN: 'bg-yellow-500/20 text-yellow-500 border-yellow-500/30',
    INVESTIGATING: 'bg-purple-500/20 text-purple-500 border-purple-500/30',
    CONTAINED: 'bg-green-500/20 text-green-500 border-green-500/30',
    RESOLVED: 'bg-blue-500/20 text-blue-500 border-blue-500/30',
    CLOSED: 'bg-muted text-muted-foreground',
    FALSE_POSITIVE: 'bg-gray-500/20 text-gray-500 border-gray-500/30',
  };
  return colors[status] || 'bg-muted text-muted-foreground';
};

const getSeverityColor = (severity: string) => {
  const colors: Record<string, string> = {
    LOW: 'bg-green-500/20 text-green-500 border-green-500/30',
    MEDIUM: 'bg-yellow-500/20 text-yellow-500 border-yellow-500/30',
    HIGH: 'bg-orange-500/20 text-orange-500 border-orange-500/30',
    CRITICAL: 'bg-red-500/20 text-red-500 border-red-500/30',
  };
  return colors[severity] || 'bg-muted text-muted-foreground';
};

export const IncidentDetail = () => {
  const { incidentId: id } = useParams<{ incidentId: string }>();
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  const { data: incident, isLoading: incidentLoading } = useQuery({
    queryKey: ['incidents', id],
    queryFn: () => incidentsApi.get(id!),
    enabled: !!id,
  });

  const { data: risk, isLoading: riskLoading } = useQuery({
    queryKey: ['risk', id],
    queryFn: () => riskApi.get(id!),
    enabled: !!id,
  });

  const { data: events, isLoading: eventsLoading } = useQuery({
    queryKey: ['incidents', id, 'events'],
    queryFn: () => incidentsApi.getEvents(id!),
    enabled: !!id,
  });

  const { data: timeline, isLoading: timelineLoading } = useQuery({
    queryKey: ['incidents', id, 'timeline'],
    queryFn: () => incidentsApi.getTimeline(id!),
    enabled: !!id,
  });

  const updateStatusMutation = useMutation({
    mutationFn: ({ status, reason }: { status: string; reason?: string }) =>
      incidentsApi.updateStatus(id!, { status, reason }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['incidents', id] });
      queryClient.invalidateQueries({ queryKey: ['incidents', 'active'] });
    },
  });

  const isLoading = incidentLoading || riskLoading || eventsLoading || timelineLoading;

  if (isLoading) {
    return (
      <div className="p-6">
        <div className="h-12 w-32 bg-muted animate-pulse rounded" />
        <div className="mt-6 space-y-4">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="h-24 bg-muted animate-pulse rounded" />
          ))}
        </div>
      </div>
    );
  }

  if (!incident) {
    return (
      <div className="p-6">
        <h1 className="text-2xl font-bold">Incident not found</h1>
      </div>
    );
  }

  return (
    <div className="p-6 space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-4">
          <Button variant="ghost" size="sm" onClick={() => navigate('/incidents')}>
            <ArrowLeft className="h-4 w-4 mr-2" />
            Back
          </Button>
          <h1 className="text-2xl font-bold">{incident.title}</h1>
          <Badge className={getStatusColor(incident.status)}>
            {incident.status}
          </Badge>
          <Badge className={getSeverityColor(incident.severity)}>
            {incident.severity}
          </Badge>
        </div>
        <div className="flex gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => navigate(`/agents?incident=${incident.incident_id}`)}
          >
            <Activity className="h-4 w-4 mr-2" />
            Investigate with Agent
          </Button>
          {incident.status !== 'RESOLVED' && incident.status !== 'CLOSED' && (
            <Button
              size="sm"
              onClick={() => updateStatusMutation.mutate({ status: 'RESOLVED', reason: 'Resolved by analyst' })}
            >
              Resolve
            </Button>
          )}
        </div>
      </div>

      {/* Summary Cards */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-2 text-muted-foreground text-sm">
              <Clock className="h-4 w-4" />
              Created
            </div>
            <div className="text-lg font-semibold mt-1">
              {format(serverDate(incident.created_at), 'MMM d, HH:mm')}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-2 text-muted-foreground text-sm">
              <AlertTriangle className="h-4 w-4" />
              Events
            </div>
            <div className="text-lg font-semibold mt-1">
              {incident.event_ids?.length || 0}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-2 text-muted-foreground text-sm">
              <Shield className="h-4 w-4" />
              Risk Score
            </div>
            <div className="text-lg font-semibold mt-1">
              {risk ? risk.risk_score.toFixed(1) : 'N/A'}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-2 text-muted-foreground text-sm">
              <User className="h-4 w-4" />
              Assigned To
            </div>
            <div className="text-lg font-semibold mt-1">
              {incident.assigned_to || 'Unassigned'}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Risk Details */}
      {risk && (
        <Card>
          <CardHeader>
            <CardTitle>Risk Assessment</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div>
                <div className="text-sm text-muted-foreground">Risk Score</div>
                <div className="text-2xl font-bold">{risk.risk_score.toFixed(1)}</div>
                <div className="text-sm">Level: {risk.risk_level}</div>
              </div>
              <div>
                <div className="text-sm text-muted-foreground">Confidence</div>
                <div className="text-2xl font-bold">{(risk.confidence * 100).toFixed(0)}%</div>
                <div className="text-sm">Rule version: {risk.rule_version}</div>
              </div>
              <div>
                <div className="text-sm text-muted-foreground">Factors</div>
                <div className="space-y-1">
                  {risk.factors?.map((factor, i) => (
                    <div key={i} className="text-sm flex justify-between">
                      <span>{factor.reason_code}</span>
                      <span className="text-muted-foreground">+{factor.contribution.toFixed(1)}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </CardContent>
        </Card>
      )}

      {/* Tabs */}
      <Tabs defaultValue="events">
        <TabsList>
          <TabsTrigger value="events">Events</TabsTrigger>
          <TabsTrigger value="timeline">Timeline</TabsTrigger>
          <TabsTrigger value="evidence">Evidence</TabsTrigger>
        </TabsList>
        <TabsContent value="events" className="mt-4">
          {events && events.length > 0 ? (
            <div className="space-y-2">
              {events.map((event) => (
                <Card key={event.event_id} className="hover:bg-muted/50 cursor-pointer">
                  <CardContent className="pt-4 flex items-center justify-between">
                    <div>
                      <div className="font-medium">{event.event_type}</div>
                      <div className="text-sm text-muted-foreground">
                        {event.source_ip} → {event.destination_ip}
                      </div>
                    </div>
                    <div className="flex items-center gap-4">
                      <Badge className={getSeverityColor(event.severity)}>
                        {event.severity}
                      </Badge>
                      <div className="text-sm text-muted-foreground">
                        {format(serverDate(event.event_timestamp), 'MM/dd HH:mm:ss')}
                      </div>
                    </div>
                  </CardContent>
                </Card>
              ))}
            </div>
          ) : (
            <div className="text-center py-8 text-muted-foreground">No events attached</div>
          )}
        </TabsContent>
        <TabsContent value="timeline" className="mt-4">
          {timeline && timeline.length > 0 ? (
            <div className="space-y-2">
              {timeline.map((entry, i) => (
                <div key={i} className="flex items-start gap-4 p-3 border-b border-border">
                  <div className="text-xs text-muted-foreground whitespace-nowrap">
                    {format(serverDate(entry.timestamp), 'MM/dd HH:mm:ss')}
                  </div>
                  <div className="flex-1">
                    <div className="font-medium">{entry.event_type}</div>
                    <div className="text-sm text-muted-foreground">{entry.description}</div>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="text-center py-8 text-muted-foreground">No timeline entries</div>
          )}
        </TabsContent>
        <TabsContent value="evidence" className="mt-4">
          {risk?.evidence_summary ? (
            <Card>
              <CardContent className="pt-4">
                <pre className="text-sm bg-muted p-4 rounded overflow-auto">
                  {JSON.stringify(risk.evidence_summary, null, 2)}
                </pre>
              </CardContent>
            </Card>
          ) : (
            <div className="text-center py-8 text-muted-foreground">No evidence available</div>
          )}
        </TabsContent>
      </Tabs>
    </div>
  );
};
