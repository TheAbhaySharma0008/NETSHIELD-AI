import { useNavigate } from 'react-router-dom';
import { usePaginatedQuery } from '../hooks/usePaginatedQuery';
import { incidentsApi } from '../api/incidents';
import { Incident } from '../api/types';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../components/ui/table';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card';
import { format } from 'date-fns';
import { ChevronLeft, ChevronRight, AlertTriangle } from 'lucide-react';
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

const getPriorityColor = (priority: string) => {
  const colors: Record<string, string> = {
    LOW: 'bg-green-500/20 text-green-500 border-green-500/30',
    MEDIUM: 'bg-yellow-500/20 text-yellow-500 border-yellow-500/30',
    HIGH: 'bg-orange-500/20 text-orange-500 border-orange-500/30',
    URGENT: 'bg-red-500/20 text-red-500 border-red-500/30',
  };
  return colors[priority] || 'bg-muted text-muted-foreground';
};

export const Incidents = () => {
  const navigate = useNavigate();

  const { items, total, currentPage, totalPages, nextPage, prevPage, isLoading } =
    usePaginatedQuery<Incident>({
      queryKey: ['incidents'],
      fetchFn: (params) => incidentsApi.list(params),
      defaultLimit: 50,
      defaultFilters: {},
    });

  return (
    <div className="p-6 space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-3xl font-bold">Incidents</h1>
        <div className="text-sm text-muted-foreground">
          {total.toLocaleString()} incidents
        </div>
      </div>

      <Card>
        <CardContent className="p-0">
          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Title</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Severity</TableHead>
                  <TableHead>Priority</TableHead>
                  <TableHead>Events</TableHead>
                  <TableHead>Created</TableHead>
                  <TableHead>Assigned</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {isLoading ? (
                  Array.from({ length: 10 }).map((_, i) => (
                    <TableRow key={i}>
                      {Array.from({ length: 7 }).map((_, j) => (
                        <TableCell key={j}>
                          <div className="h-4 bg-muted animate-pulse rounded" />
                        </TableCell>
                      ))}
                    </TableRow>
                  ))
                ) : items.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={7} className="text-center py-8 text-muted-foreground">
                      No incidents found
                    </TableCell>
                  </TableRow>
                ) : (
                  items.map((incident) => (
                    <TableRow
                      key={incident.id}
                      className="cursor-pointer hover:bg-muted/50"
                      onClick={() => navigate(`/incidents/${incident.id}`)}
                    >
                      <TableCell className="font-medium">{incident.title}</TableCell>
                      <TableCell>
                        <Badge className={getStatusColor(incident.status)}>
                          {incident.status}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <Badge className={getSeverityColor(incident.severity)}>
                          {incident.severity}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <Badge className={getPriorityColor(incident.priority)}>
                          {incident.priority}
                        </Badge>
                      </TableCell>
                      <TableCell>{incident.event_ids?.length || 0}</TableCell>
                      <TableCell className="text-xs">
                        {format(serverDate(incident.created_at), 'MM/dd HH:mm')}
                      </TableCell>
                      <TableCell className="text-sm">
                        {incident.assigned_to || '-'}
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>

      {totalPages > 1 && (
        <div className="flex items-center justify-between">
          <div className="text-sm text-muted-foreground">
            Showing {items.length} of {total} incidents
          </div>
          <div className="flex items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              onClick={prevPage}
              disabled={currentPage === 1 || isLoading}
            >
              <ChevronLeft className="h-4 w-4" />
            </Button>
            <span className="text-sm">
              Page {currentPage} of {totalPages}
            </span>
            <Button
              variant="outline"
              size="sm"
              onClick={nextPage}
              disabled={currentPage === totalPages || isLoading}
            >
              <ChevronRight className="h-4 w-4" />
            </Button>
          </div>
        </div>
      )}
    </div>
  );
};
