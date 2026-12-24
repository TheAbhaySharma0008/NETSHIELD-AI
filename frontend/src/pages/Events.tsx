import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { usePaginatedQuery } from '../hooks/usePaginatedQuery';
import { eventsApi } from '../api/events';
import { SecurityEvent } from '../api/types';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../components/ui/table';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { Input } from '../components/ui/input';
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card';
import { format } from 'date-fns';
import { Search, ChevronLeft, ChevronRight, Filter } from 'lucide-react';
import { serverDate } from '../utils/format';

const getSeverityColor = (severity: string) => {
  const colors: Record<string, string> = {
    LOW: 'bg-green-500/20 text-green-500 border-green-500/30',
    MEDIUM: 'bg-yellow-500/20 text-yellow-500 border-yellow-500/30',
    HIGH: 'bg-orange-500/20 text-orange-500 border-orange-500/30',
    CRITICAL: 'bg-red-500/20 text-red-500 border-red-500/30',
  };
  return colors[severity] || 'bg-muted text-muted-foreground';
};

export const Events = () => {
  const navigate = useNavigate();
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('');

  const { items, total, currentPage, totalPages, nextPage, prevPage, goToPage, updateFilters, isLoading } =
    usePaginatedQuery<SecurityEvent>({
      queryKey: ['events'],
      fetchFn: (params) => eventsApi.list(params),
      defaultLimit: 50,
      defaultFilters: {},
    });

  const handleSearch = () => {
    updateFilters({ event_type: search || undefined });
  };

  const handleSeverityFilter = (severity: string) => {
    setSeverityFilter(severity === severityFilter ? '' : severity);
    updateFilters({ severity: severity === severityFilter ? undefined : severity });
  };

  return (
    <div className="p-6 space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-3xl font-bold">Security Events</h1>
        <div className="text-sm text-muted-foreground">
          {total.toLocaleString()} events
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Filters</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="flex flex-wrap gap-3">
            <div className="flex flex-1 min-w-[200px]">
              <Input
                placeholder="Search by event type..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && handleSearch()}
                className="rounded-r-none"
              />
              <Button onClick={handleSearch} className="rounded-l-none">
                <Search className="h-4 w-4" />
              </Button>
            </div>
            <div className="flex gap-2">
              {['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].map((severity) => (
                <Button
                  key={severity}
                  variant={severityFilter === severity ? 'default' : 'outline'}
                  size="sm"
                  onClick={() => handleSeverityFilter(severity)}
                >
                  {severity}
                </Button>
              ))}
            </div>
            <Button variant="outline" size="sm" onClick={() => { setSearch(''); setSeverityFilter(''); updateFilters({}); }}>
              Clear
            </Button>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardContent className="p-0">
          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Time</TableHead>
                  <TableHead>Type</TableHead>
                  <TableHead>Source</TableHead>
                  <TableHead>Destination</TableHead>
                  <TableHead>Severity</TableHead>
                  <TableHead>Confidence</TableHead>
                  <TableHead>Detector</TableHead>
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
                      No events found
                    </TableCell>
                  </TableRow>
                ) : (
                  items.map((event) => (
                    <TableRow
                      key={event.event_id}
                      className="cursor-pointer hover:bg-muted/50"
                      onClick={() => navigate(`/events/${event.event_id}`)}
                    >
                      <TableCell className="text-xs whitespace-nowrap">
                        {format(serverDate(event.event_timestamp), 'MM/dd HH:mm:ss')}
                      </TableCell>
                      <TableCell className="text-xs font-mono">
                        {event.event_type}
                      </TableCell>
                      <TableCell className="text-xs font-mono">
                        {event.source_ip || '-'}
                      </TableCell>
                      <TableCell className="text-xs font-mono">
                        {event.destination_ip || '-'}
                      </TableCell>
                      <TableCell>
                        <Badge className={getSeverityColor(event.severity)}>
                          {event.severity}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-xs">
                        {(event.confidence * 100).toFixed(0)}%
                      </TableCell>
                      <TableCell className="text-xs">
                        {event.detector}
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>

      {/* Pagination */}
      {totalPages > 1 && (
        <div className="flex items-center justify-between">
          <div className="text-sm text-muted-foreground">
            Showing {items.length} of {total} events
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
