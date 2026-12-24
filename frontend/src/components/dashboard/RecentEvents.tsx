import { SecurityEvent } from '../../api/types';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../ui/table';
import { Badge } from '../ui/badge';
import { format } from 'date-fns';
import { serverDate } from '../../utils/format';

interface RecentEventsProps {
  events: SecurityEvent[];
  isLoading?: boolean;
}

const getSeverityColor = (severity: string) => {
  const colors: Record<string, string> = {
    LOW: 'bg-green-500/20 text-green-500 border-green-500/30',
    MEDIUM: 'bg-yellow-500/20 text-yellow-500 border-yellow-500/30',
    HIGH: 'bg-orange-500/20 text-orange-500 border-orange-500/30',
    CRITICAL: 'bg-red-500/20 text-red-500 border-red-500/30',
  };
  return colors[severity] || 'bg-muted text-muted-foreground';
};

export const RecentEvents = ({ events, isLoading = false }: RecentEventsProps) => {
  if (isLoading) {
    return (
      <div className="space-y-2">
        {[1, 2, 3, 4, 5].map((i) => (
          <div key={i} className="h-12 bg-muted animate-pulse rounded" />
        ))}
      </div>
    );
  }

  if (events.length === 0) {
    return (
      <div className="text-center py-8 text-muted-foreground">
        No recent events
      </div>
    );
  }

  return (
    <div className="overflow-x-auto">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Time</TableHead>
            <TableHead>Type</TableHead>
            <TableHead>Source</TableHead>
            <TableHead>Destination</TableHead>
            <TableHead>Severity</TableHead>
            <TableHead>Detector</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {events.slice(0, 10).map((event) => (
            <TableRow key={event.event_id} className="hover:bg-muted/50">
              <TableCell className="text-xs">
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
                {event.detector}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
};
