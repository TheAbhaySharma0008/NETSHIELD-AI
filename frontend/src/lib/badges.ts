/** Shared colour classes for severity / status badges. */
export const severityClass = (severity?: string | null) =>
  ({
    LOW: 'bg-green-500/20 text-green-500 border-green-500/30',
    MEDIUM: 'bg-yellow-500/20 text-yellow-500 border-yellow-500/30',
    HIGH: 'bg-orange-500/20 text-orange-500 border-orange-500/30',
    CRITICAL: 'bg-red-500/20 text-red-500 border-red-500/30',
  } as Record<string, string>)[String(severity || '').toUpperCase()] || 'bg-muted text-muted-foreground';

export const statusClass = (status?: string | null) =>
  ({
    OPEN: 'bg-yellow-500/20 text-yellow-500 border-yellow-500/30',
    UPDATING: 'bg-yellow-500/20 text-yellow-500 border-yellow-500/30',
    PENDING: 'bg-blue-500/20 text-blue-500 border-blue-500/30',
    APPROVED: 'bg-green-500/20 text-green-500 border-green-500/30',
    SUCCESS: 'bg-green-500/20 text-green-500 border-green-500/30',
    REJECTED: 'bg-red-500/20 text-red-500 border-red-500/30',
    FAILURE: 'bg-red-500/20 text-red-500 border-red-500/30',
    DENIED: 'bg-red-500/20 text-red-500 border-red-500/30',
    CLOSED: 'bg-muted text-muted-foreground',
    MERGED: 'bg-muted text-muted-foreground',
  } as Record<string, string>)[String(status || '').toUpperCase()] || 'bg-muted text-muted-foreground';

export const shortId = (id?: string | null) => (id ? id.slice(0, 8) : '—');

export const fmtDate = (value?: string | null) => {
  if (!value) return '—';
  const d = new Date(/[zZ]|[+-]\d\d:?\d\d$/.test(value) ? value : `${value}Z`);
  return isNaN(d.getTime()) ? value : d.toLocaleString();
};
