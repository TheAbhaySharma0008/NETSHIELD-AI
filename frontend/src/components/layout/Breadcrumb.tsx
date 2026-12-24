import React from 'react';
import { Link, useLocation } from 'react-router-dom';
import { ChevronRight, Home } from 'lucide-react';
import { cn } from '../../lib/utils';

export interface BreadcrumbProps {
  className?: string;
}

export const Breadcrumb: React.FC<BreadcrumbProps> = ({ className }) => {
  const location = useLocation();
  const pathnames = location.pathname.split('/').filter((x) => x);

  const routeNameMap: Record<string, string> = {
    dashboard: 'Dashboard',
    events: 'Events',
    incidents: 'Incidents',
    correlations: 'Correlation Center',
    risk: 'Risk Analytics',
    agents: 'AI Copilot',
    detectors: 'Detectors',
    ml: 'ML Status',
    audit: 'Audit Log',
    users: 'User Management',
    system: 'System Health',
    settings: 'Settings',
  };

  return (
    <nav
      aria-label="Breadcrumb"
      className={cn('flex items-center text-xs font-medium text-muted-foreground', className)}
    >
      <Link
        to="/"
        className="flex items-center gap-1 hover:text-foreground transition-colors"
      >
        <Home className="h-3.5 w-3.5" />
        <span>SOC</span>
      </Link>

      {pathnames.map((name, index) => {
        const routeTo = `/${pathnames.slice(0, index + 1).join('/')}`;
        const isLast = index === pathnames.length - 1;
        const displayName = routeNameMap[name.toLowerCase()] || (name.length > 12 ? `${name.substring(0, 8)}...` : name);

        return (
          <React.Fragment key={routeTo}>
            <ChevronRight className="h-3 w-3 mx-1 text-muted-foreground/60 shrink-0" />
            {isLast ? (
              <span className="text-foreground font-semibold truncate">
                {displayName}
              </span>
            ) : (
              <Link
                to={routeTo}
                className="hover:text-foreground transition-colors truncate"
              >
                {displayName}
              </Link>
            )}
          </React.Fragment>
        );
      })}
    </nav>
  );
};
