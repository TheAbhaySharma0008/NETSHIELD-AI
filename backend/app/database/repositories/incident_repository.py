"""Incident repository."""
from backend.app.database.models.incident import IncidentModel, IncidentTimelineModel


class IncidentRepository:
    def __init__(self, session):
        self.session = session

    def save(self, incident):
        m = self.session.query(IncidentModel).filter_by(id=incident.id).first()
        new = IncidentModel.from_domain(incident)
        if m:
            self.session.merge(new)
        else:
            self.session.add(new)
        self.session.flush()
        # Timeline entries were never written, so every incident timeline was empty.
        self._save_timeline(incident.id, getattr(incident, "timeline", []) or [])
        self.session.commit()
        return incident

    def _save_timeline(self, incident_id, entries):
        if not entries:
            return
        # One query for the entries already stored, instead of one per entry:
        # large incidents have hundreds of timeline entries.
        stored = {
            row[0] for row in self.session.query(IncidentTimelineModel.entry_id)
            .filter(IncidentTimelineModel.incident_id == incident_id).all()
        }
        for e in entries:
            if e.id not in stored:
                self.session.add(IncidentTimelineModel.from_domain(e))
        self.session.commit()

    def get_by_id(self, incident_id):
        m = self.session.query(IncidentModel).filter(
            (IncidentModel.id == incident_id) | (IncidentModel.incident_id == incident_id)
        ).first()
        return m.to_domain() if m else None

    def find_by_correlation_group(self, correlation_group_id):
        if not correlation_group_id:
            return None
        m = self.session.query(IncidentModel).filter_by(
            correlation_group_id=correlation_group_id
        ).first()
        return m.to_domain() if m else None

    # Alias used by IncidentService.process_correlation_group()
    def get_by_correlation_group_id(self, correlation_group_id):
        """Alias for find_by_correlation_group (used internally by IncidentService)."""
        return self.find_by_correlation_group(correlation_group_id)

    def update(self, incident):
        """Update an existing incident (alias for save)."""
        return self.save(incident)

    def get_event_ids(self, incident_id):
        # Accept either the database id or the incident_id, as get_by_id does.
        m = self.session.query(IncidentModel).filter_by(incident_id=incident_id).first()
        if m is None:
            m = self.session.query(IncidentModel).filter_by(id=incident_id).first()
        return (m.event_ids or []) if m else []

    def list_incidents(
        self,
        limit=100,
        offset=0,
        status=None,
        severity=None,
        priority=None,
        source_ip=None,
        assigned_to=None,
        start_time=None,
        end_time=None,
    ):
        """List incidents with filters.

        Returns a dict ``{"items": [...], "total": N, "limit": L, "offset": O}``
        so callers can use the same dict-access pattern as EventService.list_events().
        The API route unpacks via ``result["items"]`` and ``result["total"]``.
        """
        q = self.session.query(IncidentModel)
        if status:
            q = q.filter_by(status=status.value)
        if severity:
            q = q.filter_by(severity=severity.value)
        if priority:
            q = q.filter_by(priority=priority.value)
        if source_ip:
            q = q.filter_by(source_ip=source_ip)
        if assigned_to:
            q = q.filter_by(assigned_to=assigned_to)
        if start_time:
            q = q.filter(IncidentModel.first_seen >= start_time)
        if end_time:
            q = q.filter(IncidentModel.last_seen <= end_time)
        total = q.count()
        rows = (
            q.order_by(IncidentModel.updated_at.desc())
            .limit(min(limit, 500))
            .offset(offset)
            .all()
        )
        items = [r.to_domain() for r in rows]
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    def get_status_counts(self):
        from sqlalchemy import func
        rows = (
            self.session.query(IncidentModel.status, func.count(IncidentModel.id))
            .group_by(IncidentModel.status)
            .all()
        )
        return {k: v for k, v in rows}

    def get_active_count(self):
        from backend.app.incidents.enums import IncidentStatus
        return (
            self.session.query(IncidentModel)
            .filter(
                IncidentModel.status.in_(
                    [s.value for s in (
                        IncidentStatus.NEW,
                        IncidentStatus.OPEN,
                        IncidentStatus.INVESTIGATING,
                        IncidentStatus.CONTAINED,
                    )]
                )
            )
            .count()
        )
