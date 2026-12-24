import { apiClient, PaginatedResponse } from './client';
import { Incident } from './types';

export interface IncidentFilters {
  limit?: number;
  offset?: number;
  status?: string;
  severity?: string;
  priority?: string;
  source_ip?: string;
  assigned_to?: string;
}

export interface IncidentStatusUpdate {
  status: string;
  reason?: string;
  actor?: string;
}

export const incidentsApi = {
  list: async (filters: IncidentFilters = {}): Promise<PaginatedResponse<Incident>> => {
    const response = await apiClient.get<PaginatedResponse<Incident>>('/incidents', {
      params: filters,
    });
    return response.data;
  },

  get: async (incidentId: string): Promise<Incident> => {
    const response = await apiClient.get<Incident>(`/incidents/${incidentId}`);
    return response.data;
  },

  getEvents: async (incidentId: string): Promise<SecurityEvent[]> => {
    const response = await apiClient.get<SecurityEvent[]>(`/incidents/${incidentId}/events`);
    return response.data;
  },

  getTimeline: async (incidentId: string): Promise<any[]> => {
    const response = await apiClient.get(`/incidents/${incidentId}/timeline`);
    return response.data;
  },

  updateStatus: async (incidentId: string, data: IncidentStatusUpdate): Promise<Incident> => {
    const response = await apiClient.post<Incident>(`/incidents/${incidentId}/status`, data);
    return response.data;
  },

  assign: async (incidentId: string, assignedTo: string, actor?: string): Promise<Incident> => {
    const response = await apiClient.post<Incident>(`/incidents/${incidentId}/assign`, {
      assigned_to: assignedTo,
      actor,
    });
    return response.data;
  },

  resolve: async (incidentId: string, resolution: string, actor?: string): Promise<Incident> => {
    const response = await apiClient.post<Incident>(`/incidents/${incidentId}/resolve`, {
      resolution,
      actor,
    });
    return response.data;
  },

  close: async (incidentId: string, closureReason: string, actor?: string): Promise<Incident> => {
    const response = await apiClient.post<Incident>(`/incidents/${incidentId}/close`, {
      closure_reason: closureReason,
      actor,
    });
    return response.data;
  },
};

import { SecurityEvent } from './types';
