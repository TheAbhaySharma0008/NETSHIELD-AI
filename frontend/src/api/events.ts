import { apiClient, PaginatedResponse } from './client';
import { SecurityEvent } from './types';

export interface EventFilters {
  limit?: number;
  offset?: number;
  source_ip?: string;
  destination_ip?: string;
  event_type?: string;
  severity?: string;
  detector?: string;
  detection_method?: string;
  start_time?: string;
  end_time?: string;
  correlation_id?: string;
}

export const eventsApi = {
  list: async (filters: EventFilters = {}): Promise<PaginatedResponse<SecurityEvent>> => {
    const response = await apiClient.get<PaginatedResponse<SecurityEvent>>('/events', {
      params: filters,
    });
    return response.data;
  },

  get: async (eventId: string): Promise<SecurityEvent> => {
    const response = await apiClient.get<SecurityEvent>(`/events/${eventId}`);
    return response.data;
  },

  getStats: async (): Promise<{ total: number; by_severity: Record<string, number> }> => {
    // Use a limited query to get counts
    const response = await apiClient.get<PaginatedResponse<SecurityEvent>>('/events', {
      params: { limit: 1, offset: 0 },
    });
    // This is a workaround - we should add a proper stats endpoint
    return {
      total: response.data.total,
      by_severity: {},
    };
  },
};
