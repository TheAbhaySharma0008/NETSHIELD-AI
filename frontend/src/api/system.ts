import { apiClient } from './client';

export interface HealthResponse {
  status: string;
  service: string;
  version: string;
}

export interface RealtimeStatusResponse {
  is_running: boolean;
  current_connections: number;
  events_published: number;
  events_delivered: number;
}

export const systemApi = {
  health: async (): Promise<HealthResponse> => {
    const response = await apiClient.get<HealthResponse>('/health');
    return response.data;
  },

  realtimeStatus: async (): Promise<RealtimeStatusResponse> => {
    const response = await apiClient.get<RealtimeStatusResponse>('/realtime/status');
    return response.data;
  },
};
