import { apiClient, PaginatedResponse } from './client';
import { AuditLog } from './types';

export interface AuditFilters {
  limit?: number;
  offset?: number;
  actor_user_id?: string;
  action?: string;
  resource_type?: string;
  resource_id?: string;
  outcome?: string;
  start_time?: string;
  end_time?: string;
}

export const auditApi = {
  list: async (filters: AuditFilters = {}): Promise<PaginatedResponse<AuditLog>> => {
    const response = await apiClient.get<PaginatedResponse<AuditLog>>('/audit', {
      params: filters,
    });
    return response.data;
  },

  get: async (logId: string): Promise<AuditLog> => {
    const response = await apiClient.get<AuditLog>(`/audit/${logId}`);
    return response.data;
  },
};
