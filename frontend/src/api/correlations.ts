import { apiClient, PaginatedResponse } from './client';

export interface CorrelationRelationship {
  id: string;
  source_event_id: string;
  target_event_id: string;
  relationship_type: string;
  reason: string;
  rule_version: string;
  evidence: Record<string, any>;
  created_at: string;
  correlation_score: number;
}

export interface CorrelationGroup {
  id: string;
  created_at: string;
  updated_at: string;
  status: 'ACTIVE' | 'RESOLVED' | 'CLOSED';
  event_count: int;
  primary_source_ip: string | null;
  primary_destination_ip: string | null;
  correlation_types: string[];
  correlation_score: number;
  reason_codes: string[];
  attack_stages: string[];
  highest_stage: string | null;
}

type int = number;

export interface CorrelationGroupDetail extends CorrelationGroup {
  event_ids: string[];
  relationships: CorrelationRelationship[];
  first_event_time: string | null;
  last_event_time: string | null;
  metadata: Record<string, any>;
}

export interface CorrelationFilters {
  limit?: number;
  offset?: number;
  status?: string;
  source_ip?: string;
}

export const correlationsApi = {
  list: async (filters: CorrelationFilters = {}): Promise<PaginatedResponse<CorrelationGroup>> => {
    const response = await apiClient.get<PaginatedResponse<CorrelationGroup>>('/correlations', {
      params: filters,
    });
    return response.data;
  },

  get: async (groupId: string): Promise<CorrelationGroupDetail> => {
    const response = await apiClient.get<CorrelationGroupDetail>(`/correlations/${groupId}`);
    return response.data;
  },

  close: async (groupId: string): Promise<CorrelationGroup> => {
    const response = await apiClient.post<CorrelationGroup>(`/correlations/${groupId}/close`);
    return response.data;
  },

  getRelationships: async (groupId: string): Promise<CorrelationRelationship[]> => {
    const response = await apiClient.get<CorrelationRelationship[]>(`/correlations/${groupId}/relationships`);
    return response.data;
  },
};
