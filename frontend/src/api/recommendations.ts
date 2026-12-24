import { apiClient } from './client';

export interface ResponseRecommendation {
  id: string;
  incident_id: string | null;
  execution_id: string | null;
  action: string;
  reason: string;
  severity: string;
  confidence: number;
  requires_human_approval: boolean;
  policy_status: string;
  approval_status: 'PENDING' | 'APPROVED' | 'REJECTED' | string;
  metadata: Record<string, any> | null;
  created_at: string;
  reviewed_at?: string | null;
  reviewed_by?: string | null;
  review_notes?: string | null;
}

interface ListResponse {
  items: ResponseRecommendation[];
  total?: number;
}

export const recommendationsApi = {
  pending: async (limit = 100): Promise<ListResponse> => {
    const r = await apiClient.get<ListResponse>('/response-recommendations/pending', { params: { limit } });
    return r.data;
  },
  forIncident: async (incidentId: string): Promise<ListResponse> => {
    const r = await apiClient.get<ListResponse>(`/response-recommendations/incident/${incidentId}`);
    return r.data;
  },
  statistics: async (): Promise<{ total: number; pending: number; approved: number; rejected: number }> => {
    const r = await apiClient.get('/response-recommendations/statistics');
    return r.data;
  },
  approve: async (id: string, notes?: string) => {
    const r = await apiClient.post(`/response-recommendations/${id}/approve`, { decision: 'APPROVED', notes });
    return r.data;
  },
  reject: async (id: string, notes?: string) => {
    const r = await apiClient.post(`/response-recommendations/${id}/reject`, { decision: 'REJECTED', notes });
    return r.data;
  },
};
