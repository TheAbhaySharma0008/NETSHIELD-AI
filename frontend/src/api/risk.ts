import { apiClient } from './client';
import { RiskAssessment } from './types';

export const riskApi = {
  get: async (incidentId: string): Promise<RiskAssessment> => {
    const response = await apiClient.get<RiskAssessment>(`/risk/${incidentId}`);
    return response.data;
  },

  getHistory: async (incidentId: string, limit: number = 10): Promise<RiskAssessment[]> => {
    const response = await apiClient.get<any>(`/risk/${incidentId}/history`, {
      params: { limit },
    });
    if (Array.isArray(response.data)) {
      return response.data;
    }
    if (response.data && Array.isArray(response.data.history)) {
      return response.data.history;
    }
    return [];
  },

  recalculate: async (incidentId: string): Promise<RiskAssessment> => {
    const response = await apiClient.post<RiskAssessment>(`/risk/${incidentId}/calculate`);
    return response.data;
  },
};
