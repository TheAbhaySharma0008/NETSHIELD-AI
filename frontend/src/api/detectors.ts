import { apiClient } from './client';
import { DetectorStatus } from './types';

export const detectorsApi = {
  list: async (): Promise<DetectorStatus[]> => {
    const response = await apiClient.get<any>('/detectors');
    if (Array.isArray(response.data)) {
      return response.data;
    }
    if (response.data && Array.isArray(response.data.items)) {
      return response.data.items;
    }
    return [];
  },

  get: async (detectorId: string): Promise<DetectorStatus> => {
    const response = await apiClient.get<DetectorStatus>(`/detectors/${detectorId}`);
    return response.data;
  },
};
