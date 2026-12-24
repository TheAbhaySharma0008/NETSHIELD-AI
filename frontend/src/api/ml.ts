import { apiClient } from './client';
import { MLStatus } from './types';

export const mlApi = {
  getStatus: async (): Promise<MLStatus> => {
    const response = await apiClient.get<MLStatus>('/ml/status');
    return response.data;
  },
};
