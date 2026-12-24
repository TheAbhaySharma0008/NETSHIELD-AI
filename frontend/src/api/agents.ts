import { apiClient } from './client';
import { AgentExecution } from './types';

export interface AgentInvestigateRequest {
  purpose: string;
  incident_id?: string;
  event_id?: string;
  query?: string;
  context?: Record<string, any>;
}

export interface AgentInvestigateResponse {
  execution_id: string;
  summary: string;
  findings: any[];
  evidence: any[];
  risk_context: any | null;
  recommended_next_steps: string[];
  confidence: number;
  tool_calls: any[];
  limitations: string[];
  status: string;
}

export const agentsApi = {
  investigate: async (request: AgentInvestigateRequest): Promise<AgentInvestigateResponse> => {
    const response = await apiClient.post<AgentInvestigateResponse>('/agents/investigate', request);
    return response.data;
  },

  getExecution: async (executionId: string): Promise<AgentExecution> => {
    const response = await apiClient.get<AgentExecution>(`/agents/executions/${executionId}`);
    return response.data;
  },

  listExecutions: async (limit: number = 50, offset: number = 0): Promise<{
    items: AgentExecution[];
    total: number;
    limit: number;
    offset: number;
  }> => {
    const response = await apiClient.get('/agents/executions', {
      params: { limit, offset },
    });
    return response.data;
  },

  listTools: async (): Promise<{ items: any[] }> => {
    const response = await apiClient.get('/agents/tools');
    return response.data;
  },

  getStatus: async (): Promise<any> => {
    const response = await apiClient.get('/agents/status');
    return response.data;
  },
};
