// Shared TypeScript types matching backend schemas

export interface User {
  id: string;
  username: string;
  email: string;
  role: 'ANALYST' | 'ADMINISTRATOR' | 'SERVICE';
  is_active: boolean;
  created_at: string;
  updated_at: string;
  last_login_at: string | null;
  is_locked: boolean;
}

export interface SecurityEvent {
  event_id: string;
  event_timestamp: string;
  created_at: string;
  event_type: string;
  source_ip: string | null;
  destination_ip: string | null;
  source_port: number | null;
  destination_port: number | null;
  protocol: string | null;
  detector: string;
  detection_method: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  confidence: number;
  attack_category: string | null;
  attack_technique: string | null;
  description: string;
  evidence: Record<string, any> | null;
  provenance: Record<string, any>;
  correlation_id: string | null;
  raw_metadata: Record<string, any> | null;
}

export interface Incident {
  id: string;
  incident_id: string;
  status: 'NEW' | 'OPEN' | 'INVESTIGATING' | 'CONTAINED' | 'RESOLVED' | 'CLOSED' | 'FALSE_POSITIVE';
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  priority: 'LOW' | 'MEDIUM' | 'HIGH' | 'URGENT';
  incident_type: string;
  title: string;
  description: string;
  source_ip: string | null;
  destination_ip: string | null;
  first_seen: string | null;
  last_seen: string | null;
  created_at: string;
  updated_at: string;
  correlation_group_id: string | null;
  event_ids: string[];
  assigned_to: string | null;
  metadata: Record<string, any>;
}

export interface RiskAssessment {
  assessment_id: string;
  incident_id: string;
  risk_score: number;
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  confidence: number;
  reason_codes: string[];
  factors: RiskFactor[];
  rule_version: string;
  calculated_at: string;
  evidence_summary: Record<string, any>;
}

export interface RiskFactor {
  reason_code: string;
  weight: number;
  contribution: number;
  explanation: string;
  observed_value: any;
  threshold: any;
  metadata: Record<string, any>;
}

export interface DetectorStatus {
  name: string;
  version: string;
  enabled: boolean;
  type: string;
  description: string;
}

export interface MLStatus {
  initialized: boolean;
  model: {
    model_name: string;
    model_version: string;
    feature_schema_version: string;
    feature_count: number;
    class_labels: string[];
  } | null;
  config: Record<string, any>;
  flow_count: number;
}

export interface AuditLog {
  id: string;
  timestamp: string;
  actor_user_id: string | null;
  actor_type: string;
  actor_username: string | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  outcome: string;
  source_ip: string | null;
  request_id: string | null;
  details: Record<string, any>;
}

export interface AgentExecution {
  execution_id: string;
  agent_id: string;
  requesting_user_id: string;
  purpose: string;
  status: string;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  input_summary: string | null;
  output_summary: string | null;
  tool_calls: AgentToolCall[];
  error: string | null;
  metadata: Record<string, any>;
}

export interface AgentToolCall {
  tool_name: string;
  call_id: string;
  arguments: Record<string, any>;
  timestamp: string;
  result: {
    success: boolean;
    data?: Record<string, any>;
    error?: string;
  } | null;
}

export interface RealtimeEvent {
  event_type: string;
  event_id: string;
  timestamp: string;
  data: Record<string, any>;
}
