export const APP_NAME = 'NetShield AI';
export const APP_DESCRIPTION = 'Cybersecurity Monitoring and Threat-Analysis Platform';

export const SEVERITY_LEVELS = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const;
export type SeverityLevel = (typeof SEVERITY_LEVELS)[number];

export const INCIDENT_STATUSES = [
  'NEW',
  'OPEN',
  'INVESTIGATING',
  'CONTAINED',
  'RESOLVED',
  'CLOSED',
  'FALSE_POSITIVE',
] as const;
export type IncidentStatus = (typeof INCIDENT_STATUSES)[number];

export const ATTACK_STAGES = [
  'RECONNAISSANCE',
  'INITIAL_ACCESS',
  'EXECUTION',
  'PERSISTENCE',
  'PRIVILEGE_ESCALATION',
  'DEFENSE_EVASION',
  'CREDENTIAL_ACCESS',
  'DISCOVERY',
  'LATERAL_MOVEMENT',
  'COLLECTION',
  'EXFILTRATION',
  'IMPACT',
] as const;
export type AttackStage = (typeof ATTACK_STAGES)[number];

export const USER_ROLES = ['ANALYST', 'ADMINISTRATOR', 'SERVICE'] as const;
export type UserRole = (typeof USER_ROLES)[number];
