import type {
  DetectionResult,
  SecurityEvent,
  SecurityIncident,
  SecurityIncidentActivity,
  SecurityIncidentNote,
  SecurityIoc,
  SecurityIocContext,
  SecurityIocType,
  SecuritySeverity,
} from '@/security/types';

/**
 * Persistence boundary for J.A.R.V.I.S.
 *
 * The application/security logic depends on this contract rather than on
 * browser storage, HTTP, or desktop-specific APIs. Each runtime can provide
 * its own implementation:
 * - Web demo: browser-local persistence with simulated telemetry.
 * - Desktop: local SQLite persistence and authorized local telemetry.
 *
 * This interface deliberately contains data operations only. It does not
 * grant permission to collect telemetry or perform response actions.
 */
export type SecurityIncidentStatus = 'open' | 'investigating' | 'resolved';

export interface SecuritySnapshot {
  events: SecurityEvent[];
  detections: DetectionResult[];
  incidents: SecurityIncident[];
  devices: string[];
  updatedAt: string;
}

export interface SecurityIncidentDetail {
  incident: SecurityIncident;
  events: SecurityEvent[];
  detections: DetectionResult[];
  notes: SecurityIncidentNote[];
  activity: SecurityIncidentActivity[];
  attackTechniques: string[];
  timeline: Array<{
    timestamp: string;
    kind: 'event' | 'detection';
    id: string;
    title: string;
    severity: SecurityIncident['severity'];
    mitreTechniques: string[];
  }>;
  correlation: {
    eventCount: number;
    detectionCount: number;
    confidence: number;
    reasons: string[];
  };
}

export interface NewSecurityIoc {
  type: SecurityIocType;
  value: string;
  severity: SecuritySeverity;
  tags?: string[];
  confidence?: number;
}

export interface SecurityRepository {
  getSnapshot(): Promise<SecuritySnapshot>;
  getIncidentDetail(id: string): Promise<SecurityIncidentDetail>;
  updateIncidentStatus(id: string, status: SecurityIncidentStatus): Promise<SecurityIncident>;
  updateIncidentAssignee(id: string, assignee: string): Promise<SecurityIncident>;
  addIncidentNote(id: string, body: string): Promise<SecurityIncidentNote>;
  getIncidentNotes(id: string): Promise<SecurityIncidentNote[]>;
  getIncidentActivity(id: string): Promise<SecurityIncidentActivity[]>;
  getIocs(): Promise<SecurityIoc[]>;
  getIocContext(id: string): Promise<SecurityIocContext>;
  addIoc(ioc: NewSecurityIoc): Promise<SecurityIoc>;
  deleteIoc(id: string): Promise<SecurityIoc>;
  persistEvent(event: SecurityEvent): Promise<void>;
}
