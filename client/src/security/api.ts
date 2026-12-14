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
} from './types';
import { DEMO_MODE } from '@/demo/config';
import { DemoSecurityRepository } from '@/runtime/adapters/demo/DemoSecurityRepository';
import type {
  SecurityIncidentDetail,
  SecurityIncidentStatus,
  SecuritySnapshot,
} from '@/runtime/interfaces/SecurityRepository';

export type { SecurityIncidentDetail, SecurityIncidentStatus, SecuritySnapshot };

export interface SecurityApiHealth {
  success: boolean;
  service: string;
  status: string;
  database?: string;
}

interface ApiEnvelope<T> {
  success: boolean;
  data: T;
  error?: string;
}

interface IngestResponse {
  event: SecurityEvent;
  detections: DetectionResult[];
  incidents: SecurityIncident[];
  ingestionId: string;
}

const API_BASE_URL = (import.meta.env.VITE_API_URL ?? '').replace(/\/$/, '');
const demoRepository = new DemoSecurityRepository();

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE_URL}${path}`, {
    ...init,
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', ...(init?.headers ?? {}) },
  });
  const payload = (await response.json().catch(() => null)) as
    | ApiEnvelope<T>
    | { error?: string }
    | null;
  if (!response.ok) {
    throw new Error(payload?.error || `J.A.R.V.I.S. API request failed (${response.status})`);
  }
  if (!payload || !('success' in payload) || !payload.success || !('data' in payload)) {
    throw new Error('J.A.R.V.I.S. API returned an invalid response');
  }
  return payload.data;
}

const actorHeaders = () => ({ 'X-JARVIS-Actor': 'SOC Analyst' });

export const securityApi = {
  health: (): Promise<SecurityApiHealth> => DEMO_MODE
    ? Promise.resolve({ success: true, service: 'jarvis-demo', status: 'demo' })
    : request('/api/security/health'),

  snapshot: (): Promise<SecuritySnapshot> => DEMO_MODE
    ? demoRepository.getSnapshot()
    : request('/api/security/snapshot'),

  events: async (): Promise<SecurityEvent[]> => DEMO_MODE
    ? (await demoRepository.getSnapshot()).events
    : request('/api/security/events'),

  detections: async (): Promise<DetectionResult[]> => DEMO_MODE
    ? (await demoRepository.getSnapshot()).detections
    : request('/api/security/detections'),

  incidents: async (): Promise<SecurityIncident[]> => DEMO_MODE
    ? (await demoRepository.getSnapshot()).incidents
    : request('/api/security/incidents'),

  incidentDetail: (id: string): Promise<SecurityIncidentDetail> => DEMO_MODE
    ? demoRepository.getIncidentDetail(id)
    : request(`/api/security/incidents/${encodeURIComponent(id)}`),

  updateIncidentStatus: (id: string, status: SecurityIncidentStatus): Promise<SecurityIncident> => DEMO_MODE
    ? demoRepository.updateIncidentStatus(id, status)
    : request(`/api/security/incidents/${encodeURIComponent(id)}/status`, {
        method: 'PATCH',
        headers: actorHeaders(),
        body: JSON.stringify({ status }),
      }),

  updateIncidentAssignee: (id: string, assignee: string): Promise<SecurityIncident> => DEMO_MODE
    ? demoRepository.updateIncidentAssignee(id, assignee)
    : request(`/api/security/incidents/${encodeURIComponent(id)}/assignee`, {
        method: 'PATCH',
        headers: actorHeaders(),
        body: JSON.stringify({ assignee }),
      }),

  addIncidentNote: (id: string, body: string): Promise<SecurityIncidentNote> => DEMO_MODE
    ? demoRepository.addIncidentNote(id, body)
    : request(`/api/security/incidents/${encodeURIComponent(id)}/notes`, {
        method: 'POST',
        headers: actorHeaders(),
        body: JSON.stringify({ body }),
      }),

  incidentNotes: (id: string): Promise<SecurityIncidentNote[]> => DEMO_MODE
    ? demoRepository.getIncidentNotes(id)
    : request(`/api/security/incidents/${encodeURIComponent(id)}/notes`),

  incidentActivity: (id: string): Promise<SecurityIncidentActivity[]> => DEMO_MODE
    ? demoRepository.getIncidentActivity(id)
    : request(`/api/security/incidents/${encodeURIComponent(id)}/activity`),

  iocs: (): Promise<SecurityIoc[]> => DEMO_MODE
    ? demoRepository.getIocs()
    : request('/api/security/iocs'),

  iocContext: (id: string): Promise<SecurityIocContext> => DEMO_MODE
    ? demoRepository.getIocContext(id)
    : request(`/api/security/iocs/${encodeURIComponent(id)}/context`),

  addIoc: (ioc: {
    type: SecurityIocType;
    value: string;
    severity: SecuritySeverity;
    tags?: string[];
    confidence?: number;
  }): Promise<SecurityIoc> => DEMO_MODE
    ? demoRepository.addIoc(ioc)
    : request('/api/security/iocs', {
        method: 'POST',
        headers: actorHeaders(),
        body: JSON.stringify(ioc),
      }),

  deleteIoc: (id: string): Promise<SecurityIoc> => DEMO_MODE
    ? demoRepository.deleteIoc(id)
    : request(`/api/security/iocs/${encodeURIComponent(id)}`, {
        method: 'DELETE',
        headers: actorHeaders(),
      }),

  ingestEvent: async (event: SecurityEvent): Promise<IngestResponse> => {
    if (DEMO_MODE) {
      await demoRepository.persistEvent(event);
      return { event, detections: [], incidents: [], ingestionId: `demo-${event.id}` };
    }
    return request('/api/security/events', {
      method: 'POST',
      body: JSON.stringify(event),
    });
  },
};

export function isApiConfigured() {
  return DEMO_MODE || Boolean(API_BASE_URL);
}
