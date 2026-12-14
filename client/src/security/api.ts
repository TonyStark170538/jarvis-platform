import type { DetectionResult, SecurityEvent, SecurityIncident, SecurityIncidentActivity, SecurityIncidentNote, SecurityIoc, SecurityIocType, SecuritySeverity, SecurityIocContext } from './types';
import { DEMO_MODE } from '@/demo/config';

const API_BASE_URL = (import.meta.env.VITE_API_URL ?? '').replace(/\/$/, '');
const DEMO_STORAGE_KEY = 'jarvis-public-demo-v1';
const DEMO_IOC_KEY = 'jarvis-public-demo-iocs-v1';
const DEMO_NOTES_KEY = 'jarvis-public-demo-notes-v1';

export type SecurityIncidentStatus = 'open' | 'investigating' | 'resolved';
export interface SecurityApiHealth { success: boolean; service: string; status: string; database?: string; }
export interface SecurityIncidentDetail {
  incident: SecurityIncident;
  events: SecurityEvent[];
  detections: DetectionResult[];
  notes: SecurityIncidentNote[];
  activity: SecurityIncidentActivity[];
  attackTechniques: string[];
  timeline: Array<{ timestamp: string; kind: 'event' | 'detection'; id: string; title: string; severity: SecurityIncident['severity']; mitreTechniques: string[] }>;
  correlation: { eventCount: number; detectionCount: number; confidence: number; reasons: string[] };
}
export interface SecuritySnapshot { events: SecurityEvent[]; detections: DetectionResult[]; incidents: SecurityIncident[]; devices: string[]; updatedAt: string; }
interface ApiEnvelope<T> { success: boolean; data: T; error?: string; }
interface IngestResponse { event: SecurityEvent; detections: DetectionResult[]; incidents: SecurityIncident[]; ingestionId: string; }

function readLocal<T>(key: string, fallback: T): T {
  try {
    const raw = window.localStorage.getItem(key);
    return raw ? JSON.parse(raw) as T : fallback;
  } catch {
    return fallback;
  }
}
function writeLocal<T>(key: string, value: T): void {
  try { window.localStorage.setItem(key, JSON.stringify(value)); } catch { /* Keep current-session demo usable. */ }
}
function readDemoState() {
  return readLocal<{ events: SecurityEvent[]; detections: DetectionResult[]; incidents: SecurityIncident[] }>(
    DEMO_STORAGE_KEY, { events: [], detections: [], incidents: [] },
  );
}
function demoSnapshot(): SecuritySnapshot {
  const state = readDemoState();
  const devices = Array.from(new Set(state.events.flatMap((event) => [event.hostname, event.sourceIP, event.destinationIP].filter((value): value is string => Boolean(value)))));
  return { ...state, devices, updatedAt: new Date().toISOString() };
}
function demoIocs(): SecurityIoc[] {
  return readLocal<SecurityIoc[]>(DEMO_IOC_KEY, []);
}
function demoNotes(): SecurityIncidentNote[] {
  return readLocal<SecurityIncidentNote[]>(DEMO_NOTES_KEY, []);
}
function localIncidentDetail(id: string): SecurityIncidentDetail {
  const state = readDemoState();
  const incident = state.incidents.find((item) => item.id === id);
  if (!incident) throw new Error('Incident not found in this demo session.');
  const events = state.events.filter((event) => incident.eventIds.includes(event.id));
  const detections = state.detections.filter((detection) => incident.detectionIds.includes(detection.id));
  const attackTechniques = Array.from(new Set([
    ...events.flatMap((event) => event.mitreTechniques ?? []),
    ...detections.flatMap((detection) => detection.mitreTechniques),
  ]));
  const timeline = [
    ...events.map((event) => ({ timestamp: event.timestamp, kind: 'event' as const, id: event.id, title: event.title, severity: event.severity, mitreTechniques: event.mitreTechniques ?? [] })),
    ...detections.map((detection) => ({ timestamp: detection.timestamp, kind: 'detection' as const, id: detection.id, title: detection.title, severity: detection.severity, mitreTechniques: detection.mitreTechniques })),
  ].sort((a, b) => a.timestamp.localeCompare(b.timestamp));
  const reasons = Array.from(new Set([
    ...events.map((event) => event.hostname ? `Activity observed on ${event.hostname}` : ''),
    ...events.map((event) => event.scenarioId ? 'Events belong to the same simulated attack scenario' : ''),
    ...events.flatMap((event) => event.mitreTechniques ?? []).map((technique) => `MITRE ATT&CK technique ${technique} observed`),
  ].filter(Boolean)));
  const notes = demoNotes().filter((note) => note.incidentId === id);
  return {
    incident, events, detections, notes, activity: [],
    attackTechniques,
    timeline,
    correlation: {
      eventCount: events.length,
      detectionCount: detections.length,
      confidence: detections.length ? detections.reduce((sum, detection) => sum + detection.confidence, 0) / detections.length / 100 : 0,
      reasons,
    },
  };
}
function localIocContext(id: string): SecurityIocContext {
  const state = readDemoState();
  const manual = demoIocs().find((ioc) => ioc.id === id);
  const observed = (() => {
    const [type, value] = id.split(':', 2);
    if (!type || !value) return null;
    const matches = state.events.filter((event) => {
      const values = [event.sourceIP, event.destinationIP, event.metadata?.domain, event.metadata?.url, event.metadata?.sha256, event.metadata?.sha1, event.metadata?.md5, event.metadata?.hash];
      return values.some((candidate) => typeof candidate === 'string' && candidate.toLowerCase() === value.toLowerCase());
    });
    if (!matches.length) return null;
    const rank = { info: 1, low: 2, medium: 3, high: 4, critical: 5 };
    const severity = matches.reduce<SecuritySeverity>((best, event) => rank[event.severity] > rank[best] ? event.severity : best, 'info');
    const lastSeen = matches.reduce((latest, event) => event.timestamp > latest ? event.timestamp : latest, matches[0].timestamp);
    return { id, type: type as SecurityIocType, value, severity, source: 'Simulated telemetry', tags: Array.from(new Set(matches.flatMap((event) => [...(event.mitreTechniques ?? []), event.type]))), confidence: Math.min(99, 65 + matches.length * 5), createdAt: lastSeen, updatedAt: lastSeen };
  })();
  const ioc = manual ?? observed;
  if (!ioc) throw new Error('Indicator not found in this demo session.');
  const values = [ioc.value.toLowerCase()];
  const events = state.events.filter((event) => [event.sourceIP, event.destinationIP, event.metadata?.domain, event.metadata?.url, event.metadata?.sha256, event.metadata?.sha1, event.metadata?.md5, event.metadata?.hash].some((candidate) => typeof candidate === 'string' && values.includes(candidate.toLowerCase())));
  const eventIds = new Set(events.map((event) => event.id));
  const detections = state.detections.filter((detection) => eventIds.has(detection.eventId));
  const incidents = state.incidents.filter((incident) => incident.eventIds.some((eventId) => eventIds.has(eventId)));
  const attackTechniques = Array.from(new Set(events.flatMap((event) => event.mitreTechniques ?? [])));
  const matchReasons = events.length ? [`Indicator value matched ${events.length} simulated event(s)`, ...attackTechniques.map((technique) => `Associated with MITRE ATT&CK ${technique}`)] : ['Manually added indicator; no matching telemetry yet.'];
  return { ioc, events, detections, incidents, attackTechniques, firstSeen: events[events.length - 1]?.timestamp, lastSeen: events[0]?.timestamp, matchReasons };
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE_URL}${path}`, { ...init, credentials: 'include', headers: { 'Content-Type': 'application/json', ...(init?.headers ?? {}) } });
  const payload = (await response.json().catch(() => null)) as ApiEnvelope<T> | { error?: string } | null;
  if (!response.ok) throw new Error(payload?.error || `J.A.R.V.I.S. API request failed (${response.status})`);
  if (!payload || !('success' in payload) || !payload.success || !('data' in payload)) throw new Error('J.A.R.V.I.S. API returned an invalid response');
  return payload.data;
}
const actorHeaders = () => ({ 'X-JARVIS-Actor': 'SOC Analyst' });

export const securityApi = {
  health: (): Promise<SecurityApiHealth> => DEMO_MODE ? Promise.resolve({ success: true, service: 'jarvis-demo', status: 'demo' }) : request('/api/security/health'),
  snapshot: (): Promise<SecuritySnapshot> => DEMO_MODE ? Promise.resolve(demoSnapshot()) : request('/api/security/snapshot'),
  events: (): Promise<SecurityEvent[]> => DEMO_MODE ? Promise.resolve(demoSnapshot().events) : request('/api/security/events'),
  detections: (): Promise<DetectionResult[]> => DEMO_MODE ? Promise.resolve(demoSnapshot().detections) : request('/api/security/detections'),
  incidents: (): Promise<SecurityIncident[]> => DEMO_MODE ? Promise.resolve(demoSnapshot().incidents) : request('/api/security/incidents'),
  incidentDetail: (id: string): Promise<SecurityIncidentDetail> => DEMO_MODE ? Promise.resolve(localIncidentDetail(id)) : request(`/api/security/incidents/${encodeURIComponent(id)}`),
  updateIncidentStatus: (id: string, status: SecurityIncidentStatus): Promise<SecurityIncident> => DEMO_MODE ? Promise.reject(new Error('Use the local security store to update demo incidents.')) : request(`/api/security/incidents/${encodeURIComponent(id)}/status`, { method: 'PATCH', headers: actorHeaders(), body: JSON.stringify({ status }) }),
  updateIncidentAssignee: (id: string, assignee: string): Promise<SecurityIncident> => {
    if (DEMO_MODE) {
      const state = readDemoState();
      const existing = state.incidents.find((incident) => incident.id === id);
      if (!existing) return Promise.reject(new Error('Incident not found in this demo session.'));
      const updated = { ...existing, assignee, updatedAt: new Date().toISOString() };
      writeLocal(DEMO_STORAGE_KEY, { ...state, incidents: state.incidents.map((incident) => incident.id === id ? updated : incident) });
      return Promise.resolve(updated);
    }
    return request(`/api/security/incidents/${encodeURIComponent(id)}/assignee`, { method: 'PATCH', headers: actorHeaders(), body: JSON.stringify({ assignee }) });
  },
  addIncidentNote: (id: string, body: string): Promise<SecurityIncidentNote> => {
    if (DEMO_MODE) {
      const note: SecurityIncidentNote = { id: `note-${Date.now()}`, incidentId: id, author: 'Public Demo Analyst', body, createdAt: new Date().toISOString() };
      writeLocal(DEMO_NOTES_KEY, [...demoNotes(), note]);
      return Promise.resolve(note);
    }
    return request(`/api/security/incidents/${encodeURIComponent(id)}/notes`, { method: 'POST', headers: actorHeaders(), body: JSON.stringify({ body }) });
  },
  incidentNotes: (id: string): Promise<SecurityIncidentNote[]> => DEMO_MODE ? Promise.resolve(demoNotes().filter((note) => note.incidentId === id)) : request(`/api/security/incidents/${encodeURIComponent(id)}/notes`),
  incidentActivity: (id: string): Promise<SecurityIncidentActivity[]> => DEMO_MODE ? Promise.resolve([]) : request(`/api/security/incidents/${encodeURIComponent(id)}/activity`),
  iocs: (): Promise<SecurityIoc[]> => DEMO_MODE ? Promise.resolve(demoIocs()) : request('/api/security/iocs'),
  iocContext: (id: string): Promise<SecurityIocContext> => DEMO_MODE ? Promise.resolve(localIocContext(id)) : request(`/api/security/iocs/${encodeURIComponent(id)}/context`),
  addIoc: (ioc: { type: SecurityIocType; value: string; severity: SecuritySeverity; tags?: string[]; confidence?: number }): Promise<SecurityIoc> => {
    if (DEMO_MODE) {
      const now = new Date().toISOString();
      const created: SecurityIoc = { id: `manual-${Date.now()}`, ...ioc, source: 'Manual demo entry', tags: ioc.tags ?? ['manual'], confidence: ioc.confidence ?? 50, createdAt: now, updatedAt: now };
      writeLocal(DEMO_IOC_KEY, [...demoIocs(), created]);
      return Promise.resolve(created);
    }
    return request('/api/security/iocs', { method: 'POST', headers: actorHeaders(), body: JSON.stringify(ioc) });
  },
  deleteIoc: (id: string): Promise<SecurityIoc> => {
    if (DEMO_MODE) {
      const existing = demoIocs().find((ioc) => ioc.id === id);
      writeLocal(DEMO_IOC_KEY, demoIocs().filter((ioc) => ioc.id !== id));
      return existing ? Promise.resolve(existing) : Promise.reject(new Error('Indicator not found.'));
    }
    return request(`/api/security/iocs/${encodeURIComponent(id)}`, { method: 'DELETE', headers: actorHeaders() });
  },
  ingestEvent: (event: SecurityEvent): Promise<IngestResponse> => DEMO_MODE
    ? Promise.resolve({ event, detections: [], incidents: [], ingestionId: `demo-${event.id}` })
    : request('/api/security/events', { method: 'POST', body: JSON.stringify(event) }),
};
export function isApiConfigured() { return DEMO_MODE || Boolean(API_BASE_URL); }
