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
import type {
  NewSecurityIoc,
  SecurityIncidentDetail,
  SecurityIncidentStatus,
  SecurityRepository,
  SecuritySnapshot,
} from '@/runtime/interfaces/SecurityRepository';

const DEMO_STORAGE_KEY = 'jarvis-public-demo-v1';
const DEMO_IOC_KEY = 'jarvis-public-demo-iocs-v1';
const DEMO_NOTES_KEY = 'jarvis-public-demo-notes-v1';

interface PersistedDemoState {
  events: SecurityEvent[];
  detections: DetectionResult[];
  incidents: SecurityIncident[];
  runs?: unknown[];
}

function readLocal<T>(key: string, fallback: T): T {
  try {
    const raw = window.localStorage.getItem(key);
    return raw ? (JSON.parse(raw) as T) : fallback;
  } catch {
    return fallback;
  }
}

function writeLocal<T>(key: string, value: T): void {
  try {
    window.localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // Keep the public demo usable for the current browser session.
  }
}

function readDemoState(): PersistedDemoState {
  return readLocal<PersistedDemoState>(DEMO_STORAGE_KEY, {
    events: [],
    detections: [],
    incidents: [],
  });
}

function readIocs(): SecurityIoc[] {
  return readLocal<SecurityIoc[]>(DEMO_IOC_KEY, []);
}

function readNotes(): SecurityIncidentNote[] {
  return readLocal<SecurityIncidentNote[]>(DEMO_NOTES_KEY, []);
}

function buildIncidentDetail(id: string): SecurityIncidentDetail {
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
    ...events.map((event) => ({
      timestamp: event.timestamp,
      kind: 'event' as const,
      id: event.id,
      title: event.title,
      severity: event.severity,
      mitreTechniques: event.mitreTechniques ?? [],
    })),
    ...detections.map((detection) => ({
      timestamp: detection.timestamp,
      kind: 'detection' as const,
      id: detection.id,
      title: detection.title,
      severity: detection.severity,
      mitreTechniques: detection.mitreTechniques,
    })),
  ].sort((a, b) => a.timestamp.localeCompare(b.timestamp));
  const reasons = Array.from(new Set([
    ...events.map((event) => event.hostname ? `Activity observed on ${event.hostname}` : ''),
    ...events.map((event) => event.scenarioId ? 'Events belong to the same simulated attack scenario' : ''),
    ...events.flatMap((event) => event.mitreTechniques ?? [])
      .map((technique) => `MITRE ATT&CK technique ${technique} observed`),
  ].filter(Boolean)));

  return {
    incident,
    events,
    detections,
    notes: readNotes().filter((note) => note.incidentId === id),
    activity: [],
    attackTechniques,
    timeline,
    correlation: {
      eventCount: events.length,
      detectionCount: detections.length,
      confidence: detections.length
        ? detections.reduce((sum, detection) => sum + detection.confidence, 0) / detections.length / 100
        : 0,
      reasons,
    },
  };
}

function buildIocContext(id: string): SecurityIocContext {
  const state = readDemoState();
  const manual = readIocs().find((ioc) => ioc.id === id);
  const [type, value] = id.split(':', 2);
  const observed = (() => {
    if (!type || !value) return null;
    const matches = state.events.filter((event) => {
      const values = [
        event.sourceIP,
        event.destinationIP,
        event.metadata?.domain,
        event.metadata?.url,
        event.metadata?.sha256,
        event.metadata?.sha1,
        event.metadata?.md5,
        event.metadata?.hash,
      ];
      return values.some((candidate) =>
        typeof candidate === 'string' && candidate.toLowerCase() === value.toLowerCase(),
      );
    });
    if (!matches.length) return null;
    const rank = { info: 1, low: 2, medium: 3, high: 4, critical: 5 };
    const severity = matches.reduce<SecuritySeverity>(
      (best, event) => rank[event.severity] > rank[best] ? event.severity : best,
      'info',
    );
    const lastSeen = matches.reduce(
      (latest, event) => event.timestamp > latest ? event.timestamp : latest,
      matches[0].timestamp,
    );
    return {
      id,
      type: type as SecurityIocType,
      value,
      severity,
      source: 'Simulated telemetry',
      tags: Array.from(new Set(matches.flatMap((event) => [
        ...(event.mitreTechniques ?? []),
        event.type,
      ]))),
      confidence: Math.min(99, 65 + matches.length * 5),
      createdAt: lastSeen,
      updatedAt: lastSeen,
    };
  })();

  const ioc = manual ?? observed;
  if (!ioc) throw new Error('Indicator not found in this demo session.');

  const normalizedValue = ioc.value.toLowerCase();
  const events = state.events.filter((event) => [
    event.sourceIP,
    event.destinationIP,
    event.metadata?.domain,
    event.metadata?.url,
    event.metadata?.sha256,
    event.metadata?.sha1,
    event.metadata?.md5,
    event.metadata?.hash,
  ].some((candidate) =>
    typeof candidate === 'string' && candidate.toLowerCase() === normalizedValue,
  ));
  const eventIds = new Set(events.map((event) => event.id));
  const detections = state.detections.filter((detection) => eventIds.has(detection.eventId));
  const incidents = state.incidents.filter((incident) =>
    incident.eventIds.some((eventId) => eventIds.has(eventId)),
  );
  const attackTechniques = Array.from(new Set(events.flatMap((event) => event.mitreTechniques ?? [])));
  const matchReasons = events.length
    ? [
        `Indicator value matched ${events.length} simulated event(s)`,
        ...attackTechniques.map((technique) => `Associated with MITRE ATT&CK ${technique}`),
      ]
    : ['Manually added indicator; no matching telemetry yet.'];

  return {
    ioc,
    events,
    detections,
    incidents,
    attackTechniques,
    firstSeen: events[events.length - 1]?.timestamp,
    lastSeen: events[0]?.timestamp,
    matchReasons,
  };
}

/**
 * Browser-local repository for the public demo.
 *
 * It intentionally reuses the established localStorage keys so existing
 * visitor data remains readable. Telemetry remains simulated; this adapter
 * does not collect host data or execute response actions.
 */
export class DemoSecurityRepository implements SecurityRepository {
  async getSnapshot(): Promise<SecuritySnapshot> {
    const state = readDemoState();
    const devices = Array.from(new Set(
      state.events.flatMap((event) =>
        [event.hostname, event.sourceIP, event.destinationIP]
          .filter((value): value is string => Boolean(value)),
      ),
    ));
    return { ...state, devices, updatedAt: new Date().toISOString() };
  }

  async getIncidentDetail(id: string): Promise<SecurityIncidentDetail> {
    return buildIncidentDetail(id);
  }

  async updateIncidentStatus(
    id: string,
    status: SecurityIncidentStatus,
  ): Promise<SecurityIncident> {
    const state = readDemoState();
    const existing = state.incidents.find((incident) => incident.id === id);
    if (!existing) throw new Error('Incident not found in this demo session.');
    const now = new Date().toISOString();
    const updated: SecurityIncident = {
      ...existing,
      status,
      updatedAt: now,
      ...(status === 'resolved' ? { resolvedAt: now } : { resolvedAt: undefined }),
    };
    writeLocal(DEMO_STORAGE_KEY, {
      ...state,
      incidents: state.incidents.map((incident) => incident.id === id ? updated : incident),
    });
    return updated;
  }

  async updateIncidentAssignee(id: string, assignee: string): Promise<SecurityIncident> {
    const state = readDemoState();
    const existing = state.incidents.find((incident) => incident.id === id);
    if (!existing) throw new Error('Incident not found in this demo session.');
    const updated = { ...existing, assignee, updatedAt: new Date().toISOString() };
    writeLocal(DEMO_STORAGE_KEY, {
      ...state,
      incidents: state.incidents.map((incident) => incident.id === id ? updated : incident),
    });
    return updated;
  }

  async addIncidentNote(id: string, body: string): Promise<SecurityIncidentNote> {
    const note: SecurityIncidentNote = {
      id: `note-${Date.now()}`,
      incidentId: id,
      author: 'Public Demo Analyst',
      body,
      createdAt: new Date().toISOString(),
    };
    writeLocal(DEMO_NOTES_KEY, [...readNotes(), note]);
    return note;
  }

  async getIncidentNotes(id: string): Promise<SecurityIncidentNote[]> {
    return readNotes().filter((note) => note.incidentId === id);
  }

  async getIncidentActivity(_id: string): Promise<SecurityIncidentActivity[]> {
    return [];
  }

  async getIocs(): Promise<SecurityIoc[]> {
    return readIocs();
  }

  async getIocContext(id: string): Promise<SecurityIocContext> {
    return buildIocContext(id);
  }

  async addIoc(ioc: NewSecurityIoc): Promise<SecurityIoc> {
    const now = new Date().toISOString();
    const created: SecurityIoc = {
      id: `manual-${Date.now()}`,
      ...ioc,
      source: 'Manual demo entry',
      tags: ioc.tags ?? ['manual'],
      confidence: ioc.confidence ?? 50,
      createdAt: now,
      updatedAt: now,
    };
    writeLocal(DEMO_IOC_KEY, [...readIocs(), created]);
    return created;
  }

  async deleteIoc(id: string): Promise<SecurityIoc> {
    const existing = readIocs().find((ioc) => ioc.id === id);
    writeLocal(DEMO_IOC_KEY, readIocs().filter((ioc) => ioc.id !== id));
    if (!existing) throw new Error('Indicator not found.');
    return existing;
  }

  async persistEvent(event: SecurityEvent): Promise<void> {
    const state = readDemoState();
    const events = [event, ...state.events.filter((existing) => existing.id !== event.id)];
    writeLocal(DEMO_STORAGE_KEY, { ...state, events });
  }
}
