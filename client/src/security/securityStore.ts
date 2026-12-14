import { createSecurityIncidentThreads } from '@/lib/incidentCorrelation';
import { generateScenario, getAttackScenario, createSimulatedEvent } from './eventGenerator';
import { evaluateEvent, evaluateEvents } from './detectionEngine';
import { securityApi, type SecurityIncidentStatus } from './api';
import { DEMO_MODE } from '@/demo/config';
import type { DetectionResult, ScenarioRun, SecurityEvent, SecurityIncident, SecurityIncidentThread, SecurityStoreListener, SecurityStoreSnapshot } from './types';

const MAX_EVENTS = 500;
const MAX_DETECTIONS = 250;
const MAX_RUNS = 50;
const MAX_INCIDENT_THREADS = 100;
const MAX_INCIDENTS = 100;
const BACKEND_POLL_INTERVAL_MS = 10_000;
const DEMO_STORAGE_KEY = 'jarvis-public-demo-v1';
const severityRank = { info: 0, low: 1, medium: 2, high: 3, critical: 4 } as const;

function createId(prefix: string): string {
  return `${prefix}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
}
function isAbortError(error: unknown): boolean {
  return error instanceof Error && error.name === 'AbortError';
}

interface PersistedDemoState {
  events: SecurityEvent[];
  detections: DetectionResult[];
  incidents: SecurityIncident[];
  runs: ScenarioRun[];
}

export class SecurityStore {
  private events: SecurityEvent[] = [];
  private detections: DetectionResult[] = [];
  private incidentThreads: SecurityIncidentThread[] = [];
  private incidents: SecurityIncident[] = [];
  private runs: ScenarioRun[] = [];
  private listeners = new Set<SecurityStoreListener>();
  private activeController: AbortController | null = null;
  private pollingTimer: ReturnType<typeof setInterval> | null = null;
  private simulationRunning = false;
  private backendOnline = false;

  constructor() {
    if (DEMO_MODE) this.restoreDemoState();
  }

  getSnapshot(): SecurityStoreSnapshot {
    return {
      events: [...this.events],
      detections: [...this.detections],
      incidentThreads: [...this.incidentThreads],
      incidents: [...this.incidents],
      runs: [...this.runs],
      isSimulationRunning: this.simulationRunning,
      backendOnline: this.backendOnline,
    };
  }

  subscribe(listener: SecurityStoreListener): () => void {
    this.listeners.add(listener);
    listener(this.getSnapshot());
    return () => this.listeners.delete(listener);
  }

  async connectBackend(): Promise<boolean> {
    if (DEMO_MODE) return false;
    try {
      await securityApi.health();
      await this.hydrateFromBackend();
      this.backendOnline = true;
      this.emit();
      return true;
    } catch {
      this.backendOnline = false;
      this.emit();
      return false;
    }
  }

  startBackendPolling(): void {
    if (DEMO_MODE || this.pollingTimer) return;
    void this.connectBackend();
    this.pollingTimer = setInterval(() => void this.hydrateFromBackend(), BACKEND_POLL_INTERVAL_MS);
  }

  stopBackendPolling(): void {
    if (!this.pollingTimer) return;
    clearInterval(this.pollingTimer);
    this.pollingTimer = null;
  }

  async hydrateFromBackend(): Promise<void> {
    if (DEMO_MODE) { this.restoreDemoState(); this.emit(); return; }
    try {
      const snapshot = await securityApi.snapshot();
      this.events = snapshot.events.slice(0, MAX_EVENTS);
      this.detections = snapshot.detections.slice(0, MAX_DETECTIONS);
      this.incidents = snapshot.incidents.slice(0, MAX_INCIDENTS);
      this.rebuildIncidentThreads();
      this.backendOnline = true;
      this.emit();
    } catch {
      this.backendOnline = false;
      this.emit();
    }
  }

  async updateIncidentStatus(id: string, status: SecurityIncidentStatus): Promise<SecurityIncident> {
    if (DEMO_MODE) {
      const existing = this.incidents.find((incident) => incident.id === id);
      if (!existing) throw new Error('Incident not found in demo data.');
      const updated: SecurityIncident = {
        ...existing,
        status,
        updatedAt: new Date().toISOString(),
        ...(status === 'resolved' ? { resolvedAt: new Date().toISOString() } : { resolvedAt: undefined }),
      };
      this.incidents = this.incidents.map((incident) => incident.id === id ? updated : incident);
      this.emit();
      return updated;
    }
    const updated = await securityApi.updateIncidentStatus(id, status);
    this.incidents = this.incidents.map((incident) => incident.id === id ? updated : incident);
    this.backendOnline = true;
    this.emit();
    return updated;
  }

  async updateIncidentAssignee(id: string, assignee: string): Promise<SecurityIncident> {
    if (DEMO_MODE) {
      const existing = this.incidents.find((incident) => incident.id === id);
      if (!existing) throw new Error('Incident not found in demo data.');
      const updated = { ...existing, assignee, updatedAt: new Date().toISOString() };
      this.incidents = this.incidents.map((incident) => incident.id === id ? updated : incident);
      this.emit();
      return updated;
    }
    const updated = await securityApi.updateIncidentAssignee(id, assignee);
    this.incidents = this.incidents.map((incident) => incident.id === id ? updated : incident);
    this.backendOnline = true;
    this.emit();
    return updated;
  }

  ingestEvent(event: SecurityEvent): DetectionResult[] {
    this.events = [event, ...this.events.filter((existing) => existing.id !== event.id)].slice(0, MAX_EVENTS);
    const newDetections = evaluateEvent(event, this.events);
    const existingKeys = new Set(this.detections.map((detection) => `${detection.ruleId}:${detection.eventId}`));
    for (const detection of newDetections) {
      const key = `${detection.ruleId}:${detection.eventId}`;
      if (!existingKeys.has(key)) this.detections.unshift(detection);
    }
    this.detections = this.detections.slice(0, MAX_DETECTIONS);
    this.rebuildIncidentThreads();

    if (DEMO_MODE && newDetections.length > 0) this.upsertDemoIncident(event, newDetections);

    this.emit();
    if (!DEMO_MODE) {
      void securityApi.ingestEvent(event)
        .then(() => { this.backendOnline = true; void this.hydrateFromBackend(); })
        .catch(() => { this.backendOnline = false; this.emit(); });
    }
    return newDetections;
  }

  ingestEvents(events: SecurityEvent[]): DetectionResult[] {
    const detections: DetectionResult[] = [];
    for (const event of events) detections.push(...this.ingestEvent(event));
    return detections;
  }

  async runScenario(scenarioId: string): Promise<ScenarioRun> {
    if (this.simulationRunning) throw new Error('A security simulation is already running. Stop it before starting another.');
    if (!getAttackScenario(scenarioId)) throw new Error(`Unknown attack scenario: ${scenarioId}`);
    const controller = new AbortController();
    this.activeController = controller;
    this.simulationRunning = true;
    const run: ScenarioRun = { id: createId('run'), scenarioId, startedAt: new Date().toISOString(), eventIds: [] };
    this.runs = [run, ...this.runs].slice(0, MAX_RUNS);
    this.emit();
    try {
      await generateScenario({
        scenarioId,
        signal: controller.signal,
        onEvent: (event) => {
          run.eventIds.push(event.id);
          this.ingestEvent(event);
        },
      });
      run.completedAt = new Date().toISOString();
      this.replaceRun(run);
      return { ...run, eventIds: [...run.eventIds] };
    } catch (error) {
      if (!isAbortError(error)) throw error;
      run.completedAt = new Date().toISOString();
      this.replaceRun(run);
      return { ...run, eventIds: [...run.eventIds] };
    } finally {
      if (this.activeController === controller) {
        this.activeController = null;
        this.simulationRunning = false;
        this.emit();
      }
    }
  }

  stopSimulation(): void {
    this.activeController?.abort();
  }

  clearEvents(): void {
    this.events = [];
    this.detections = [];
    this.incidentThreads = [];
    this.incidents = [];
    this.emit();
  }

  clearRuns(): void {
    this.runs = [];
    this.emit();
  }

  reset(): void {
    this.stopSimulation();
    if (DEMO_MODE) {
      this.seedDemoData();
      return;
    }
    this.events = [];
    this.detections = [];
    this.incidentThreads = [];
    this.incidents = [];
    this.runs = [];
    this.emit();
  }

  private restoreDemoState(): void {
    try {
      const raw = window.localStorage.getItem(DEMO_STORAGE_KEY);
      if (raw) {
        const saved = JSON.parse(raw) as PersistedDemoState;
        if (Array.isArray(saved.events) && Array.isArray(saved.detections) && Array.isArray(saved.incidents)) {
          this.events = saved.events.slice(0, MAX_EVENTS);
          this.detections = saved.detections.slice(0, MAX_DETECTIONS);
          this.incidents = saved.incidents.slice(0, MAX_INCIDENTS);
          this.runs = Array.isArray(saved.runs) ? saved.runs.slice(0, MAX_RUNS) : [];
          this.rebuildIncidentThreads();
          return;
        }
      }
    } catch {
      // If browser storage is unavailable or malformed, start with fresh sample data.
    }
    this.seedDemoData();
  }

  private seedDemoData(): void {
    const now = Date.now();
    const events = getDemoScenarios().flatMap((scenario) =>
      scenario.events.map((template) =>
        createSimulatedEvent(
          template.event,
          scenario.id,
          new Date(now - 45 * 60_000 + template.offsetMs).toISOString(),
        ),
      ),
    );
    this.events = events.sort((a, b) => b.timestamp.localeCompare(a.timestamp)).slice(0, MAX_EVENTS);
    this.detections = evaluateEvents(this.events).slice(0, MAX_DETECTIONS);
    this.incidents = getDemoScenarios().map((scenario, index) => {
      const scenarioEvents = this.events.filter((event) => event.scenarioId === scenario.id);
      const eventIds = scenarioEvents.map((event) => event.id);
      const scenarioDetections = this.detections.filter((detection) => eventIds.includes(detection.eventId));
      const highest = scenarioEvents.reduce<SecurityIncident['severity']>(
        (value, event) => severityRank[event.severity] > severityRank[value] ? event.severity : value,
        'info',
      );
      const createdAt = scenarioEvents[scenarioEvents.length - 1]?.timestamp ?? new Date(now).toISOString();
      const updatedAt = scenarioEvents[0]?.timestamp ?? createdAt;
      const status: SecurityIncidentStatus = index === 0 ? 'open' : index === 1 ? 'investigating' : index === 2 ? 'resolved' : 'open';
      return {
        id: `demo-incident-${scenario.id}`,
        title: scenario.name,
        severity: highest,
        status,
        eventIds,
        detectionIds: scenarioDetections.map((detection) => detection.id),
        assignee: index === 1 ? 'SOC Analyst' : undefined,
        createdAt,
        updatedAt,
        ...(status === 'resolved' ? { resolvedAt: updatedAt } : {}),
      };
    }).filter((incident) => incident.detectionIds.length > 0).slice(0, MAX_INCIDENTS);
    this.runs = [];
    this.rebuildIncidentThreads();
    this.emit();
  }

  private upsertDemoIncident(event: SecurityEvent, detections: DetectionResult[]): void {
    const scenarioKey = event.scenarioId ?? event.hostname ?? event.id;
    const id = `demo-incident-${scenarioKey}`;
    const existing = this.incidents.find((incident) => incident.id === id);
    const eventIds = Array.from(new Set([...(existing?.eventIds ?? []), event.id]));
    const detectionIds = Array.from(new Set([...(existing?.detectionIds ?? []), ...detections.map((detection) => detection.id)]));
    const severity = detections.reduce<SecurityIncident['severity']>(
      (value, detection) => severityRank[detection.severity] > severityRank[value] ? detection.severity : value,
      existing?.severity ?? 'info',
    );
    const updated: SecurityIncident = existing
      ? { ...existing, eventIds, detectionIds, severity, updatedAt: event.timestamp }
      : {
          id,
          title: getAttackScenario(event.scenarioId ?? '')?.name ?? 'Suspicious security activity',
          severity,
          status: 'open',
          eventIds,
          detectionIds,
          createdAt: event.timestamp,
          updatedAt: event.timestamp,
        };
    this.incidents = [updated, ...this.incidents.filter((incident) => incident.id !== id)].slice(0, MAX_INCIDENTS);
  }

  private rebuildIncidentThreads(): void {
    this.incidentThreads = createSecurityIncidentThreads(this.events).slice(0, MAX_INCIDENT_THREADS);
  }

  private replaceRun(run: ScenarioRun): void {
    this.runs = this.runs.map((existing) => existing.id === run.id ? { ...run, eventIds: [...run.eventIds] } : existing);
    this.emit();
  }

  private emit(): void {
    if (DEMO_MODE) {
      try {
        const saved: PersistedDemoState = {
          events: this.events,
          detections: this.detections,
          incidents: this.incidents,
          runs: this.runs,
        };
        window.localStorage.setItem(DEMO_STORAGE_KEY, JSON.stringify(saved));
      } catch {
        // The demo remains usable for the current session if storage is disabled.
      }
    }
    const snapshot = this.getSnapshot();
    this.listeners.forEach((listener) => listener(snapshot));
  }
}

function getDemoScenarios() {
  return ['ssh-brute-force', 'powershell-execution', 'data-exfiltration', 'malware-detection']
    .map((id) => getAttackScenario(id))
    .filter((scenario): scenario is NonNullable<typeof scenario> => Boolean(scenario));
}

export const securityStore = new SecurityStore();
