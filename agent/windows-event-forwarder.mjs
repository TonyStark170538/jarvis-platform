#!/usr/bin/env node

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import os from 'node:os';
import crypto from 'node:crypto';

const execFileAsync = promisify(execFile);
const API_URL = (process.env.JARVIS_API_URL ?? '').replace(/\/$/, '');
const API_KEY = process.env.JARVIS_AGENT_API_KEY ?? '';
const INTERVAL_MS = Math.max(15_000, Number(process.env.JARVIS_EVENT_INTERVAL_MS ?? 30_000));
const LOOKBACK_MINUTES = Math.max(1, Number(process.env.JARVIS_EVENT_LOOKBACK_MINUTES ?? 2));
const hostname = os.hostname();
const agentId = process.env.JARVIS_AGENT_ID ?? `${hostname}-${crypto.randomUUID().slice(0, 8)}`;
let newestRecordId = 0;

if (process.platform !== 'win32') {
  console.error('J.A.R.V.I.S. Windows Event Log collector must run on Windows.');
  process.exit(1);
}
if (!API_URL || !API_KEY) {
  console.error('Set JARVIS_API_URL and JARVIS_AGENT_API_KEY before starting the collector.');
  process.exit(1);
}

async function queryWindowsEvents() {
  const filter = `*[System[(EventID=4624 or EventID=4625 or EventID=4688 or EventID=7045) and TimeCreated[timediff(@SystemTime) <= ${LOOKBACK_MINUTES * 60 * 1000}]]]`;
  const script = `Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4688} -MaxEvents 100 | ConvertTo-Json -Depth 4 -Compress`;
  const serviceScript = `Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045} -MaxEvents 30 | ConvertTo-Json -Depth 4 -Compress`;
  const results = [];
  for (const command of [script, serviceScript]) {
    try {
      const { stdout } = await execFileAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', command], { windowsHide: true, maxBuffer: 4 * 1024 * 1024 });
      if (!stdout.trim()) continue;
      const parsed = JSON.parse(stdout);
      results.push(...(Array.isArray(parsed) ? parsed : [parsed]));
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      if (!message.includes('No events were found')) console.error(`[J.A.R.V.I.S.] event query failed: ${message.slice(0, 300)}`);
    }
  }
  return results;
}

function mapEvent(raw) {
  const id = Number(raw?.Id ?? 0);
  const recordId = Number(raw?.RecordId ?? 0);
  const time = raw?.TimeCreated ?? new Date().toISOString();
  const titleById = { 4624: 'Windows successful logon', 4625: 'Windows failed logon', 4688: 'Windows process creation', 7045: 'Windows service installation' };
  const severityById = { 4624: 'info', 4625: 'medium', 4688: 'info', 7045: 'high' };
  const typeById = { 4624: 'authentication', 4625: 'authentication', 4688: 'process', 7045: 'system' };
  return {
    id: `win-${hostname}-${recordId || crypto.randomUUID()}`,
    timestamp: new Date(time).toISOString(),
    type: typeById[id] ?? 'system',
    source: 'endpoint',
    sourceSystem: 'windows-event-log',
    title: titleById[id] ?? `Windows Event ${id}`,
    description: `Windows Event Log ${id} recorded on ${hostname}.`,
    severity: severityById[id] ?? 'info',
    hostname,
    metadata: { agentId, eventId: id, recordId, provider: raw?.ProviderName ?? 'unknown', logName: raw?.LogName ?? 'Security', message: String(raw?.Message ?? '').slice(0, 4000) },
  };
}

async function sendEvent(event) {
  const response = await fetch(`${API_URL}/api/agent/events`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-JARVIS-Agent-Key': API_KEY }, body: JSON.stringify(event) });
  if (!response.ok) throw new Error(`API returned ${response.status}`);
  return response.json();
}

async function tick() {
  try {
    const rawEvents = await queryWindowsEvents();
    let sent = 0;
    for (const raw of rawEvents.sort((a, b) => Number(a.RecordId ?? 0) - Number(b.RecordId ?? 0))) {
      const recordId = Number(raw?.RecordId ?? 0);
      if (recordId && recordId <= newestRecordId) continue;
      const result = await sendEvent(mapEvent(raw));
      newestRecordId = Math.max(newestRecordId, recordId);
      sent += 1;
      const detections = result?.data?.detections?.length ?? 0;
      if (detections) console.log(`[J.A.R.V.I.S.] Windows event ${raw.Id} generated ${detections} detection(s)`);
    }
    console.log(`[J.A.R.V.I.S.] Windows collector: ${sent} new event(s)`);
  } catch (error) {
    console.error(`[J.A.R.V.I.S.] collector failed: ${error instanceof Error ? error.message : String(error)}`);
  }
}

console.log(`[J.A.R.V.I.S.] Windows Event Log collector started for ${hostname}`);
console.log(`[J.A.R.V.I.S.] agent=${agentId} interval=${INTERVAL_MS}ms`);
await tick();
setInterval(tick, INTERVAL_MS);
