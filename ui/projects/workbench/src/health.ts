import { Component, signal } from '@angular/core';
import { DatePipe } from '@angular/common';
import { MatButtonModule } from '@angular/material/button';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';
import { LucideActivity, LucideDynamicIcon, LucideGlobe, LucideClock3 } from '@lucide/angular';

type State = 'Operational' | 'Degraded' | 'Outage' | 'Unknown';
interface Reading {
  url: string;
  at: number;
  state: State;
  duration?: number;
  detail: string;
}

function feedUrl(raw: string) {
  const value = raw.trim();
  if (!/^https:\/\//i.test(value) || /[\\?#\s]/.test(value) || !URL.canParse(value)) return;
  const url = new URL(value);
  const host = url.hostname;
  if (
    url.username ||
    url.password ||
    url.port ||
    !host.includes('.') ||
    /(?:^|\.)(?:local|localhost|internal|home\.arpa|\d+)\.?$/i.test(host) ||
    !/\/(?:healthz?|status|[^/]+\.json)$/i.test(url.pathname)
  )
    return;
  return url.href;
}

// Read only a small published status document. Never render arbitrary response text.
async function readStatus(response: Response): Promise<State> {
  const type = response.headers.get('content-type')?.split(';')[0].trim().toLowerCase();
  if (!response.body || !type || !/^application\/(?:[\w.-]+\+)?json$/.test(type)) {
    await response.body?.cancel();
    return 'Unknown';
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let size = 0;
  let body = '';
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > 65536) {
      await reader.cancel();
      return 'Unknown';
    }
    body += decoder.decode(value, { stream: true });
  }
  let status: unknown;
  try {
    status = JSON.parse(body + decoder.decode())?.status;
  } catch {
    return 'Unknown';
  }
  if (status && typeof status === 'object' && 'indicator' in status) {
    switch (status.indicator) {
      case 'none':
        return response.ok ? 'Operational' : 'Unknown';
      case 'minor':
      case 'maintenance':
        return 'Degraded';
      case 'critical':
      case 'major':
        return 'Outage';
      default:
        return 'Unknown';
    }
  }
  if (typeof status !== 'string') return 'Unknown';
  switch (status.toLowerCase()) {
    case 'ok':
    case 'pass':
    case 'healthy':
    case 'up':
      return response.ok ? 'Operational' : 'Unknown';
    case 'warn':
    case 'degraded':
    case 'maintenance':
      return 'Degraded';
    case 'fail':
    case 'unhealthy':
    case 'down':
      return 'Outage';
    default:
      return 'Unknown';
  }
}

@Component({
  selector: 'br-health',
  imports: [DatePipe, MatButtonModule, MatFormFieldModule, MatInputModule, LucideDynamicIcon],
  templateUrl: './health.html',
  styleUrl: './health.scss',
})
export class HealthView {
  readonly icon = { activity: LucideActivity, globe: LucideGlobe, clock: LucideClock3 };
  readonly tone = { Operational: 'good', Degraded: 'warn', Outage: 'bad', Unknown: '' };
  readonly example = 'https://www.githubstatus.com/api/v2/status.json';
  readonly recent = signal<Reading[]>([]);
  readonly pending = signal<AbortController | null>(null);
  readonly invalid = signal(false);
  readonly cancelled = signal(false);

  async check(raw: string) {
    if (this.pending()) return;
    const url = feedUrl(raw);
    this.invalid.set(!url);
    this.cancelled.set(false);
    if (!url) return;
    const controller = new AbortController();
    this.pending.set(controller);
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(10000)]);
    const start = performance.now();
    let state: State = 'Unknown';
    let detail = '';
    let duration: number | undefined;
    try {
      const response = await fetch(url, {
        mode: 'cors',
        credentials: 'omit',
        redirect: 'error',
        cache: 'no-store',
        referrerPolicy: 'no-referrer',
        signal,
        headers: { Accept: 'application/health+json, application/json' },
      });
      state = await readStatus(response);
      if (state === 'Unknown') {
        detail = 'No usable status. Check the JSON format and the published feed URL.';
      } else {
        duration = Math.round(performance.now() - start);
      }
    } catch {
      detail = signal.aborted
        ? 'No status received within 10 seconds.'
        : 'The browser could not read this feed. Check connectivity, redirects and cross-origin access (CORS).';
    } finally {
      this.pending.set(null);
    }
    if (controller.signal.aborted) {
      this.cancelled.set(true);
      return;
    }
    const result = { url, at: Date.now(), state, duration, detail };
    this.recent.update((rows) => [result, ...rows].slice(0, 20));
  }
}
