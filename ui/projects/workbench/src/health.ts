import { Component, input, output, signal } from '@angular/core';
import { DatePipe } from '@angular/common';
import { MatButtonModule } from '@angular/material/button';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatButtonToggleModule } from '@angular/material/button-toggle';
import { MatInputModule } from '@angular/material/input';
import { LucideActivity, LucideDynamicIcon, LucideGlobe, LucideClock3 } from '@lucide/angular';

export type CheckMode = 'health' | 'bot' | 'visitor';

type State = 'Operational' | 'Degraded' | 'Outage' | 'Unknown';
interface BotReport {
  results: {
    target: string;
    exposure: string;
    reason?: string;
    probes: {
      probe: { id: string; name: string };
      skipped?: string;
      attempts: { outcome: string; reason: string }[] | null;
    }[];
  }[];
  notes: string[];
  limitation: string;
}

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

// The worker receives only the feed URL and has its own connection policy.
async function readFeed(url: string, signal: AbortSignal): Promise<State> {
  const worker = new Worker('/health-feed.js');
  try {
    return await new Promise<State>((resolve, reject) => {
      signal.addEventListener('abort', () => reject(signal.reason), { once: true });
      worker.onmessage = ({ data }) => data ? resolve(data) : reject(new Error('Feed unavailable'));
      worker.onerror = () => reject(new Error('Feed worker unavailable'));
      worker.postMessage(url);
    });
  } finally {
    worker.terminate();
  }
}

@Component({
  selector: 'br-health',
  imports: [MatButtonToggleModule, DatePipe, MatButtonModule, MatFormFieldModule, MatInputModule, LucideDynamicIcon],
  templateUrl: './health.html',
  styleUrl: './health.scss',
})
export class HealthView {
  readonly reviewInvestigation = output<void>();
  readonly csrf = input.required<string>();
  readonly mode = input.required<CheckMode>();
  readonly modeChange = output<CheckMode>();
  readonly report = signal<BotReport | null>(null);
  readonly botError = signal('');
  readonly icon = { activity: LucideActivity, globe: LucideGlobe, clock: LucideClock3 };
  readonly tone = { Operational: 'good', Degraded: 'warn', Outage: 'bad', Unknown: '' };
  readonly recent = signal<Reading[]>([]);
  readonly pending = signal<AbortController | null>(null);
  readonly invalid = signal(false);
  readonly cancelled = signal(false);

  async checkBot(raw: string) {
    if (this.pending()) return;
    this.cancelled.set(false);
    this.botError.set('');
    this.report.set(null);
    if (!raw.trim()) {
      this.botError.set('Enter a site URL.');
      return;
    }
    const controller = new AbortController();
    this.pending.set(controller);
    try {
      const response = await fetch('/api/bot-check', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF': this.csrf() },
        body: JSON.stringify({ url: raw.trim() }),
        signal: controller.signal,
      });
      if (!response.ok) {
        this.botError.set(response.status === 403
          ? 'Session unavailable. Open a fresh dashboard link.'
          : (await response.text()).trim() || 'The bot check could not finish.');
        return;
      }
      this.report.set(await response.json());
    } catch {
      if (controller.signal.aborted) this.cancelled.set(true);
      else this.botError.set('Could not read the bot check result. Check that the local dashboard is running.');
    } finally {
      this.pending.set(null);
    }
  }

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
      state = await readFeed(url, signal);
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
