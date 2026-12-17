import { Component, computed, input, signal } from '@angular/core';
import { DatePipe } from '@angular/common';
import { MatButtonModule } from '@angular/material/button';
import { LucideDynamicIcon, LucideDownload, LucideLockKeyhole } from '@lucide/angular';

interface HistoryRun {
  file: string;
  recorded: string;
  deployment: string;
  suite: string;
  source: 'synthetic' | 'owner';
  policy_sha256: string;
  total: { pass: number; fail: number; inconclusive: number; untested: number };
  unresolved: number;
  comparison: 'baseline' | 'comparable' | 'suite_changed' | 'policy_changed' | 'source_changed';
  changes?: { regressions: number; recoveries: number; lost: number; restored: number };
}

export interface CoverageHistory {
  schema: 'coverage-history.v1';
  runs: HistoryRun[];
}

@Component({
  selector: 'br-history',
  imports: [DatePipe, MatButtonModule, LucideDynamicIcon],
  templateUrl: './history.html',
  styleUrl: './history.scss',
})
export class HistoryView {
  readonly history = input.required<CoverageHistory>();
  readonly runs = computed(() => this.history().runs.slice().reverse());
  readonly selected = signal(0);
  readonly current = computed(() => this.runs()[this.selected()]);
  readonly icon = { download: LucideDownload, local: LucideLockKeyhole };
  readonly comparison = {
    baseline: 'First record',
    comparable: 'Comparable',
    policy_changed: 'Policy changed',
    source_changed: 'Source changed',
    suite_changed: 'Suite changed',
  };

  download() {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([JSON.stringify(this.history(), null, 2)], { type: 'application/json' }));
    a.download = 'coverage-history.json';
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 30000);
  }
}
