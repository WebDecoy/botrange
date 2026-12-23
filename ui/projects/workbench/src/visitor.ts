import { Component, computed, input, output, signal } from '@angular/core';
import { MatSelectModule } from '@angular/material/select';
import { MatButtonModule } from '@angular/material/button';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';

interface VisitTest {
  id: string;
  name: string;
}

interface VisitReport {
  detail?: string;
  session: {
    model: string;
    outcome: string;
    reason?: string;
    turns: { sequence: number; action: string }[];
    usage: { total_tokens: number };
  };
  statuses: number[] | null;
  target?: string;
  pages?: string[];
  findings?: string[];
  analysis?: string;
  test?: VisitTest;
  runs?: { test: VisitTest; outcome: string; statuses: number[] | null }[];
  next?: VisitTest & { by: 'model' | 'harness' };
}

@Component({
  selector: 'br-visitor',
  imports: [MatSelectModule, MatButtonModule, MatFormFieldModule, MatInputModule],
  templateUrl: './visitor.html',
  styleUrl: './visitor.scss',
})
export class VisitorView {
  readonly modelID = input.required<string>();
  readonly models = input.required<string[]>();
  readonly loadingModels = input.required<boolean>();
  readonly selectModel = output<string>();
  readonly csrf = input.required<string>();
  readonly visit = signal<VisitReport | null>(null);
  readonly error = signal('');
  readonly pending = signal<AbortController | null>(null);
  readonly cancelled = signal(false);
  readonly enteringID = signal(false);
  readonly custom = computed(() => this.enteringID() || !this.models().length ||
    (!!this.modelID() && !this.models().includes(this.modelID())));
  readonly activeModel = computed(() => this.modelID() || (!this.custom() && this.models().length === 1 ? this.models()[0] : ''));

  pick(id: string | null) {
    this.enteringID.set(id === null);
    this.selectModel.emit(id ?? '');
  }

  readonly actions: Record<string, string> = {
    catalog: 'Browse catalog', search: 'Search catalog', open_product: 'Open product', finish: 'Finish visit',
  };
  readonly outcomes: Record<string, string> = {
    completed: 'Visit complete', provider_error: 'Model error', turn_limit: 'Turn limit reached',
    token_limit: 'Token limit reached', timeout: 'Visit timed out', cancelled: 'Visit cancelled', action_error: 'The site did not answer an action',
  };

  async runVisitor(site = '', test = '') {
    const id = this.activeModel().trim();
    const url = site.trim();
    if (this.pending() || !id) return;
    this.selectModel.emit(id);
    this.visit.set(null);
    this.error.set('');
    this.cancelled.set(false);
    const controller = new AbortController();
    this.pending.set(controller);
    try {
      const response = await fetch('/api/ai-visitor', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF': this.csrf() },
        body: JSON.stringify(url ? (test ? { model: id, url, test } : { model: id, url }) : { model: id }),
        signal: controller.signal,
      });
      if (!response.ok) throw new Error((await response.text()).trim() || 'AI visitor unavailable.');
      this.visit.set(await response.json());
    } catch (error) {
      if (controller.signal.aborted) this.cancelled.set(true);
      else this.error.set(error instanceof Error ? error.message : 'Could not read the AI visit.');
    } finally {
      this.pending.set(null);
    }
  }
}
