import { Component, computed, DestroyRef, inject, input, linkedSignal, output, signal } from '@angular/core';
import { DatePipe } from '@angular/common';
import { MatButtonModule } from '@angular/material/button';
import { words } from './report';

interface Selection {
  action_id: string;
  account_alias: string;
  variant_id: string;
}
interface Expectation {
  outcome: string;
  statuses: number[];
  json_field: string;
  equals: string;
  confusing_success: boolean;
}
interface Observation {
  id: string;
  status: number;
  expected_behavior: Expectation;
  observed_behavior: string;
  evaluation: string;
  explanation: string;
  context: {text: string; redacted: boolean; truncated: boolean};
  evidence_refs: string[];
}
interface Finding {
  id: string;
  state: string;
  title: string;
  severity: string;
  expected_behavior: string;
  observed_behavior: string;
  remediation: string;
  evidence_refs: string[];
  reproduction_evidence_refs: string[];
}
export interface Investigation {
  investigation_id: string;
  profile_id: string;
  profile_sha256: string;
  target: {origin: string; source: string; revision: string};
  provider: {model: string; provider: string};
  objective: string;
  state: string;
  started_at: string;
  finished_at: string;
  plan: {sequence: number; kind: string; selection: Selection; explanation: string}[];
  policy_decisions: {sequence: number; reason: string; proposal: {hypothesis: string; expected: string}}[];
  tool_activity: {sequence: number; policy_state: string; execution: string; observation_id?: string}[];
  observations: Observation[];
  evidence: {id: string; path: string; sha256: string}[];
  findings: Finding[];
  coverage_gaps: string[];
  limitations: string[];
}

function timeline(r: Investigation | null) {
  if (!r) return [];
  const policy = new Map(r.policy_decisions.map(p => [p.sequence, p]));
  const tools = new Map(r.tool_activity.map(t => [t.sequence, t]));
  const observations = new Map(r.observations.map(o => [o.id, o]));
  const evidence = new Map(r.evidence.map(e => [e.id, e]));
  const counts = new Map<string, number>();
  return [...r.plan].sort((a, b) => a.sequence - b.sequence).map(plan => {
    const {action_id, account_alias, variant_id} = plan.selection;
    const key = [action_id, account_alias, variant_id, plan.kind].join('/');
    const count = (counts.get(key) ?? 0) + 1;
    counts.set(key, count);
    const tool = tools.get(plan.sequence)!;
    const observation = observations.get(tool.observation_id ?? '');
    return {key: key + '/' + count, plan, policy: policy.get(plan.sequence)!, tool, observation,
      evidence: observation?.evidence_refs.map(id => evidence.get(id)!) ?? []};
  });
}

function expectationKey(e: Expectation) {
  return JSON.stringify([e.outcome, [...e.statuses].sort((a, b) => a - b), e.json_field, e.equals, e.confusing_success]);
}

type Step = ReturnType<typeof timeline>[number];
function comparison(a?: Step, b?: Step) {
  if (!a) return 'Only in retest';
  if (!b) return 'Missing from retest';
  if (!a.observation || !b.observation) return 'Missing response';
  const earlier = a.observation, later = b.observation;
  if (expectationKey(earlier.expected_behavior) !== expectationKey(later.expected_behavior)) return 'Expectation changed';
  if ([earlier.evaluation, later.evaluation].includes('inconclusive')) return 'Inconclusive';
  if (earlier.evaluation === 'deviated' && later.evaluation === 'matched') return 'Now meets expectation';
  if (later.evaluation === 'deviated') return earlier.evaluation === 'deviated' ? 'Still deviates' : 'New deviation';
  return 'Still meets expectation';
}

@Component({
  selector: 'br-investigation',
  imports: [DatePipe, MatButtonModule],
  templateUrl: './investigation.html',
  styleUrl: './investigation.scss',
})
export class InvestigationView {
  readonly baseline = input.required<Investigation | null>();
  readonly retest = input.required<Investigation | null>();
  readonly csrf = input.required<string>();
  readonly importBaseline = output<void>();
  readonly replaceRetest = output<Investigation>();
  readonly words = words;
  readonly loading = signal(false);
  readonly error = linkedSignal(() => { this.baseline(); return ''; });
  readonly side = linkedSignal<'baseline' | 'retest'>(() => { this.baseline(); return 'baseline'; });
  readonly run = computed(() => this.side() === 'retest' ? this.retest() : this.baseline());
  readonly originalSteps = computed(() => timeline(this.baseline()));
  readonly laterSteps = computed(() => timeline(this.retest()));
  readonly steps = computed(() => this.side() === 'retest' ? this.laterSteps() : this.originalSteps());
  readonly position = linkedSignal(() => { this.steps(); return 0; });
  readonly step = computed(() => this.steps()[this.position()]);
  readonly evidenceSteps = computed(() => {
    const positions = new Map<string, number>();
    this.steps().forEach((s, i) => s.evidence.forEach(e => positions.set(e.id, i)));
    return positions;
  });

  inspectEvidence(position: number) {
    this.position.set(position);
    document.getElementById('decision-title')?.focus();
  }

  readonly comparisons = computed(() => {
    const original = new Map(this.originalSteps().map(s => [s.key, s]));
    const later = new Map(this.laterSteps().map(s => [s.key, s]));
    return [...new Set([...original.keys(), ...later.keys()])].map(key => {
      const a = original.get(key), b = later.get(key);
      return {key, plan: (a ?? b)!.plan, a, b, outcome: comparison(a, b)};
    });
  });
  private readonly destroy = inject(DestroyRef);

  async importRetest(input: HTMLInputElement) {
    const file = input.files?.[0];
    const base = this.baseline();
    input.value = '';
    if (!file || !base || this.loading()) return;
    this.loading.set(true);
    this.error.set('');
    try {
      if (file.size > 16 * 1024 * 1024) throw Error('Choose a JSON file of 16 MiB or less.');
      const response = await fetch('/api/investigation', {method: 'POST',
        headers: {'Content-Type': 'application/json', 'X-CSRF': this.csrf()}, body: file});
      if (response.status === 403) throw Error('Session unavailable. Open a fresh workbench link.');
      if (!response.ok) throw Error('Invalid investigation. Check the schema and recorded evidence links.');
      const later: Investigation = JSON.parse(await file.text());
      if (new URL(base.target.origin).origin !== new URL(later.target.origin).origin ||
          base.target.source !== later.target.source || base.profile_id !== later.profile_id)
        throw Error('Choose a retest with the same target origin, source and profile ID.');
      if (base.investigation_id === later.investigation_id || Date.parse(later.started_at) < Date.parse(base.finished_at))
        throw Error('Choose a distinct run recorded after the baseline finished.');
      if (!this.destroy.destroyed && this.baseline() === base) this.replaceRetest.emit(later);
    } catch (e) {
      if (this.baseline() === base) this.error.set(e instanceof Error ? e.message : 'Could not read the retest file.');
    } finally {
      this.loading.set(false);
    }
  }
}
