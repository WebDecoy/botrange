export interface Review {
  raw: string;
  hash: string;
  key: string;
  sample: boolean;
  id: string;
  origin: string;
  date: string;
  label: string;
  assessment: boolean;
  total?: number;
  observed: number;
  pct?: number;
  state: string;
  revision: string;
  environment: string;
  version: string;
  rows: Entry[];
  issues: Entry[];
  evidence: Entry[];
  actions: { title: string; text: string; ref: string }[];
  notes: string[];
  sources: { id: string; integrity: string; sha256: string }[];
  comparison?: Comparison;
  anomalies: string[];
  bundleIntegrity?: string;
  bundleAuthentication?: string;
  bundleIdentity?: string;
  historyManifest?: string;
}
export interface Comparison {
  comparable: boolean;
  reasons: string[];
  new: number;
  persistent: number;
  resolved: number;
  entries: { workflow_id: string; state: string; reason: string }[];
}
export interface Entry {
  id: string;
  name: string;
  state: string;
  summary: string;
  fields: [string, string][];
  details: unknown;
  refs: string[];
  group?: string;
}
interface Workflow {
  id: string;
  objective: string;
  state: string;
  expected_outcome: string;
  observed_outcome: string;
  owner: string;
  reason: string;
  evidence_refs: string[];
  policy_id: string;
}
interface Issue {
  id: string;
  workflow_id: string;
  operation: string;
  severity: string;
  bounded_impact: string;
  recommended_fix: string;
  retest_condition: string;
  evidence_confidence: string;
  evidence_refs: string[];
  policy: string;
  owner: string;
}
interface Cell {
  cell_id: string;
  scenario_id: string;
  runtime: string;
  controller: string;
  identity: string;
  posture: string;
  condition: { id: string };
  outcome: { state: string; reason: string; classification: string; business_effect: string; action: string };
}
type Task = { action: string; ref: string };
interface Assessment {
  assessment_id: string;
  generated_at: string;
  headline: { state: string };
  inputs: (Review['sources'][number] & { observed_origin?: string })[];
  coverage: { workflows: { observed: number; total?: number; percent?: number; total_known: boolean } };
  target: { revision: string; environment: string };
  tool_version: string;
  limitations: string[];
  comparison?: Comparison;
  workflows: Workflow[];
  unique_issues: Issue[];
  evidence: { id: string; kind: string; integrity: string; source_id: string }[];
  observations: {
    id: string;
    workflow_id: string;
    confirmation: string;
    evidence_refs: string[];
    business_outcome_reason: string;
    execution: string;
  }[];
  actions: { product_remediation: Task[]; assessment_gaps: Task[]; tooling_defects: Task[] };
  integrity_errors: string[];
  tooling_failures: { symptom: string; category: string }[];
  ci_policy?: {
    policy_id: string;
    blocked: boolean;
    workflows: {
      workflow_id: string;
      state: string;
      exception: boolean;
      exception_owner?: string;
      exception_justification?: string;
      exception_expires_at?: string;
      reason: string;
    }[];
  };
}
interface Matrix {
  run_id: string;
  generated_at: string;
  scoring_version: string;
  coverage: { planned: number; observed: number; missing: number; invalid_run: number };
  cell_matrix: Cell[];
  findings: {
    fingerprint: string;
    summary: string;
    scenario_id: string;
    severity: string;
    cell_id: string;
  }[];
  limitations: string[];
}
interface HistoryRecord {
  schema: 'botrange-history-record.v1';
  id: string;
  position: string;
  state: string;
  reason: string;
}
export function words(value: string | undefined) {
  return (value || 'Unknown').replaceAll('_', ' ').replace(/^./, (c) => c.toUpperCase());
}
export function tone(state: string) {
  switch (state) {
    case 'passing':
    case 'resolved':
    case 'observed':
    case 'expected_behavior':
    case 'complete_coverage':
    case 'verified':
      return 'good';
    case 'medium':
    case 'inconclusive':
    case 'partial_coverage':
    case 'coverage_lost':
    case 'unsigned_evidence':
      return 'warn';
    case 'critical':
    case 'high':
    case 'confirmed_weakness':
    case 'invalid_run':
    case 'adapter_error':
    case 'target_error':
    case 'new':
    case 'persistent':
    case 'integrity_failure':
    case 'untrusted':
    case 'incompatible':
      return 'bad';
    case 'low':
    case 'assessed':
      return 'info';
    default:
      return '';
  }
}
function assessment(a: Assessment) {
  const c = a.coverage.workflows;
  const tasks = (title: string, items: Task[]) => items.map((t) => ({ title, text: t.action, ref: t.ref }));
  const observations = new Map<string, Assessment['observations']>();
  for (const o of a.observations)
    for (const id of o.evidence_refs ?? []) {
      if (!observations.has(id)) observations.set(id, []);
      observations.get(id)!.push(o);
    }
  const issues: Entry[] = a.unique_issues.map((i) => ({
    id: i.id,
    name: i.operation,
    state: i.severity,
    summary: i.bounded_impact,
    group: i.workflow_id,
    details: i,
    refs: i.evidence_refs,
    fields: [
      ['Policy', i.policy],
      ['Recommended fix', i.recommended_fix],
      ['Retest condition', i.retest_condition],
      ['Confidence', words(i.evidence_confidence)],
      ['Owner', i.owner],
    ],
  }));
  const rows: Entry[] = a.workflows.map((w) => ({
    id: w.id,
    name: w.objective,
    state: w.state,
    summary: w.reason,
    details: w,
    refs: w.evidence_refs,
    fields: [
      ['Expected', words(w.expected_outcome)],
      ['Observed', words(w.observed_outcome)],
      ['Owner', w.owner],
      ['Policy', w.policy_id],
    ],
  }));
  const evidence: Entry[] = a.evidence.map((e) => {
    const obs = observations.get(e.id) ?? [];
    return {
      id: e.id,
      name: e.id,
      state: e.integrity,
      summary: words(e.kind),
      details: { evidence: e, observations: obs },
      refs: [],
      fields: [
        ['Source', e.source_id],
        ...obs.map(
          (o) =>
            [o.id, o.business_outcome_reason || words(o.confirmation) || words(o.execution)] as [
              string,
              string,
            ],
        ),
      ],
    };
  });
  return {
    id: a.assessment_id,
    assessment: true,
    origin:
      a.inputs.find((x) => x.observed_origin)?.observed_origin?.replace(/^https?:\/\//, '') ||
      a.assessment_id,
    date: a.generated_at,
    state: a.headline.state,
    revision: a.target.revision,
    environment: a.target.environment,
    version: a.tool_version,
    observed: c.observed,
    total: c.total_known ? c.total : undefined,
    pct: c.total_known ? c.percent : undefined,
    actions: [
      ...tasks('Remediation', a.actions.product_remediation),
      ...tasks('Coverage gap', a.actions.assessment_gaps),
      ...tasks('Tooling', a.actions.tooling_defects),
    ],
    notes: [
      ...a.limitations,
      ...(a.ci_policy
        ? [
            `CI policy ${a.ci_policy.policy_id}: ${a.ci_policy.blocked ? 'blocked' : 'satisfied'}.`,
            ...a.ci_policy.workflows.map(
              (w) =>
                `${w.workflow_id}: ${words(w.state)}${w.exception ? ` (scoped exception owned by ${w.exception_owner}; expires ${w.exception_expires_at}; ${w.exception_justification})` : ''}. ${w.reason}`,
            ),
          ]
        : []),
    ],
    issues,
    rows,
    evidence,
    sources: a.inputs,
    comparison: a.comparison,
    anomalies: [
      ...(a.integrity_errors || []),
      ...a.tooling_failures.map((t) => t.symptom || t.category || 'Tooling failure'),
    ],
  };
}
function matrix(m: Matrix) {
  const c = m.coverage;
  const rows: Entry[] = m.cell_matrix.map((cell) => ({
    id: cell.cell_id,
    name: cell.scenario_id,
    state: cell.outcome.state,
    summary: cell.outcome.reason || words(cell.outcome.business_effect),
    details: cell,
    refs: [],
    fields: [
      ['Runtime', cell.runtime],
      ['Controller', cell.controller],
      ['Identity', cell.identity],
      ['Condition', cell.condition.id],
      ['Posture', cell.posture],
      ['Classification', words(cell.outcome.classification)],
      ['Action', words(cell.outcome.action)],
      ['Effect', words(cell.outcome.business_effect)],
    ],
  }));
  const issues: Entry[] = m.findings.map((f) => ({
    id: f.fingerprint,
    name: f.scenario_id,
    state: f.severity,
    summary: f.summary,
    details: f,
    refs: [f.cell_id],
    fields: [],
  }));
  return {
    id: m.run_id,
    assessment: false,
    origin: 'Run ' + m.run_id,
    date: m.generated_at,
    state: c.invalid_run
      ? 'invalid_run'
      : c.missing
        ? 'missing'
        : c.observed === c.planned && c.planned
          ? 'complete_coverage'
          : 'partial_coverage',
    revision: m.scoring_version,
    environment: 'Report v1',
    version: m.scoring_version,
    observed: c.observed,
    total: c.planned,
    pct: c.planned ? Math.floor((c.observed * 100) / c.planned) : undefined,
    actions: [],
    notes: m.limitations,
    issues,
    rows,
    evidence: rows,
    sources: [],
    anomalies: [],
  };
}
function history(h: HistoryRecord) {
  return {
    id: h.id,
    assessment: false,
    origin: h.id,
    date: '',
    state: h.state,
    revision: h.position,
    environment: 'Saved workflow history',
    version: 'history.v1',
    observed: 0,
    actions: [],
    notes: [h.reason, 'This attempt remains independent and was not merged with another retry.'],
    issues: [],
    rows: [],
    evidence: [],
    sources: [],
    anomalies: [h.reason],
  };
}
export async function review(raw: string, sample = false): Promise<Review> {
  const hash = [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(raw)))]
    .map((n) => n.toString(16).padStart(2, '0'))
    .join('');
  const report = JSON.parse(raw);
  const data = report.schema === 'assessment.v1' ? assessment(report) : report.schema === 'botrange-history-record.v1' ? history(report) : matrix(report);
  return { ...data, raw, hash, key: hash, sample, label: data.origin + ' · ' + hash.slice(0, 8) };
}
