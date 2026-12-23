import { Component, computed, signal, HostListener } from '@angular/core';
import { bootstrapApplication } from '@angular/platform-browser';
import { DatePipe, JsonPipe } from '@angular/common';
import { MatButtonModule } from '@angular/material/button';
import { MatSidenavModule } from '@angular/material/sidenav';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';
import { MatSelectModule } from '@angular/material/select';
import { MatCheckboxModule } from '@angular/material/checkbox';
import {
  LucideDynamicIcon,
  LucideLayoutDashboard,
  LucideShieldAlert,
  LucideFiles,
  LucideGitCompareArrows,
  LucideLayers,
  LucideLibrary,
  LucidePanelLeft,
  LucideUpload,
  LucideDownload,
  LucideChevronRight,
  LucideArrowRight,
  LucideClock3,
  LucideGitBranch,
  LucideLockKeyhole,
  LucideHardDrive,
  LucideFingerprint,
  LucideSearch,
  LucideCircleAlert,
  LucideFileJson,
  LucideArrowLeft,
  LucideCheck,
  LucideCopy,
  LucideCrosshair,
  LucideActivity,
  LucideCircleDashed,
  LucideCircleCheck,
  LucideChevronDown,
  LucideX,
  LucideListChecks,
  LucideGlobe,
  LucideInfo,
  LucideCpu,
} from '@lucide/angular';
import { InvestigationView, type Investigation } from './investigation';
import { VisitorView } from './visitor';
import { HealthView, type CheckMode } from './health';
import { HistoryView, type CoverageHistory } from './history';
import { review, words, tone, type Entry, type Review, type Comparison } from './report';

const icons = {
  overview: LucideLayoutDashboard,
  findings: LucideShieldAlert,
  evidence: LucideFiles,
  compare: LucideGitCompareArrows,
  workflows: LucideLayers,
  runs: LucideLibrary,
  nav: LucidePanelLeft,
  upload: LucideUpload,
  download: LucideDownload,
  next: LucideChevronRight,
  right: LucideArrowRight,
  clock: LucideClock3,
  revision: LucideGitBranch,
  lock: LucideLockKeyhole,
  disk: LucideHardDrive,
  fingerprint: LucideFingerprint,
  search: LucideSearch,
  alert: LucideCircleAlert,
  json: LucideFileJson,
  back: LucideArrowLeft,
  check: LucideCheck,
  copy: LucideCopy,
  target: LucideCrosshair,
  activity: LucideActivity,
  pending: LucideCircleDashed,
  done: LucideCircleCheck,
  down: LucideChevronDown,
  close: LucideX,
  actions: LucideListChecks,
  globe: LucideGlobe,
  info: LucideInfo,
  models: LucideCpu,
};
const reportPages = ['overview', 'findings', 'evidence', 'workflows', 'compare'] as const;
const pages = [...reportPages, 'runs', 'models', 'checks', 'investigations'] as const;
type Page = (typeof pages)[number];
const size = 30;

interface Catalog {
  provider: string;
  status: 'ready' | 'restricted' | 'unavailable';
  models: { id: string; kind: string; bytes: number }[];
}

interface LibraryItem {
  report: string;
  history_id?: string;
  history_position?: string;
  bundle_integrity?: string;
  bundle_authentication?: string;
  bundle_identity?: string;
  history_manifest?: string;
}

@Component({
  selector: 'br-workbench',
  standalone: true,
  imports: [
    HealthView,
    InvestigationView,
    VisitorView,
    HistoryView,
    MatButtonModule,
    MatSidenavModule,
    MatFormFieldModule,
    MatSelectModule,
    MatInputModule,
    MatCheckboxModule,
    LucideDynamicIcon,
    DatePipe,
    JsonPipe,
  ],
  templateUrl: './app.html',
})
class App {
  readonly icon = icons;
  readonly words = words;
  readonly tone = tone;
  readonly size = size;
  readonly nav = reportPages.filter(p => p !== 'overview');
  mobile = signal(matchMedia('(max-width: 48rem)').matches);
  sidebar = signal(!this.mobile());
  retest = signal<Investigation | null>(null);
  investigation = signal<Investigation | null>(null);
  checkMode = signal<CheckMode>('bot');
  checksOpened = signal(false);
  coverageHistory = signal<CoverageHistory | null>(null);
  library = signal<Review[]>([]);
  page = signal<Page>('overview');
  selected = signal(0);
  current = computed(() => this.library()[this.selected()]);
  detail = signal<Entry | null>(null);
  filter = signal('');
  state = signal('');
  offset = signal(0);
  rows = computed(() => {
    const r = this.current();
    if (!r) return [];
    switch (this.page()) {
      case 'findings':
        return r.issues;
      case 'evidence':
        return r.evidence;
      default:
        return r.rows;
    }
  });
  states = computed(() => [...new Set(this.rows().map((e) => e.state))]);
  filtered = computed(() => {
    const query = this.filter().trim().toLowerCase(),
      state = this.state();
    return this.rows().filter(
      (e) =>
        (!state || e.state === state) &&
        (!query ||
          [e.name, e.id, e.summary, e.state, ...e.fields.flat()].join(' ').toLowerCase().includes(query)),
    );
  });
  visible = computed(() => this.filtered().slice(this.offset(), this.offset() + size));
  baseline = signal('');
  revision = signal(false);
  comparison = signal<Comparison | null>(null);
  choices = computed(() =>
    this.library().filter(
      (r) => r.assessment && r.key !== this.current()?.key && r.hash !== this.current()?.hash,
    ),
  );
  ready = signal(false);
  error = signal('');
  busy = signal(false);
  copied = signal(false);
  catalogs = signal<Catalog[]>([]);
  checkingModels = signal(false);
  modelError = signal('');
  modelKey = signal('');
  customModel = signal('');
  models = computed(() =>
    this.catalogs().flatMap(({ provider, models }) =>
      models.map((m) => ({ ...m, provider, key: provider + ':' + m.id })),
    ),
  );
  visitorModels = computed(() => this.models().filter(m => m.provider === 'LM Studio' && m.kind === 'Language model').map(m => m.id));
  selectedModel = computed(() => this.models().find((m) => m.key === this.modelKey()));
  modelID = computed(() => this.selectedModel()?.id ?? this.customModel().trim());
  chooseModel(key: string, custom = '') {
    this.modelKey.set(key);
    this.customModel.set(custom);
    this.copied.set(false);
  }
  chooseVisitorModel(id: string) {
    const model = this.models().find(m => m.provider === 'LM Studio' && m.kind === 'Language model' && m.id === id);
    this.chooseModel(model?.key ?? '', model ? '' : id);
  }
  protected csrf = '';
  private request = 0;
  constructor() {
    void this.start();
  }
  private async api(path: string, body: BodyInit = '', code = '') {
    const response = await fetch('/api/' + path, {
      method: 'POST',
      headers: {
        'Content-Type': path === 'bundle' ? 'application/octet-stream' : 'application/json',
        'X-Bootstrap': code,
        'X-CSRF': this.csrf,
      },
      body,
    });
    if (!response.ok)
      throw Error(
        response.status === 403
          ? 'Session unavailable. Open a fresh one-time link from botrange ui.'
          : path === 'investigation' ? 'Invalid investigation. Check the schema and recorded evidence links.'
          : path === 'bundle'
            ? 'Could not verify the bundle. Check the download, contents and trusted key.'
            : 'Use a valid BotRange assessment.json or report.json. Check its schema and integrity.',
      );
    return response;
  }
  async start() {
    const fragment = location.hash.slice(1);
    try {
      if (fragment && !fragment.startsWith('/')) {
        // The one-time code can carry the page to start on.
        const [code, view] = fragment.split('/');
        history.replaceState(null, '', location.pathname + (view === 'health' ? '#/workspace/checks/health' : ''));
        await this.api('open', '', code);
      }
      const data: {
        csrf: string;
        library: LibraryItem[];
        coverageHistory?: CoverageHistory;
      } = await (await this.api('library')).json();
      if (data.coverageHistory) {
        this.coverageHistory.set(data.coverageHistory);
        document.title = 'Coverage history · BotRange';
        return;
      }
      this.csrf = data.csrf;
      this.library.set(await Promise.all(data.library.map((item) => this.parseItem(item))));
      this.restore();
      this.ready.set(true);
    } catch (e) {
      this.error.set((e as Error).message);
    }
  }
  @HostListener('window:resize') resize() {
    const m = matchMedia('(max-width: 48rem)').matches;
    if (m !== this.mobile()) {
      this.mobile.set(m);
      this.sidebar.set(!m);
    }
  }
  @HostListener('window:popstate') restore() {
    if (this.coverageHistory()) return;
    const [, key, p, d] = location.hash.split('/');
    const index = this.library().findIndex((r) => r.key === key);
    const legacyVisitor = p === 'visitor';
    const destination = legacyVisitor ? 'checks' : (pages as readonly string[]).includes(p) ? p as Page : 'overview';
    if (destination === 'checks') {
      this.checkMode.set(legacyVisitor || d === 'visitor' ? 'visitor' : d === 'health' ? 'health' : 'bot');
    }
    if (legacyVisitor) history.replaceState(null, '', '#/' + key + '/checks/visitor');
    this.open(
      destination,
      Math.max(0, index),
      Number(d),
      true,
    );
  }
  title(p: Page) {
    if (p === 'investigations') return 'Investigation review';
    if (p === 'checks') return 'Site checks';
    if (p === 'models') return 'Local models';
    return p === 'runs'
      ? 'Run library'
      : p === 'workflows' && !this.current()?.assessment
        ? 'Cell matrix'
        : words(p);
  }
  open(p: Page, index = this.selected(), item = NaN, restore = false) {
    if (!this.library()[index] && this.nav.some(reportPage => reportPage === p)) p = 'runs';
    this.page.set(p);
    this.selected.set(index);
    this.filter.set('');
    this.state.set('');
    this.offset.set(0);
    this.detail.set(this.rows()[item] ?? null);
    this.resetCompare();
    this.baseline.set(this.choices()[0]?.key ?? '');
    this.revision.set(false);
    this.error.set('');
    this.copied.set(false);
    if (this.mobile()) this.sidebar.set(false);
    if (p === 'checks') {
      this.checksOpened.set(true);
      this.loadCheckModels();
    }
    if (!restore) {
      const path = p === 'checks' ? this.checkPath() : p + (this.detail() ? '/' + item : '');
      history.pushState(null, '', '#/' + (this.current()?.key ?? 'workspace') + '/' + path);
    }
    requestAnimationFrame(() => {
      document.querySelector('mat-sidenav-content')?.scrollTo(0, 0);
      document.querySelector<HTMLElement>('br-health:not([hidden]) main, mat-sidenav-content > main')?.focus({ preventScroll: true });
    });
  }
  selectCheck(mode: CheckMode) {
    this.checkMode.set(mode);
    this.loadCheckModels();
    history.pushState(null, '', '#/' + (this.current()?.key ?? 'workspace') + '/' + this.checkPath());
  }
  private checkPath() {
    return 'checks/' + this.checkMode();
  }
  private loadCheckModels() {
    if (this.checkMode() === 'visitor' && !this.catalogs().length) void this.refreshModels();
  }
  openModels() {
    this.open('models');
    if (!this.catalogs().length) void this.refreshModels();
  }
  async refreshModels() {
    if (this.checkingModels()) return;
    this.checkingModels.set(true);
    this.modelError.set('');
    this.copied.set(false);
    try {
      this.catalogs.set(await (await this.api('models')).json());
      if (!this.selectedModel()) this.modelKey.set('');
    } catch {
      this.catalogs.set([]);
      this.modelKey.set('');
      this.modelError.set('Could not read local models. Try again or reopen the workbench.');
    } finally {
      this.checkingModels.set(false);
    }
  }
  inspect(e: Entry, p: Page = this.page()) {
    const r = this.current();
    const data = p === 'findings' ? r.issues : p === 'evidence' ? r.evidence : r.rows;
    this.open(p, this.selected(), data.indexOf(e));
  }
  related(e: Entry) {
    return this.current().evidence.filter((x) => e.refs?.includes(x.id));
  }
  relatedIssue(e: Entry) {
    return this.current().issues.find((i) => i.group === e.id);
  }
  jump(id: string) {
    const r = this.current();
    const i = r.issues.find((i) => i.id === id),
      w = r.rows.find((w) => w.id === id);
    if (i) this.inspect(i, 'findings');
    else if (w) this.inspect(w, 'workflows');
    else this.open('evidence');
  }
  resetCompare() {
    this.request++;
    this.comparison.set(null);
    this.busy.set(false);
  }
  async compare() {
    const a = this.choices().find((r) => r.key === this.baseline());
    if (!a) return;
    const token = ++this.request;
    this.busy.set(true);
    this.error.set('');
    try {
      const response = await this.api(
        'compare',
        JSON.stringify({
          baseline: a.raw,
          current: this.current().raw,
          sha: a.hash,
          revision: this.revision(),
        }),
      );
      const result = await response.json();
      if (token === this.request) this.comparison.set(result);
    } catch {
      if (token === this.request)
        this.error.set('Unable to compare. Check the report integrity and local session.');
    } finally {
      if (token === this.request) this.busy.set(false);
    }
  }
  private async parseItem(item: LibraryItem) {
    const r = await review(item.report);
    r.bundleIntegrity = item.bundle_integrity;
    r.bundleAuthentication = item.bundle_authentication;
    r.bundleIdentity = item.bundle_identity;
    r.historyManifest = item.history_manifest;
    if (item.history_id) {
      r.key = r.hash + ':history:' + encodeURIComponent(item.history_id);
      r.label = words(item.history_position) + ' · ' + item.history_id + ' · ' + r.hash.slice(0, 8);
    } else if (item.bundle_authentication) {
      r.key = r.hash + ':bundle:' + item.bundle_authentication + ':' + (item.bundle_identity || '');

    }
    return r;
  }
  importing = signal(false);
  async importFiles(input: HTMLInputElement) {
    const files = Array.from(input.files ?? []);
    input.value = '';
    if (!files.length || this.importing()) return;
    this.importing.set(true);
    try {
      const MiB = 1024 * 1024;
      const existing = this.library().filter((r) => !r.key.includes(':history:'));
      let bytes = existing.reduce((n, r) => n + new Blob([r.raw]).size, 0);

      const added: Review[] = [];
      for (const file of files) {
        const archive = /[.](brbundle|zip)$/i.test(file.name);
        if (file.size > (archive ? 64 : 16) * MiB)
          throw Error('Maximum file size is 64 MiB for bundles or 16 MiB for JSON.');
        let item: LibraryItem;
        if (archive) {
          item = await (await this.api('bundle', file)).json();
        } else {
          const raw = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(
            await file.arrayBuffer(),
          );
          const parsed = JSON.parse(raw);
          if (parsed?.schema === 'investigation.v1') {
            if (files.length !== 1) throw Error('Open one investigation, then use Import retest to compare a later run.');
            await this.api('investigation', raw);
            this.retest.set(null);
            this.investigation.set(parsed);
            this.open('investigations');
            return;
          }
          await this.api('check', raw);
          item = { report: raw };
        }
        if (existing.length + files.length > 20) throw Error('Open up to 20 standalone reports.');
        bytes += new Blob([item.report]).size;
        if (bytes > 48 * MiB) throw Error('Standalone reports must total 48 MiB or less.');
        added.push(await this.parseItem(item));
      }
      this.library.update((old) => Array.from(new Map([...old, ...added].map((r) => [r.key, r])).values()));
      this.open(
        'overview',
        this.library().findIndex((r) => r.key === added[0].key),
      );
    } catch (e) {
      this.error.set((e as Error).message);
    } finally {
      this.importing.set(false);
    }
  }
  download() {
    const r = this.current(),
      a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([r.raw], { type: 'application/json' }));
    a.download = (r.assessment ? 'assessment' : 'report') + '-' + r.hash.slice(0, 10) + '.json';
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 30000);
  }
  async copy(value = this.current().hash) {
    try {
      await navigator.clipboard.writeText(value);
      this.copied.set(true);
    } catch {
      this.error.set('Clipboard unavailable. Select the value to copy it manually.');
    }
  }
}
bootstrapApplication(App).catch(
  () => (document.body.textContent = 'The workbench could not start. Rebuild with make ui.'),
);
