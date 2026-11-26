import { useCallback, useEffect, useMemo, useState } from 'react';
import type { FormEvent } from 'react';

type Target = {
  id: string; name: string; baseUri: string;
  requestTimeoutMs?: number; maxResponseBytes?: number;
};
type Identity = {
  id: string; name: string; role: string; status: string;
  authenticationConfigured: boolean;
};
type Resource = {
  id: string; name: string; resourcePath: string;
  ownerIdentityId?: string; expectedSha256?: string;
};
type AccessPolicy = { id: string; role: string; canRead: boolean };
type Assessment = {
  id: string; targetName: string; status: string; modules: string[];
  progressCompleted: number; progressTotal: number; currentTest?: string; findingCount: number;
  createdAt: string; errorSummary?: string;
};
type Finding = {
  id: string; title: string; category: string; severity: string; status: string;
  affectedEndpoint: string; identityName?: string; confidence: number;
  explanation: string; potentialImpact: string; remediation: string;
};
type TestExecution = {
  id: string; module: string; status: string; testName: string;
  startedAt: string; completedAt?: string; errorSummary?: string;
};
type ShareAnalysis = {
  provider: string; recognized: boolean; expiresAt?: string; expired: boolean;
  scope?: string; permissions?: string; protocol?: string; overlyPermissive: boolean;
  observations: string[];
};
type Dashboard = {
  targetCount: number; assessmentCount: number; runningAssessments: number;
  completedAssessments: number; confirmedFindings: number; potentialFindings: number;
  totalTests: number; findingsBySeverity: Record<string, number>;
  recentAssessments: Assessment[];
};
type Page = 'dashboard' | 'targets' | 'identities' | 'resources' | 'assessments' | 'findings' | 'reports';
type ApiOptions = RequestInit & { authorization?: string };

const modules = [
  'AUTHENTICATION', 'IDOR_BOLA', 'ROLE_ACCESS', 'SHARING_LINK',
  'HTTP_DELIVERY', 'CACHE_ISOLATION', 'REDIRECTS', 'INFORMATION_DISCLOSURE',
];

export default function App() {
  const [authorization, setAuthorization] = useState('');
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [page, setPage] = useState<Page>('dashboard');
  const [dashboard, setDashboard] = useState<Dashboard | null>(null);
  const [targets, setTargets] = useState<Target[]>([]);
  const [identities, setIdentities] = useState<Identity[]>([]);
  const [resources, setResources] = useState<Resource[]>([]);
  const [assessments, setAssessments] = useState<Assessment[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [executions, setExecutions] = useState<TestExecution[]>([]);
  const [activeTarget, setActiveTarget] = useState('');
  const [activeAssessment, setActiveAssessment] = useState('');
  const [selectedIdentities, setSelectedIdentities] = useState<string[]>([]);
  const [selectedResources, setSelectedResources] = useState<string[]>([]);
  const [selectedModules, setSelectedModules] = useState<string[]>(['IDOR_BOLA', 'AUTHENTICATION']);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [notice, setNotice] = useState('');
  const [reportSignature, setReportSignature] = useState('');
  const [shareAnalysis, setShareAnalysis] = useState<ShareAnalysis | null>(null);

  const api = useCallback(async <T,>(path: string, options: ApiOptions = {}): Promise<T> => {
    const { authorization: requestedAuthorization, ...init } = options;
    const headers = new Headers(init.headers);
    if (requestedAuthorization || authorization) {
      headers.set('Authorization', requestedAuthorization || authorization);
    }
    if (init.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json');
    const response = await fetch(path, { ...init, headers });
    if (!response.ok) {
      const body = await response.text();
      throw new Error(body || `Request failed (${response.status})`);
    }
    if (response.status === 204) return undefined as T;
    return response.json() as Promise<T>;
  }, [authorization]);

  const refresh = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [overview, targetRows, assessmentRows] = await Promise.all([
        api<Dashboard>('/api/v1/dashboard'),
        api<Target[]>('/api/v1/targets'),
        api<Assessment[]>('/api/v1/assessments'),
      ]);
      setDashboard(overview);
      setTargets(targetRows);
      setAssessments(assessmentRows);
      if (!activeTarget && targetRows.length) setActiveTarget(targetRows[0].id);
      if (!activeAssessment && assessmentRows.length) setActiveAssessment(assessmentRows[0].id);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Could not load TraceGet data');
    } finally {
      setLoading(false);
    }
  }, [api, activeAssessment, activeTarget]);

  useEffect(() => {
    if (authorization) void refresh();
  }, [authorization, refresh]);

  const loadTargetData = useCallback(async () => {
    if (!activeTarget) {
      setIdentities([]);
      setResources([]);
      return;
    }
    try {
      const [identityRows, resourceRows] = await Promise.all([
        api<Identity[]>(`/api/v1/targets/${activeTarget}/identities`),
        api<Resource[]>(`/api/v1/targets/${activeTarget}/resources`),
      ]);
      setIdentities(identityRows);
      setResources(resourceRows);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Could not load target configuration');
    }
  }, [activeTarget, api]);

  useEffect(() => {
    if (authorization) void loadTargetData();
  }, [authorization, loadTargetData]);

  useEffect(() => {
    setSelectedIdentities([]);
    setSelectedResources([]);
  }, [activeTarget]);

  const loadFindings = useCallback(async () => {
    if (!activeAssessment) {
      setFindings([]);
      return;
    }
    try {
      setFindings(await api<Finding[]>(`/api/v1/assessments/${activeAssessment}/findings`));
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Could not load findings');
    }
  }, [activeAssessment, api]);

  useEffect(() => {
    if (authorization && (page === 'findings' || page === 'reports')) void loadFindings();
  }, [authorization, page, loadFindings]);

  useEffect(() => {
    setReportSignature('');
  }, [activeAssessment]);

  const loadExecutions = useCallback(async () => {
    if (!activeAssessment) {
      setExecutions([]);
      return;
    }
    try {
      setExecutions(await api<TestExecution[]>(`/api/v1/assessments/${activeAssessment}/executions`));
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Could not load assessment executions');
    }
  }, [activeAssessment, api]);

  useEffect(() => {
    if (authorization && (page === 'assessments' || page === 'findings')) void loadExecutions();
  }, [authorization, page, loadExecutions]);

  useEffect(() => {
    if (!authorization || !assessments.some((assessment) => assessment.status === 'RUNNING' || assessment.status === 'QUEUED')) return;
    const timer = window.setInterval(() => {
      void refresh();
      if (page === 'assessments' || page === 'findings') void loadExecutions();
      if (page === 'findings') void loadFindings();
    }, 2500);
    return () => window.clearInterval(timer);
  }, [authorization, assessments, page, refresh, loadExecutions, loadFindings]);

  async function login(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const encoded = `Basic ${btoa(`${username}:${password}`)}`;
    try {
      await api<Dashboard>('/api/v1/dashboard', { authorization: encoded });
      setAuthorization(encoded);
      setPassword('');
      setError('');
    } catch {
      setError('Sign-in failed. Check the local administrator credentials and backend status.');
    }
  }

  async function createTarget(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const formElement = event.currentTarget;
    const form = new FormData(formElement);
    await perform(async () => {
      const created = await api<Target>('/api/v1/targets', {
        method: 'POST',
        body: JSON.stringify({
          name: form.get('name'), baseUri: form.get('baseUri'),
          requestTimeoutMs: Number(form.get('timeout')),
          maxResponseBytes: Number(form.get('responseLimit')),
        }),
      });
      formElement.reset();
      await refresh();
      setActiveTarget(created.id);
    });
  }

  async function createIdentity(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const formElement = event.currentTarget;
    const form = new FormData(formElement);
    await perform(async () => {
      await api(`/api/v1/targets/${activeTarget}/identities`, {
        method: 'POST',
        body: JSON.stringify({ name: form.get('name'), role: form.get('role') }),
      });
      formElement.reset();
      await loadTargetData();
    });
  }

  async function saveAuthentication(event: FormEvent<HTMLFormElement>, identityId: string) {
    event.preventDefault();
    const formElement = event.currentTarget;
    const form = new FormData(formElement);
    const method = String(form.get('method'));
    const value = String(form.get('credential'));
    const headerName = String(form.get('headerName') || '');
    const key = method === 'SESSION_COOKIE' ? 'cookie'
      : method === 'BEARER_TOKEN' ? 'token' : 'value';
    await perform(async () => {
      await api(`/api/v1/targets/${activeTarget}/identities/${identityId}/authentication`, {
        method: 'PUT',
        body: JSON.stringify({
          method, headerName: method === 'CUSTOM_HEADER' ? headerName : null,
          credentials: { [key]: value },
        }),
      });
      formElement.reset();
      setNotice('Authentication profile saved. The secret will not be displayed again.');
    });
  }

  async function createResource(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const formElement = event.currentTarget;
    const form = new FormData(formElement);
    const ownerIdentityId = String(form.get('ownerIdentityId') || '');
    await perform(async () => {
      await api(`/api/v1/targets/${activeTarget}/resources`, {
        method: 'POST',
        body: JSON.stringify({
          name: form.get('name'), resourcePath: form.get('resourcePath'),
          ownerIdentityId: ownerIdentityId || null,
          expectedSha256: String(form.get('expectedSha256') || '') || null,
        }),
      });
      formElement.reset();
      await loadTargetData();
    });
  }

  async function runDemoAssessment(mode: 'vulnerable' | 'secure') {
    await perform(async () => {
      const demo = await api<{ targetId: string; targetName: string }>(
        `/api/v1/demo/setup?mode=${mode}`, { method: 'POST' },
      );
      const [identityRows, resourceRows] = await Promise.all([
        api<Identity[]>(`/api/v1/targets/${demo.targetId}/identities`),
        api<Resource[]>(`/api/v1/targets/${demo.targetId}/resources`),
      ]);
      const started = await api<Assessment>('/api/v1/assessments', {
        method: 'POST',
        body: JSON.stringify({
          targetId: demo.targetId,
          identityIds: identityRows.map((identity) => identity.id),
          resourceIds: resourceRows.map((resource) => resource.id),
          modules,
        }),
      });
      setActiveTarget(demo.targetId);
      setIdentities(identityRows);
      setResources(resourceRows);
      setSelectedIdentities(identityRows.map((identity) => identity.id));
      setSelectedResources(resourceRows.map((resource) => resource.id));
      setSelectedModules(modules);
      setActiveAssessment(started.id);
      setPage('assessments');
      await refresh();
      setNotice(`${demo.targetName}: assessment started. Watch progress below; open Findings when it completes.`);
    });
  }

  async function startAssessment(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    await perform(async () => {
      const started = await api<Assessment>('/api/v1/assessments', {
        method: 'POST',
        body: JSON.stringify({
          targetId: activeTarget, identityIds: selectedIdentities,
          resourceIds: selectedResources, modules: selectedModules,
        }),
      });
      setActiveAssessment(started.id);
      setPage('findings');
      await refresh();
    });
  }

  async function analyzeShareLink(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const formElement = event.currentTarget;
    const form = new FormData(formElement);
    await perform(async () => {
      setShareAnalysis(await api<ShareAnalysis>('/api/v1/sharing/analyze', {
        method: 'POST', body: JSON.stringify({ url: form.get('url') }),
      }));
      formElement.reset();
    });
  }

  async function perform(action: () => Promise<void>) {
    setError('');
    setNotice('');
    try {
      await action();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'The operation failed');
    }
  }

  async function deleteTarget(id: string) {
    await perform(async () => {
      await api(`/api/v1/targets/${id}`, { method: 'DELETE' });
      if (activeTarget === id) setActiveTarget('');
      await refresh();
    });
  }

  async function downloadReport(format: 'json' | 'html' | 'pdf') {
    const response = await fetch(`/api/v1/assessments/${activeAssessment}/reports/${format}`, {
      headers: { Authorization: authorization },
    });
    if (!response.ok) throw new Error(`Report export failed (${response.status})`);
    const url = URL.createObjectURL(await response.blob());
    const link = document.createElement('a');
    link.href = url;
    link.download = `traceget-${activeAssessment}.${format}`;
    link.click();
    URL.revokeObjectURL(url);
  }

  const activeTargetName = useMemo(
    () => targets.find((target) => target.id === activeTarget)?.name ?? 'Select a target',
    [targets, activeTarget],
  );

  if (!authorization) {
    return (
      <main className="login-shell">
        <form className="login-card" onSubmit={login}>
          <div className="brand-mark">T</div>
          <p className="eyebrow">TRACEGET SECURITY PLATFORM</p>
          <h1>Welcome back</h1>
          <p>Sign in to manage targets and run controlled file-delivery assessments.</p>
          <label>Administrator username<input value={username} onChange={(event) => setUsername(event.target.value)} autoComplete="username" required /></label>
          <label>Password<input type="password" value={password} onChange={(event) => setPassword(event.target.value)} autoComplete="current-password" required /></label>
          {error && <div className="alert error">{error}</div>}
          <button className="primary full" type="submit">Sign in</button>
          <small>Development defaults: admin / admin123. Change these outside local development.</small>
        </form>
      </main>
    );
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <a className="brand" href="#" onClick={() => setPage('dashboard')}>
          <span className="brand-mark">T</span><span>TraceGet</span>
        </a>
        <span className="sidebar-label">WORKSPACE</span>
        <nav>
          {([
            ['dashboard', 'Overview', '◫'], ['targets', 'Targets', '◎'],
            ['identities', 'Identities', '♙'], ['resources', 'Resources', '▤'],
            ['assessments', 'Assessments', '⌁'], ['findings', 'Findings', '⚑'],
            ['reports', 'Reports', '▧'],
          ] as [Page, string, string][]).map(([id, title, icon]) => (
            <button key={id} className={`nav-item ${page === id ? 'selected' : ''}`} onClick={() => setPage(id)}>
              <span>{icon}</span>{title}
            </button>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <span className="status-pill"><i /> LOCAL WORKSPACE</span>
          <button className="nav-item" onClick={() => { setAuthorization(''); setPage('dashboard'); }}>↪ Sign out</button>
        </div>
      </aside>

      <main className="main-panel">
        <header className="page-header">
          <div><p className="eyebrow">SECURITY ASSESSMENT / {page.toUpperCase()}</p><h1>{pageTitle(page)}</h1></div>
          <div className="header-actions">
            <span className="target-select-label">ACTIVE TARGET</span>
            <select value={activeTarget} onChange={(event) => setActiveTarget(event.target.value)}>
              <option value="">Select a target</option>
              {targets.map((target) => <option key={target.id} value={target.id}>{target.name}</option>)}
            </select>
            <button className="icon-button" title="Refresh data" onClick={() => void refresh()}>↻</button>
          </div>
        </header>

        {error && <div className="alert error">{error}<button onClick={() => setError('')}>×</button></div>}
        {notice && <div className="alert success">{notice}<button onClick={() => setNotice('')}>×</button></div>}
        {loading && <div className="loading-line">Syncing with TraceGet API…</div>}

        {page === 'dashboard' && dashboard && (
          <section className="content">
            <div className="welcome-strip">
              <div><span className="live-dot" /> PLATFORM ONLINE <p>Assess access. Verify delivery. {targets.length ? `Managing ${targets.length} target${targets.length === 1 ? '' : 's'}.` : 'Register a local target to begin.'}</p></div>
              <button className="primary" onClick={() => setPage('assessments')}>＋ New assessment</button>
            </div>
            <div className="metric-grid">
              <Metric label="Registered targets" value={dashboard.targetCount} icon="◎" tone="blue" />
              <Metric label="Assessments" value={dashboard.assessmentCount} icon="⌁" tone="indigo" />
              <Metric label="Confirmed findings" value={dashboard.confirmedFindings} icon="⚑" tone="red" />
              <Metric label="Potential findings" value={dashboard.potentialFindings} icon="◇" tone="amber" />
            </div>
            <div className="two-column">
              <section className="panel">
                <PanelHeading title="Recent assessments" action="View all" onAction={() => setPage('assessments')} />
                {dashboard.recentAssessments.length === 0 ? <Empty text="No assessments have been run yet." /> : (
                  <div className="table-wrap"><table><thead><tr><th>Assessment</th><th>Target</th><th>Status</th><th>Findings</th></tr></thead>
                    <tbody>{dashboard.recentAssessments.map((item) => <tr key={item.id} onClick={() => { setActiveAssessment(item.id); setPage('findings'); }}>
                      <td><strong>#{item.id.slice(0, 8)}</strong><small>{new Date(item.createdAt).toLocaleString()}</small></td>
                      <td>{item.targetName}</td><td><Status value={item.status} /></td><td>{item.findingCount}</td>
                    </tr>)}</tbody></table></div>
                )}
              </section>
              <section className="panel side-metrics">
                <PanelHeading title="Execution overview" />
                <div className="mini-stat"><span>Running now</span><strong>{dashboard.runningAssessments}</strong></div>
                <div className="mini-stat"><span>Completed</span><strong>{dashboard.completedAssessments}</strong></div>
                <div className="mini-stat"><span>Test executions</span><strong>{dashboard.totalTests}</strong></div>
                <div className="mini-stat"><span>Assessment identities</span><strong>{identities.length}</strong></div>
                <div className="mini-stat"><span>Registered resources</span><strong>{resources.length}</strong></div>
                <h3 className="severity-heading">Findings by severity</h3>
                {Object.entries(dashboard.findingsBySeverity).filter(([, count]) => count > 0).length === 0
                  ? <small className="muted-note">No findings recorded.</small>
                  : Object.entries(dashboard.findingsBySeverity).filter(([, count]) => count > 0).map(([severity, count]) => (
                    <div className="severity-line" key={severity}><Severity value={severity} /><strong>{count}</strong></div>
                  ))}
              </section>
            </div>
          </section>
        )}

        {page === 'targets' && <section className="content">
          <div className="section-grid">
            <section className="panel"><PanelHeading title="Register a target" />
              <div className="demo-actions">
                <span>ONE-CLICK LOCAL DEMONSTRATION</span>
                <p>Seeds the demo accounts and files, then runs every assessment module automatically.</p>
                <button className="primary small" onClick={() => void runDemoAssessment('vulnerable')}>Run vulnerable demo</button>
                <button className="secondary small" onClick={() => void runDemoAssessment('secure')}>Run secure demo</button>
              </div>
              <form className="form-grid" onSubmit={createTarget}>
                <label>Target name<input name="name" placeholder="College document portal" required /></label>
                <label>Base URL<input name="baseUri" type="url" placeholder="http://127.0.0.1:8080" required /></label>
                <label>Request timeout (ms)<input name="timeout" type="number" defaultValue="5000" min="100" max="30000" /></label>
                <label>Max response bytes<input name="responseLimit" type="number" defaultValue="2097152" min="1024" max="10485760" /></label>
                <button className="primary" type="submit">＋ Register target</button>
              </form>
              <p className="muted-note">Active assessments are restricted to targets registered on localhost or loopback.</p>
            </section>
            <section className="panel"><PanelHeading title="Registered targets" />
              {targets.length === 0 ? <Empty text="No targets registered." /> : targets.map((target) => (
                <TargetRow key={target.id} target={target} api={api} reload={refresh}
                  onSelect={() => setActiveTarget(target.id)}
                  onDelete={() => void deleteTarget(target.id)} />
              ))}
            </section>
          </div>
        </section>}

        {page === 'identities' && <section className="content">
          <div className="section-grid">
            <section className="panel"><PanelHeading title={`Identities · ${activeTargetName}`} />
              <form className="inline-form" onSubmit={createIdentity}>
                <label>Name<input name="name" placeholder="Student A" required /></label>
                <label>Role<select name="role"><option>ANONYMOUS</option><option>STUDENT</option><option>EMPLOYEE</option><option>MANAGER</option><option>ADMINISTRATOR</option></select></label>
                <button className="primary" type="submit" disabled={!activeTarget}>Add identity</button>
              </form>
              {identities.length === 0 ? <Empty text="Choose a target and create test identities." /> : identities.map((identity) => (
                <IdentityRow key={identity.id} identity={identity} targetId={activeTarget} onSave={saveAuthentication} api={api} reload={loadTargetData} />
              ))}
            </section>
          </div>
        </section>}

        {page === 'resources' && <section className="content">
          <div className="section-grid">
            <section className="panel"><PanelHeading title="Register controlled resource" />
              <form className="form-grid" onSubmit={createResource}>
                <label>Resource name<input name="name" placeholder="Student A transcript" required /></label>
                <label>Endpoint path<input name="resourcePath" placeholder="/files/transcript-a" required /></label>
                <label>Owner<select name="ownerIdentityId"><option value="">Unassigned</option>{identities.map((identity) => <option key={identity.id} value={identity.id}>{identity.name} · {identity.role}</option>)}</select></label>
                <label>Expected SHA-256 (optional)<input name="expectedSha256" pattern="[a-fA-F0-9]{64}" /></label>
                <button className="primary" type="submit" disabled={!activeTarget}>Add resource</button>
              </form>
            </section>
            <section className="panel"><PanelHeading title="Resource inventory" />
              {resources.length === 0 ? <Empty text="No test resources registered for this target." /> : resources.map((resource) => (
                <ResourceRow key={resource.id} resource={resource} targetId={activeTarget} identities={identities} api={api} reload={loadTargetData} />
              ))}
            </section>
          </div>
        </section>}

        {page === 'assessments' && <section className="content">
          <div className="section-grid assessment-layout">
            <section className="panel"><PanelHeading title="Configure assessment" />
              <div className="assessment-help">
                <strong>Quick test</strong>
                <span>Choose a target above, select identities and resources, then start. For the built-in demonstration, use <b>Targets → Run vulnerable demo</b> or <b>Run secure demo</b>; those buttons configure and start everything automatically.</span>
              </div>
              <form onSubmit={startAssessment}>
                <label className="field-label">Test identities</label>
                <div className="selection-actions">
                  <button type="button" className="text-button" onClick={() => setSelectedIdentities(identities.map((identity) => identity.id))}>Select all</button>
                  <button type="button" className="text-button" onClick={() => setSelectedIdentities([])}>Clear</button>
                </div>
                <div className="check-list">{identities.map((identity) => <label className="check-row" key={identity.id}>
                  <input type="checkbox" checked={selectedIdentities.includes(identity.id)} onChange={() => toggle(identity.id, selectedIdentities, setSelectedIdentities)} />
                  <span><strong>{identity.name}</strong><small>{identity.role} · {identity.status}</small></span>
                </label>)}</div>
                <label className="field-label">Protected resources</label>
                <div className="selection-actions">
                  <button type="button" className="text-button" onClick={() => setSelectedResources(resources.map((resource) => resource.id))}>Select all</button>
                  <button type="button" className="text-button" onClick={() => setSelectedResources([])}>Clear</button>
                </div>
                <div className="check-list">{resources.map((resource) => <label className="check-row" key={resource.id}>
                  <input type="checkbox" checked={selectedResources.includes(resource.id)} onChange={() => toggle(resource.id, selectedResources, setSelectedResources)} />
                  <span><strong>{resource.name}</strong><small>{resource.resourcePath}</small></span>
                </label>)}</div>
                <label className="field-label">Security modules</label>
                <div className="selection-actions">
                  <button type="button" className="text-button" onClick={() => setSelectedModules(modules)}>Select all</button>
                  <button type="button" className="text-button" onClick={() => setSelectedModules([])}>Clear</button>
                </div>
                <div className="module-grid">{modules.map((module) => <label className="check-row" key={module}>
                  <input type="checkbox" checked={selectedModules.includes(module)} onChange={() => toggle(module, selectedModules, setSelectedModules)} />
                  <span>{module.replaceAll('_', ' ')}</span>
                </label>)}</div>
                <p className="muted-note">Assessment execution checks the bundled expired-link fixture. Arbitrary Azure SAS links are parsed separately and never fetched.</p>
                <button className="primary" type="submit" disabled={!activeTarget || !selectedIdentities.length || !selectedResources.length || !selectedModules.length}>Start assessment →</button>
              </form>
            </section>
            <section className="panel"><PanelHeading title="Assessment history" action="Refresh" onAction={() => void refresh()} />
              {assessments.length === 0 ? <Empty text="Assessments will appear here after execution starts." /> : assessments.map((assessment) => (
                <div className="assessment-row" key={assessment.id}>
                  <div className="row-between"><strong>{assessment.targetName}</strong><Status value={assessment.status} /></div>
                  <small>#{assessment.id.slice(0, 8)} · {new Date(assessment.createdAt).toLocaleString()}</small>
                  <div className="progress"><i style={{ width: `${assessment.progressTotal ? Math.min(100, assessment.progressCompleted / assessment.progressTotal * 100) : 0}%` }} /></div>
                  <small>{assessment.progressCompleted}/{assessment.progressTotal} modules · {assessment.findingCount} findings{assessment.currentTest ? ` · ${assessment.currentTest}` : ''}</small>
                  {assessment.status === 'RUNNING' || assessment.status === 'QUEUED' ? <button className="danger-text" onClick={() => void perform(async () => { await api(`/api/v1/assessments/${assessment.id}/cancel`, { method: 'POST' }); await refresh(); })}>Cancel</button> : null}
                </div>
              ))}
            </section>
            <section className="panel"><PanelHeading title="Live test execution" />
              {!activeAssessment || executions.length === 0 ? <Empty text="Select or start an assessment to see test execution status." /> : executions.map((execution) => (
                <div className="execution-row" key={execution.id}>
                  <div className="row-between"><strong>{execution.testName}</strong><Status value={execution.status} /></div>
                  {execution.errorSummary && <small className="danger-text">{execution.errorSummary}</small>}
                  <small>{new Date(execution.startedAt).toLocaleTimeString()}</small>
                </div>
              ))}
            </section>
            <section className="panel"><PanelHeading title="Azure SAS link analysis" />
              <form className="sas-form" onSubmit={(event) => void analyzeShareLink(event)}>
                <label>Signed URL<input name="url" type="password" autoComplete="off" placeholder="Paste SAS URL; not stored or requested" required /></label>
                <button className="secondary" type="submit">Analyze locally</button>
              </form>
              <p className="muted-note">Parses expiry, scope, permissions, and protocol in memory. TraceGet does not fetch or echo the signed URL.</p>
              {shareAnalysis && <div className="sas-result">
                <div className="row-between"><strong>{shareAnalysis.recognized ? 'Azure SAS recognized' : 'Unrecognized link format'}</strong>
                  {shareAnalysis.expired && <Status value="EXPIRED" />}
                  {shareAnalysis.overlyPermissive && <Severity value="HIGH" />}
                </div>
                {shareAnalysis.expiresAt && <small>Expires: {new Date(shareAnalysis.expiresAt).toLocaleString()}</small>}
                {shareAnalysis.scope && <small>Scope: {shareAnalysis.scope} · Permissions: {shareAnalysis.permissions || 'not specified'} · Protocol: {shareAnalysis.protocol || 'not specified'}</small>}
                {shareAnalysis.observations.map((observation) => <p key={observation}>{observation}</p>)}
              </div>}
            </section>
          </div>
        </section>}

        {page === 'findings' && <section className="content">
          <div className="toolbar"><label>Assessment<select value={activeAssessment} onChange={(event) => setActiveAssessment(event.target.value)}><option value="">Select an assessment</option>{assessments.map((item) => <option key={item.id} value={item.id}>{item.targetName} · {item.id.slice(0, 8)}</option>)}</select></label>
            <button className="secondary" onClick={() => void loadFindings()}>Refresh</button></div>
          {findings.length === 0 ? <section className="panel"><Empty text="No findings recorded for this assessment. It may still be running." /></section> : (
            <section className="panel"><div className="table-wrap"><table><thead><tr><th>Finding</th><th>Severity</th><th>Category</th><th>Verification</th><th>Identity</th><th>Confidence</th></tr></thead>
              <tbody>{findings.map((finding) => <tr key={finding.id}><td><strong>{finding.title}</strong><small>{finding.affectedEndpoint}</small></td><td><Severity value={finding.severity} /></td><td>{finding.category.replaceAll('_', ' ')}</td><td>{finding.status}</td><td>{finding.identityName ?? '—'}</td><td>{finding.confidence}%</td></tr>)}</tbody></table></div>
            </section>
          )}
          {executions.length > 0 && <section className="panel"><PanelHeading title="Test status and warnings" />
            {executions.map((execution) => <div className="execution-row" key={execution.id}>
              <div className="row-between"><strong>{execution.testName}</strong><Status value={execution.status} /></div>
              {execution.errorSummary && <small className="danger-text">{execution.errorSummary}</small>}
            </div>)}
          </section>}
          {findings.map((finding) => <details className="finding-detail panel" key={`${finding.id}-detail`}>
            <summary><Severity value={finding.severity} /> {finding.title}</summary>
            <label className="finding-status-select">Verification state
              <select value={finding.status} onChange={(event) => {
                const status = event.target.value;
                void perform(async () => {
                await api(`/api/v1/findings/${finding.id}/status`, {
                  method: 'PATCH', body: JSON.stringify({ status }),
                });
                await loadFindings();
              });
              }}>
                <option>CONFIRMED</option><option>POTENTIAL</option><option>INCONCLUSIVE</option>
                <option>FALSE_POSITIVE</option><option>FIXED</option>
              </select>
            </label>
            <div className="detail-grid"><div><h3>Technical explanation</h3><p>{finding.explanation}</p><h3>Potential impact</h3><p>{finding.potentialImpact}</p></div><div><h3>Recommended remediation</h3><p>{finding.remediation}</p><p className="muted-note">Verification: {finding.status} · Confidence {finding.confidence}%</p></div></div>
            <Evidence api={api} findingId={finding.id} />
          </details>)}
        </section>}

        {page === 'reports' && <section className="content">
          <div className="toolbar"><label>Assessment<select value={activeAssessment} onChange={(event) => setActiveAssessment(event.target.value)}><option value="">Select an assessment</option>{assessments.map((item) => <option key={item.id} value={item.id}>{item.targetName} · {item.id.slice(0, 8)}</option>)}</select></label></div>
          <section className="panel report-panel"><PanelHeading title="Assessment report" />
            {!activeAssessment ? <Empty text="Select an assessment to export or sign its report." /> : <>
              <p className="muted-note">Exports include recorded findings and sanitized request/response evidence.</p>
              <div className="button-row">
                <button className="secondary" onClick={() => void perform(() => downloadReport('json'))}>Export JSON</button>
                <button className="secondary" onClick={() => void perform(() => downloadReport('html'))}>Export HTML</button>
                <button className="secondary" onClick={() => void perform(() => downloadReport('pdf'))}>Export PDF summary</button>
                <button className="primary" onClick={() => void perform(async () => {
                  const signed = await api<{ signature: string }>(`/api/v1/assessments/${activeAssessment}/reports/sign`, { method: 'POST' });
                  setReportSignature(signed.signature);
                  setNotice(`Report signed with HMAC-SHA256: ${signed.signature}`);
                })}>Sign report</button>
              </div>
              <div className="signature-row">
                <label>HMAC-SHA256 signature<input value={reportSignature} onChange={(event) => setReportSignature(event.target.value)} placeholder="Paste signature to verify" /></label>
                <button className="secondary" onClick={() => void perform(async () => {
                  const verification = await api<{ valid: boolean }>(
                    `/api/v1/assessments/${activeAssessment}/reports/verify`,
                    { method: 'POST', body: JSON.stringify({ signature: reportSignature }) },
                  );
                  setNotice(verification.valid ? 'Report signature is valid.' : 'Report signature is invalid or report contents changed.');
                })} disabled={!reportSignature}>Verify signature</button>
              </div>
            </>}
          </section>
        </section>}
      </main>
    </div>
  );
}

function TargetRow({ target, api, reload, onSelect, onDelete }: {
  target: Target;
  api: <T,>(path: string, options?: ApiOptions) => Promise<T>;
  reload: () => Promise<void>;
  onSelect: () => void;
  onDelete: () => void;
}) {
  const [editing, setEditing] = useState(false);
  const [error, setError] = useState('');
  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    try {
      await api(`/api/v1/targets/${target.id}`, {
        method: 'PUT',
        body: JSON.stringify({
          name: form.get('name'), baseUri: form.get('baseUri'),
          requestTimeoutMs: Number(form.get('timeout')),
          maxResponseBytes: Number(form.get('responseLimit')),
        }),
      });
      setEditing(false);
      setError('');
      await reload();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Target update failed');
    }
  }
  return <div className="target-row">
    <div className="list-row">
      <button className="list-main" onClick={onSelect}><strong>{target.name}</strong><small>{target.baseUri}</small></button>
      <div className="button-row"><button className="secondary small" onClick={() => setEditing(!editing)}>Edit</button><button className="danger-text" onClick={onDelete}>Delete</button></div>
    </div>
    {editing && <form className="target-edit-form" onSubmit={(event) => void save(event)}>
      <label>Name<input name="name" defaultValue={target.name} required /></label>
      <label>Loopback base URL<input name="baseUri" defaultValue={target.baseUri} required /></label>
      <label>Timeout (ms)<input name="timeout" type="number" min="100" max="30000" defaultValue={target.requestTimeoutMs ?? 5000} /></label>
      <label>Response limit (bytes)<input name="responseLimit" type="number" min="1024" max="10485760" defaultValue={target.maxResponseBytes ?? 2097152} /></label>
      <button className="primary small" type="submit">Save target</button>
      {error && <small className="danger-text">{error}</small>}
    </form>}
  </div>;
}

function IdentityRow({ identity, targetId, onSave, api, reload }: {
  identity: Identity; targetId: string;
  onSave: (event: FormEvent<HTMLFormElement>, identityId: string) => Promise<void>;
  api: <T,>(path: string, options?: ApiOptions) => Promise<T>;
  reload: () => Promise<void>;
}) {
  const [expanded, setExpanded] = useState(false);
  const [name, setName] = useState(identity.name);
  const [role, setRole] = useState(identity.role);
  const [status, setStatus] = useState(identity.status);
  const [feedback, setFeedback] = useState('');
  async function updateIdentity(nextRole = role, nextStatus = status) {
    try {
      await api(`/api/v1/targets/${targetId}/identities/${identity.id}/role`, {
        method: 'PUT', body: JSON.stringify({ role: nextRole, status: nextStatus }),
      });
      setRole(nextRole);
      setStatus(nextStatus);
      setFeedback('Identity updated.');
      await reload();
    } catch (reason) {
      setFeedback(reason instanceof Error ? reason.message : 'Identity update failed');
    }
  }
  async function deleteIdentity() {
    try {
      await api(`/api/v1/targets/${targetId}/identities/${identity.id}`, { method: 'DELETE' });
      await reload();
    } catch (reason) {
      setFeedback(reason instanceof Error ? reason.message : 'Identity deletion failed');
    }
  }
  async function testAuthentication() {
    try {
      const result = await api<{ valid: boolean; message: string }>(
        `/api/v1/targets/${targetId}/identities/${identity.id}/authentication/test`,
        { method: 'POST' },
      );
      setFeedback(result.message);
    } catch (reason) {
      setFeedback(reason instanceof Error ? reason.message : 'Authentication check failed');
    }
  }
  async function renameIdentity(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    try {
      await api(`/api/v1/targets/${targetId}/identities/${identity.id}`, {
        method: 'PUT', body: JSON.stringify({ name, role, status }),
      });
      setFeedback('Identity updated.');
      await reload();
    } catch (reason) {
      setFeedback(reason instanceof Error ? reason.message : 'Identity update failed');
    }
  }
  return <div className="identity-card">
    <div className="row-between"><div><strong>{identity.name}</strong><small>{role} · {status} · {identity.authenticationConfigured ? 'authentication configured' : 'no authentication profile'}</small></div>
      <div className="button-row"><select aria-label="Identity role" value={role} onChange={(event) => void updateIdentity(event.target.value)}><option>ANONYMOUS</option><option>STUDENT</option><option>EMPLOYEE</option><option>MANAGER</option><option>ADMINISTRATOR</option></select>
        <button className="secondary small" onClick={() => void updateIdentity(role, status === 'ACTIVE' ? 'DISABLED' : 'ACTIVE')}>{status === 'ACTIVE' ? 'Disable' : 'Enable'}</button>
        <button className="secondary small" onClick={() => setExpanded(!expanded)}>Authentication</button>
        <button className="danger-text" onClick={() => void deleteIdentity()}>Delete</button></div>
    </div>
    <form className="identity-edit" onSubmit={(event) => void renameIdentity(event)}>
      <label>Identity name<input value={name} onChange={(event) => setName(event.target.value)} required /></label>
      <button className="secondary small" type="submit">Save identity</button>
    </form>
    {expanded && <form className="auth-form" onSubmit={(event) => void onSave(event, identity.id)}>
      <label>Method<select name="method"><option>SESSION_COOKIE</option><option>BEARER_TOKEN</option><option>CUSTOM_HEADER</option></select></label>
      <label>Credential<input name="credential" type="password" autoComplete="new-password" required /></label>
      <label>Custom header name<input name="headerName" placeholder="X-Session-Key" /></label>
      <button className="primary small" type="submit">Save secret</button>
      <button className="secondary small" type="button" onClick={() => void testAuthentication()}>Test saved auth</button>
      {feedback && <small className="feedback">{feedback}</small>}
    </form>}
  </div>;
}

function ResourceRow({ resource, targetId, identities, api, reload }: {
  resource: Resource;
  targetId: string;
  identities: Identity[];
  api: <T,>(path: string, options?: ApiOptions) => Promise<T>;
  reload: () => Promise<void>;
}) {
  const [role, setRole] = useState('STUDENT');
  const [canRead, setCanRead] = useState(true);
  const [ownerId, setOwnerId] = useState(resource.ownerIdentityId ?? '');
  const [editing, setEditing] = useState(false);
  const [name, setName] = useState(resource.name);
  const [resourcePath, setResourcePath] = useState(resource.resourcePath);
  const [expectedSha256, setExpectedSha256] = useState(resource.expectedSha256 ?? '');
  const [policies, setPolicies] = useState<AccessPolicy[]>([]);
  const [feedback, setFeedback] = useState('');
  useEffect(() => {
    void api<AccessPolicy[]>(`/api/v1/targets/${targetId}/resources/${resource.id}/policies`)
      .then(setPolicies)
      .catch((reason: unknown) => setFeedback(reason instanceof Error ? reason.message : 'Could not load permissions'));
  }, [api, resource.id, targetId]);
  async function saveOwner() {
    try {
      await api(`/api/v1/targets/${targetId}/resources/${resource.id}/owner`, {
        method: 'PUT', body: JSON.stringify({ ownerIdentityId: ownerId || null }),
      });
      setFeedback('Resource owner updated.');
    } catch (reason) {
      setFeedback(reason instanceof Error ? reason.message : 'Owner update failed');
    }
    async function saveResource(event: FormEvent<HTMLFormElement>) {
      event.preventDefault();
      try {
        await api(`/api/v1/targets/${targetId}/resources/${resource.id}`, {
          method: 'PUT',
          body: JSON.stringify({
            name, resourcePath, ownerIdentityId: ownerId || null,
            expectedSha256: expectedSha256 || null,
          }),
        });
        setEditing(false);
        setFeedback('Resource configuration updated.');
        await reload();
      } catch (reason) {
        setFeedback(reason instanceof Error ? reason.message : 'Resource update failed');
      }
    }
    async function deleteResource() {
      try {
        await api(`/api/v1/targets/${targetId}/resources/${resource.id}`, { method: 'DELETE' });
        await reload();
      } catch (reason) {
        setFeedback(reason instanceof Error ? reason.message : 'Resource deletion failed');
      }
    }
  }
  async function savePolicy(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    try {
      const updated = await api<AccessPolicy>(`/api/v1/targets/${targetId}/resources/${resource.id}/policies`, {
        method: 'PUT', body: JSON.stringify({ role, canRead }),
      });
      setPolicies((current) => [...current.filter((policy) => policy.role !== updated.role), updated]);
      setFeedback(`${role} read access ${canRead ? 'granted' : 'revoked'}.`);
    } catch (reason) {
      setFeedback(reason instanceof Error ? reason.message : 'Policy update failed');
    }
  }
  return <div className="resource-card">
    <div className="row-between"><div><strong>{resource.name}</strong><small>{resource.resourcePath}</small></div>
      <div className="button-row"><button className="secondary small" onClick={() => setEditing(!editing)}>Edit</button><button className="danger-text" onClick={() => void deleteResource()}>Delete</button></div>
    </div>
    {editing && <form className="resource-edit-form" onSubmit={(event) => void saveResource(event)}>
      <label>Name<input value={name} onChange={(event) => setName(event.target.value)} required /></label>
      <label>Endpoint path<input value={resourcePath} onChange={(event) => setResourcePath(event.target.value)} required /></label>
      <label>Expected SHA-256<input value={expectedSha256} onChange={(event) => setExpectedSha256(event.target.value)} pattern="[a-fA-F0-9]{64}" /></label>
      <button className="primary small" type="submit">Save resource</button>
    </form>}
    <div className="owner-form"><select aria-label={`Owner for ${resource.name}`} value={ownerId} onChange={(event) => setOwnerId(event.target.value)}>
      <option value="">Unassigned owner</option>{identities.map((identity) => <option key={identity.id} value={identity.id}>{identity.name}</option>)}
    </select><button className="secondary small" onClick={() => void saveOwner()}>Set owner</button></div>
    <div className="policy-matrix"><small>Configured role access</small>
      {policies.length ? policies.map((policy) => <span className={`tag ${policy.canRead ? 'granted' : 'denied'}`} key={policy.id}>{policy.role}: {policy.canRead ? 'read' : 'denied'}</span>) : <span className="muted-note">No role grants configured.</span>}
    </div>
    <form className="policy-form" onSubmit={(event) => void savePolicy(event)}>
      <select aria-label={`Role policy for ${resource.name}`} value={role} onChange={(event) => setRole(event.target.value)}>
        <option>STUDENT</option><option>EMPLOYEE</option><option>MANAGER</option><option>ADMINISTRATOR</option>
      </select>
      <label className="policy-checkbox"><input type="checkbox" checked={canRead} onChange={(event) => setCanRead(event.target.checked)} /> Read allowed</label>
      <button className="secondary small" type="submit">Save role policy</button>
    </form>
    {feedback && <small className="feedback">{feedback}</small>}
  </div>;
}

function Evidence({ api, findingId }: {
  api: <T,>(path: string, options?: ApiOptions) => Promise<T>; findingId: string;
}) {
  const [payload, setPayload] = useState<unknown>(null);
  const [error, setError] = useState('');
  return <div className="evidence-block">
    <button className="secondary small" onClick={() => void api<unknown[]>(`/api/v1/findings/${findingId}/evidence`).then(setPayload).catch((reason: unknown) => setError(reason instanceof Error ? reason.message : 'Evidence unavailable'))}>Load sanitized evidence</button>
    {error && <small className="danger-text">{error}</small>}
    {payload && <pre>{JSON.stringify(payload, null, 2)}</pre>}
  </div>;
}

function Metric({ label, value, icon, tone }: { label: string; value: number; icon: string; tone: string }) {
  return <article className={`metric-card ${tone}`}><div className="metric-top"><span>{label}</span><b>{icon}</b></div><strong>{value}</strong><small>Current workspace</small></article>;
}
function PanelHeading({ title, action, onAction }: { title: string; action?: string; onAction?: () => void }) {
  return <div className="panel-heading"><h2>{title}</h2>{action && <button className="text-button" onClick={onAction}>{action} →</button>}</div>;
}
function Empty({ text }: { text: string }) { return <div className="empty-state"><span>◇</span><p>{text}</p></div>; }
function Status({ value }: { value: string }) { return <span className={`status-tag ${value.toLowerCase()}`}>{value}</span>; }
function Severity({ value }: { value: string }) { return <span className={`severity ${value.toLowerCase()}`}>{value}</span>; }
function pageTitle(page: Page) {
  return ({ dashboard: 'Overview', targets: 'Target management', identities: 'Test identities', resources: 'Protected resources', assessments: 'Assessments', findings: 'Vulnerability findings', reports: 'Reports' })[page];
}
function toggle(value: string, values: string[], setter: (next: string[]) => void) {
  setter(values.includes(value) ? values.filter((item) => item !== value) : [...values, value]);
}
