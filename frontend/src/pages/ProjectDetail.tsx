import { useState } from 'react'
import { request, type Row } from '../api'
import { Badge, Field, State, useAction, useFetch, values } from '../ui'
import { Artifacts, Gates } from './Assurance'
import { Findings, ScannerComparison } from './Findings'
import { Sboms, Scans } from './Scans'

const TABS = ['Summary', 'Scans', 'Vulnerabilities', 'Secrets', 'Containers', 'Infrastructure', 'SBOM', 'Artifacts', 'Gate']

export function ProjectDetail({ id, role }: { id: number; role: string }) {
  const project = useFetch<Row>(`/projects/${id}`)
  const policies = useFetch<Row[]>('/policies?page_size=100')
  const [tab, setTab] = useState('Summary')
  const [token, setToken] = useState('')
  const action = useAction(project.reload)
  const manager = role === 'admin' || role === 'security'
  const p = project.data
  return (
    <State {...project}>
      {p && (
        <>
          <h1>{p.name} <Badge value={p.latest_decision} /></h1>
          <div className="tabs" role="group" aria-label="Project sections">
            {TABS.map((t) => <button key={t} aria-pressed={t === tab} onClick={() => setTab(t)}>{t}</button>)}
          </div>
          {tab === 'Summary' && (
            <section className="panel">
              <dl>
                <dt>Repository</dt><dd>{p.repository_url} ({p.provider}, {p.default_branch})</dd>
                <dt>Owner</dt><dd>{p.owner}</dd>
                <dt>Environment</dt><dd>{p.environment}</dd>
                <dt>Technologies</dt><dd>{p.technologies.join(', ') || '—'}</dd>
                <dt>Policy</dt><dd>{p.policy.name} v{p.policy.version} ({p.policy.mode})</dd>
                <dt>Workspace folder</dt><dd>{p.key}</dd>
              </dl>
              {manager && (
                <>
                  <form className="filters" onSubmit={(e) => {
                    const v = values(e)
                    action.run(() => request(`/projects/${id}`, 'PATCH', { policy_id: Number(v.policy) }))
                  }}>
                    <Field label="Assign policy">
                      <select name="policy" key={p.policy.id} defaultValue={p.policy.id}>
                        {policies.data?.map((x) => <option key={x.id} value={x.id}>{x.name} v{x.version} ({x.mode})</option>)}
                      </select>
                    </Field>
                    <button disabled={action.busy}>Assign</button>
                  </form>
                  <form className="filters" onSubmit={(e) => {
                    const v = values(e)
                    action.run(() => request(`/projects/${id}`, 'PATCH', v))
                  }}>
                    <Field label="Project name"><input name="name" defaultValue={p.name} required /></Field>
                    <Field label="Default branch"><input name="default_branch" defaultValue={p.default_branch} required /></Field>
                    <Field label="Owner"><input name="owner" defaultValue={p.owner} required /></Field>
                    <Field label="Environment">
                      <select name="environment" defaultValue={p.environment}>
                        {['development', 'staging', 'production'].map((o) => <option key={o}>{o}</option>)}
                      </select>
                    </Field>
                    <button disabled={action.busy}>Save changes</button>
                  </form>
                  <button onClick={() => action.run(async () => setToken((await request<Row>(`/projects/${id}/ci-token`, 'POST')).data.token))}>
                    {p.has_ci_token ? 'Rotate CI token' : 'Create CI token'}
                  </button>
                  {token && <p className="alert">Shown once: <code>{token}</code></p>}
                  {action.alert}
                </>
              )}
            </section>
          )}
          {tab === 'Scans' && <Scans projectId={id} role={role} />}
          {tab === 'Vulnerabilities' && <><ScannerComparison projectId={id} /><Findings key="v" category="vulnerability" projectId={id} role={role} /></>}
          {tab === 'Secrets' && <Findings key="s" category="secret" projectId={id} role={role} />}
          {tab === 'Containers' && <Findings key="c" category="container" projectId={id} role={role} />}
          {tab === 'Infrastructure' && <Findings key="i" category="iac" projectId={id} role={role} />}
          {tab === 'SBOM' && <Sboms projectId={id} />}
          {tab === 'Artifacts' && <Artifacts projectId={id} role={role} />}
          {tab === 'Gate' && <Gates projectId={id} role={role} onEvaluated={project.reload} />}
        </>
      )}
    </State>
  )
}
