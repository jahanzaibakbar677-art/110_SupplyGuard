import { useState } from 'react'
import { download, request, type Row } from '../api'
import { useProjects } from '../projects'
import { Badge, Field, Pager, Select, State, Table, useAction, useFetch, values, when } from '../ui'

const TITLES: Record<string, string> = {
  vulnerability: 'Vulnerabilities', secret: 'Secrets', iac: 'Infrastructure', container: 'Container configuration',
}

export function Findings({ category, projectId, role }: { category: string; projectId?: number; role: string }) {
  const [filter, setFilter] = useState({ severity: '', status: 'open', q: '', page: 1 })
  const [open, setOpen] = useState<Row | null>(null)
  const query = new URLSearchParams({ category, page: String(filter.page) })
  if (projectId) query.set('project_id', String(projectId))
  for (const key of ['severity', 'status', 'q'] as const) if (filter[key]) query.set(key, filter[key])
  const { data, meta, loading, error, reload } = useFetch<Row[]>(`/findings?${query}`)
  const action = useAction(() => { setOpen(null); reload() })
  const exporter = useAction()
  const projects = useProjects()
  const history = useFetch<Row[]>(open ? `/findings/${open.id}/history` : null)
  const canAccept = role === 'admin' || role === 'security'

  return (
    <section>
      <h2>{TITLES[category]}</h2>
      {category === 'secret' && <p className="muted">Secret values are never stored. Only rule and location are shown.</p>}
      <div className="filters">
        <Field label="Search"><input value={filter.q} onChange={(e) => setFilter({ ...filter, q: e.target.value, page: 1 })} /></Field>
        <Select label="Severity" value={filter.severity} options={['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN']}
          onChange={(severity) => setFilter({ ...filter, severity, page: 1 })} />
        <Select label="Status" value={filter.status} options={['open', 'accepted', 'resolved']}
          onChange={(status) => setFilter({ ...filter, status, page: 1 })} />
        <button disabled={exporter.busy} onClick={() => {
          const params = new URLSearchParams(query)
          params.delete('page')
          exporter.run(() => download(`/findings/export?${params}`, 'findings.csv'))
        }}>Export CSV</button>
      </div>
      {exporter.alert}
      <State loading={loading} error={error} empty={!data?.length}
        emptyText="No findings match. This does not prove the project is secure: check that scans actually ran.">
        <Table label={TITLES[category]} head={['Severity', 'Issue', 'Where', 'Fixed in', 'Status', '']}>
          {data?.map((f) => (
            <tr key={f.id}>
              <td><Badge value={f.severity} /></td>
              <td><strong>{f.rule_id}</strong><br />{f.title}</td>
              <td>{!projectId && <><a href={`#/projects/${f.project_id}`}>{projects.name(f.project_id)}</a><br /></>}
                {f.package && <>{f.package} {f.installed_version}<br /></>}{f.location}{f.line ? `:${f.line}` : ''}</td>
              <td>{f.fixed_version ?? '—'}</td>
              <td><Badge value={f.status} /></td>
              <td><button onClick={() => setOpen(f)} aria-label={`Details for ${f.rule_id}`}>Details</button></td>
            </tr>
          ))}
        </Table>
      </State>
      <Pager meta={meta} onPage={(page) => setFilter({ ...filter, page })} />
      {open && (
        <div className="panel" role="region" aria-label="Finding details">
          <h3>{open.rule_id}</h3>
          <p>{open.title}</p>
          <dl>
            <dt>Remediation</dt><dd>{open.remediation ?? 'The scanner gave none.'}</dd>
            <dt>Reported by</dt><dd>{open.tools.join(', ')}</dd>
            <dt>First / last seen</dt><dd>{when(open.first_seen)} / {when(open.last_seen)}</dd>
            <dt>Source</dt><dd>{open.source === 'ci' ? 'CI (reported)' : 'Server scan'}</dd>
            {open.status_note && <><dt>Note</dt><dd>{open.status_note}</dd></>}
            <dt>History</dt>
            <dd>
              {history.error ?? history.data?.map((h) => (
                <div key={h.id}>{when(h.created_at)}: {h.action} by {h.actor}{h.scan_id ? ` (scan ${h.scan_id})` : ''}</div>
              ))}
            </dd>
          </dl>
          {canAccept && open.status !== 'resolved' && (
            <form onSubmit={(e) => {
              const v = values(e)
              const accepted = open.status !== 'accepted'
              action.run(() => request(`/findings/${open.id}`, 'PATCH', {
                status: accepted ? 'accepted' : 'open', note: v.note,
                accepted_until: accepted ? new Date(`${v.until}T23:59:59`).toISOString() : null,
              }))
            }}>
              <Field label="Reason"><input name="note" required minLength={5} /></Field>
              {open.status !== 'accepted' && <Field label="Accept until"><input type="date" name="until" required /></Field>}
              <button disabled={action.busy}>{open.status === 'accepted' ? 'Reopen' : 'Accept risk'}</button>
            </form>
          )}
          {action.alert}
          <button onClick={() => setOpen(null)}>Close</button>
        </div>
      )}
    </section>
  )
}

export function ScannerComparison({ projectId }: { projectId: number }) {
  const state = useFetch<Row>(`/projects/${projectId}/scanner-comparison`)
  const data = state.data
  return (
    <section>
      <h3>Trivy and Grype comparison</h3>
      <State {...state}>
        {data?.counts && (
          <p>Both: {data.counts.both}. Trivy only: {data.counts.trivy_only}. Grype only: {data.counts.grype_only}.
            {' '}<span className="muted">All zeros can mean no scan ran.</span></p>
        )}
      </State>
    </section>
  )
}
