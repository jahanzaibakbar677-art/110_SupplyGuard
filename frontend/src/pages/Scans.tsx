import { useState } from 'react'
import { download, request, type Row } from '../api'
import { useProjects } from '../projects'
import { Badge, Field, Pager, Select, State, Table, useAction, useFetch, values, when } from '../ui'

export function Scans({ projectId, role }: { projectId?: number; role: string }) {
  const [filter, setFilter] = useState({ kind: '', status: '', page: 1 })
  const query = new URLSearchParams({ page: String(filter.page) })
  if (projectId) query.set('project_id', String(projectId))
  if (filter.kind) query.set('kind', filter.kind)
  if (filter.status) query.set('status', filter.status)
  const projects = useProjects()
  const { data, meta, loading, error, reload } = useFetch<Row[]>(`/scans?${query}`, 4000)
  const action = useAction(reload)
  return (
    <section>
      <h2>Scans</h2>
      {projectId && role !== 'viewer' && (
        <form className="filters" onSubmit={(e) => {
          const v = values(e)
          action.run(() => request(`/projects/${projectId}/scans`, 'POST', { kind: v.kind, target: v.target || '.', commit: v.commit || null }))
        }}>
          <Field label="Kind">
            <select name="kind">{['dependencies', 'secrets', 'iac', 'sbom', 'image'].map((k) => <option key={k}>{k}</option>)}</select>
          </Field>
          <Field label="Target (folder, image .tar or allowed image reference)"><input name="target" defaultValue="." /></Field>
          <Field label="Commit of this checkout (optional)"><input name="commit" pattern="[a-f0-9]{7,64}" /></Field>
          <button disabled={action.busy}>Queue scan</button>
        </form>
      )}
      {action.alert}
      <div className="filters">
        <Select label="Scan kind" value={filter.kind} options={['dependencies', 'secrets', 'iac', 'sbom', 'image', 'correlation']}
          onChange={(kind) => setFilter({ ...filter, kind, page: 1 })} />
        <Select label="Scan status" value={filter.status} options={['queued', 'running', 'succeeded', 'failed', 'not_run']}
          onChange={(status) => setFilter({ ...filter, status, page: 1 })} />
      </div>
      <State loading={loading} error={error} empty={!data?.length} emptyText="No scans match.">
        <Table label="Scan history" head={['#', 'Kind', 'Target', 'Run by', 'Status', 'Result', 'Finished']}>
          {data?.map((s) => (
            <tr key={s.id}>
              <td>{s.id}{!projectId && <><br /><a href={`#/projects/${s.project_id}`}>{projects.name(s.project_id)}</a></>}</td><td>{s.kind}<br /><span className="muted">{s.tool}</span></td><td>{s.target}{s.commit && <><br /><span className="mono small">{s.commit.slice(0, 12)}</span></>}</td>
              <td>{s.source === 'ci' ? 'CI (reported)' : 'Server'}</td>
              <td><Badge value={s.status} /></td>
              <td>
                {s.error ?? (s.summary.sbom_version ? `SBOM v${s.summary.sbom_version}` : `${s.summary.findings ?? '—'} findings`)}
                {Object.keys(s.summary.engines_failed ?? {}).length > 0 &&
                  <div className="alert small">Partial: {Object.keys(s.summary.engines_failed).join(', ')} did not run</div>}
              </td>
              <td>{when(s.finished_at)}</td>
            </tr>
          ))}
        </Table>
      </State>
      <Pager meta={meta} onPage={(page) => setFilter({ ...filter, page })} />
    </section>
  )
}

export function Sboms({ projectId }: { projectId: number }) {
  const list = useFetch<Row[]>(`/projects/${projectId}/sboms`)
  const [selected, setSelected] = useState<number | null>(null)
  const [q, setQ] = useState('')
  const [page, setPage] = useState(1)
  const id = selected ?? list.data?.[0]?.id
  const components = useFetch<Row[]>(id ? `/sboms/${id}/components?q=${encodeURIComponent(q)}&page=${page}` : null)
  const action = useAction()
  return (
    <section>
      <h2>Software bill of materials</h2>
      <State {...list} empty={!list.data?.length} emptyText="No SBOM yet. Queue an sbom scan.">
        <Table label="SBOM versions" head={['Version', 'Target', 'Components', 'Dependency links', 'Created', 'Actions']}>
          {list.data?.map((s) => (
            <tr key={s.id} className={s.id === id ? 'selected' : ''}>
              <td>v{s.version}</td><td>{s.target}</td><td>{s.component_count}</td><td>{s.dependency_edges}</td><td>{when(s.created_at)}</td>
              <td>
                <button onClick={() => { setSelected(s.id); setPage(1) }}>Explore</button>
                {s.formats.map((f: string) => (
                  <button key={f} onClick={() => action.run(() => download(`/sboms/${s.id}/download?format=${f}`, `sbom-v${s.version}.${f}.json`))}>
                    {f}
                  </button>
                ))}
              </td>
            </tr>
          ))}
        </Table>
        {action.alert}
        <Field label="Find component"><input value={q} onChange={(e) => { setQ(e.target.value); setPage(1) }} /></Field>
        <State {...components} empty={!components.data?.length} emptyText="No components match.">
          <Table label="Components" head={['Name', 'Version', 'Type', 'Licences', 'Known vulnerabilities']}>
            {components.data?.map((c, i) => (
              <tr key={i}><td>{c.name}</td><td>{c.version}</td><td>{c.type}</td><td>{c.licenses.join(', ') || 'not reported'}</td>
                <td>{(c.vulnerabilities ?? []).map((v: Row) => <span key={v.rule_id} className="count"><Badge value={v.severity} /> {v.rule_id}</span>)}
                  {!c.vulnerabilities?.length && <span className="muted">none recorded</span>}</td></tr>
            ))}
          </Table>
        </State>
        <Pager meta={components.meta} onPage={setPage} />
      </State>
    </section>
  )
}

export function SbomExplorer() {
  const projects = useProjects()
  const [chosen, setChosen] = useState<number | null>(null)
  const id = chosen ?? projects.data?.[0]?.id
  return (
    <>
      <h1>SBOM explorer</h1>
      <State {...projects} empty={!projects.data?.length} emptyText="No projects registered.">
        <Field label="Project">
          <select value={id} onChange={(e) => setChosen(Number(e.target.value))}>
            {projects.data?.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
          </select>
        </Field>
        {id && <Sboms key={id} projectId={id} />}
      </State>
    </>
  )
}
