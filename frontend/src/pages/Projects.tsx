import { useState } from 'react'
import { request, type Row } from '../api'
import { Badge, Field, Pager, Select, State, Table, useAction, useFetch, values, when } from '../ui'

export function Projects({ role }: { role: string }) {
  const [filter, setFilter] = useState({ q: '', environment: '', page: 1 })
  const query = new URLSearchParams({ q: filter.q, environment: filter.environment, page: String(filter.page) })
  const projects = useFetch<Row[]>(`/projects?${query}`)
  const action = useAction(projects.reload)
  const manager = role === 'admin' || role === 'security'
  return (
    <section>
      <h1>Projects</h1>
      <div className="filters">
        <Field label="Search"><input value={filter.q} onChange={(e) => setFilter({ ...filter, q: e.target.value, page: 1 })} /></Field>
        <Select label="Environment" value={filter.environment} options={['development', 'staging', 'production']}
          onChange={(environment) => setFilter({ ...filter, environment, page: 1 })} />
      </div>
      <State {...projects} empty={!projects.data?.length} emptyText="No projects registered.">
        <Table label="Projects" head={['Project', 'Environment', 'Owner', 'Policy', 'Latest gate', 'Last scan']}>
          {projects.data?.map((p) => (
            <tr key={p.id}>
              <td><a href={`#/projects/${p.id}`}>{p.name}</a><br /><span className="muted">{p.key}</span></td>
              <td>{p.environment}</td><td>{p.owner}</td>
              <td>{p.policy.name} v{p.policy.version} ({p.policy.mode})</td>
              <td><Badge value={p.latest_decision} /></td><td>{when(p.last_scan_at)}</td>
            </tr>
          ))}
        </Table>
      </State>
      <Pager meta={projects.meta} onPage={(page) => setFilter({ ...filter, page })} />
      {manager && (
        <form className="panel" onSubmit={async (e) => {
          const form = e.currentTarget
          const v = values(e)
          const ok = await action.run(() => request('/projects', 'POST', {
            ...v, technologies: v.technologies.split(',').map((t) => t.trim()).filter(Boolean),
          }))
          if (ok) form.reset()
        }}>
          <h2>Register a project</h2>
          <Field label="Name"><input name="name" required /></Field>
          <Field label="Key (also the workspace folder)"><input name="key" required pattern="[a-z][a-z0-9\-]{1,49}" /></Field>
          <Field label="Repository URL (https, no credentials)"><input name="repository_url" type="url" required /></Field>
          <Field label="Provider"><select name="provider">{['github', 'gitlab', 'bitbucket', 'other'].map((o) => <option key={o}>{o}</option>)}</select></Field>
          <Field label="Default branch"><input name="default_branch" defaultValue="main" /></Field>
          <Field label="Technologies (comma separated)"><input name="technologies" /></Field>
          <Field label="Owner (username)"><input name="owner" required /></Field>
          <Field label="Environment"><select name="environment">{['development', 'staging', 'production'].map((o) => <option key={o}>{o}</option>)}</select></Field>
          <button disabled={action.busy}>Register</button>
          {action.alert}
        </form>
      )}
    </section>
  )
}
