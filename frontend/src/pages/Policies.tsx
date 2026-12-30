import { request, type Row } from '../api'
import { Field, State, Table, useAction, useFetch, values } from '../ui'

export function Policies({ role }: { role: string }) {
  const policies = useFetch<Row[]>('/policies?page_size=100')
  const action = useAction(policies.reload)
  return (
    <section>
      <h1>Policies</h1>
      <p className="muted">Versions are immutable. Saving an existing name creates the next version; assign it to a project to use it.</p>
      <State {...policies}>
        <Table label="Policy versions" head={['Policy', 'Mode', 'Limits (critical / high / secrets / IaC)', 'Requires']}>
          {policies.data?.map((p) => (
            <tr key={p.id}>
              <td>{p.name} v{p.version}</td><td>{p.mode}</td>
              <td>{p.rules.max_critical} / {p.rules.max_high} / {p.rules.max_secrets} / {p.rules.max_iac_failures}</td>
              <td>{[...p.rules.required_scans, p.rules.require_sbom && 'SBOM', p.rules.require_signature && 'signature',
                p.rules.require_provenance && 'provenance'].filter(Boolean).join(', ')}</td>
            </tr>
          ))}
        </Table>
      </State>
      {(role === 'admin' || role === 'security') && (
        <form className="panel" onSubmit={(e) => {
          const v = values(e)
          action.run(() => request('/policies', 'POST', {
            name: v.name, mode: v.mode,
            rules: {
              max_critical: Number(v.critical), max_high: Number(v.high), max_secrets: Number(v.secrets), max_iac_failures: Number(v.iac),
              require_sbom: v.sbom === 'on', require_signature: v.signature === 'on', require_provenance: v.provenance === 'on',
              max_scan_age_hours: Number(v.age),
              trusted_builders: v.builders.split('\n').map((b) => b.trim()).filter(Boolean),
            },
          }))
        }}>
          <h2>New policy version</h2>
          <Field label="Name"><input name="name" required pattern="[a-z][a-z0-9\-]{2,79}" /></Field>
          <Field label="Mode"><select name="mode"><option>enforced</option><option>advisory</option></select></Field>
          {[['critical', 0], ['high', 5], ['secrets', 0], ['iac', 0]].map(([name, def]) => (
            <Field key={name} label={`Maximum ${name}`}><input type="number" min={0} name={String(name)} defaultValue={def} required /></Field>
          ))}
          <Field label="Maximum scan age in hours (0 = no limit)"><input type="number" min={0} name="age" defaultValue={0} required /></Field>
          {['sbom', 'signature', 'provenance'].map((name) => (
            <label key={name} className="check"><input type="checkbox" name={name} defaultChecked /> Require {name}</label>
          ))}
          <Field label="Trusted builder ids (one per line)"><textarea name="builders" rows={2} /></Field>
          <button disabled={action.busy}>Save version</button>
          {action.alert}
        </form>
      )}
    </section>
  )
}
