import { useState } from 'react'
import { request, type Row } from '../api'
import { Field, Pager, State, Table, useAction, useFetch, values, when } from '../ui'

const ROLES = ['admin', 'security', 'developer', 'viewer']

function Users({ self }: { self: string }) {
  const users = useFetch<Row[]>('/users?page_size=100')
  const action = useAction(users.reload)
  return (
    <section>
      <h2>Users</h2>
      {action.alert}
      <State {...users} empty={!users.data?.length}>
        <Table label="Users" head={['Username', 'Role', 'Active', '']}>
          {users.data?.map((u) => (
            <tr key={u.id}>
              <td>{u.username}</td>
              <td>
                <select aria-label={`Role of ${u.username}`} value={u.role} disabled={u.username === self || action.busy}
                  onChange={(e) => action.run(() => request(`/users/${u.id}`, 'PATCH', { role: e.target.value }))}>
                  {ROLES.map((r) => <option key={r}>{r}</option>)}
                </select>
              </td>
              <td>{u.active ? 'yes' : 'no'}</td>
              <td>{u.username !== self && (
                <button onClick={() => action.run(() => request(`/users/${u.id}`, 'PATCH', { active: !u.active }))}>
                  {u.active ? 'Deactivate' : 'Activate'}
                </button>
              )}</td>
            </tr>
          ))}
        </Table>
      </State>
      <form className="panel" onSubmit={async (e) => {
        const form = e.currentTarget
        const v = values(e)
        if (await action.run(() => request('/users', 'POST', v))) form.reset()
      }}>
        <h3>Add a user</h3>
        <Field label="Username"><input name="username" required pattern="[a-z0-9_.\-]{3,64}" /></Field>
        <Field label="Password (12 or more characters)"><input name="password" type="password" autoComplete="new-password" required minLength={12} /></Field>
        <Field label="Role"><select name="role" defaultValue="developer">{ROLES.map((r) => <option key={r}>{r}</option>)}</select></Field>
        <button disabled={action.busy}>Create user</button>
      </form>
    </section>
  )
}

function Audit() {
  const [page, setPage] = useState(1)
  const audit = useFetch<Row[]>(`/audit?page=${page}`)
  return (
    <section>
      <h2>Audit log</h2>
      <State {...audit} empty={!audit.data?.length} emptyText="No audit events.">
        <Table label="Audit log" head={['When', 'Actor', 'Action', 'Subject', 'Detail']}>
          {audit.data?.map((a) => (
            <tr key={a.id}>
              <td>{when(a.created_at)}</td><td>{a.actor}</td><td>{a.action}</td><td>{a.subject}</td>
              <td className="mono small">{JSON.stringify(a.detail)}</td>
            </tr>
          ))}
        </Table>
      </State>
      <Pager meta={audit.meta} onPage={setPage} />
    </section>
  )
}

export function Admin({ role, username }: { role: string; username: string }) {
  if (role !== 'admin' && role !== 'security') return <p className="alert">Your role cannot view this page.</p>
  return (
    <>
      <h1>Administration</h1>
      {role === 'admin' && <Users self={username} />}
      <Audit />
    </>
  )
}
