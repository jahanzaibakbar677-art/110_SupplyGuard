import { useEffect, useState } from 'react'
import { request, session, type Session } from './api'
import { Admin } from './pages/Admin'
import { GateHistory } from './pages/Assurance'
import { CiGuide } from './pages/CiGuide'
import { Findings } from './pages/Findings'
import { Overview } from './pages/Overview'
import { Policies } from './pages/Policies'
import { ProjectDetail } from './pages/ProjectDetail'
import { Projects } from './pages/Projects'
import { SbomExplorer, Scans } from './pages/Scans'
import { Field, useAction, values } from './ui'

const NAV = [['', 'Overview'], ['projects', 'Projects'], ['scans', 'Scans'], ['vulnerabilities', 'Vulnerabilities'],
  ['secrets', 'Secrets'], ['containers', 'Containers'], ['infrastructure', 'Infrastructure'], ['sboms', 'SBOMs'],
  ['gates', 'Gates'], ['policies', 'Policies'], ['ci', 'CI/CD'], ['admin', 'Admin']]
const FINDINGS: Record<string, string> = {
  vulnerabilities: 'vulnerability', secrets: 'secret', containers: 'container', infrastructure: 'iac',
}

function Login({ onLogin }: { onLogin: (s: Session) => void }) {
  const action = useAction()
  return (
    <main className="login">
      <h1>SupplyGuard</h1>
      <form className="panel" onSubmit={(e) => {
        const v = values(e)
        action.run(async () => {
          const { data } = await request<Session>('/auth/login', 'POST', v)
          session.write(data)
          onLogin(data)
        })
      }}>
        <Field label="Username"><input name="username" autoComplete="username" required /></Field>
        <Field label="Password"><input name="password" type="password" autoComplete="current-password" required /></Field>
        <button disabled={action.busy}>Sign in</button>
        {action.alert}
      </form>
    </main>
  )
}

export function App() {
  const [user, setUser] = useState(session.read)
  const [route, setRoute] = useState(location.hash)
  useEffect(() => {
    const change = () => setRoute(location.hash)
    addEventListener('hashchange', change)
    return () => removeEventListener('hashchange', change)
  }, [])
  if (!user) return <Login onLogin={setUser} />
  const [page = '', id] = route.replace(/^#\/?/, '').split('/')
  return (
    <>
      <header>
        <strong>SupplyGuard</strong>
        <nav aria-label="Main">
          {NAV.filter(([path]) => path !== 'admin' || user.role === 'admin' || user.role === 'security').map(([path, label]) => <a key={label} href={`#/${path}`} aria-current={page === path ? 'page' : undefined}>{label}</a>)}
        </nav>
        <span>{user.username} ({user.role})</span>
        <button onClick={() => { session.write(null); setUser(null) }}>Sign out</button>
      </header>
      <main>
        {page === 'projects' && id ? <ProjectDetail key={id} id={Number(id)} role={user.role} />
          : page === 'projects' ? <Projects role={user.role} />
          : FINDINGS[page] ? <Findings key={page} category={FINDINGS[page]} role={user.role} />
          : page === 'scans' ? <Scans role={user.role} />
          : page === 'sboms' ? <SbomExplorer />
          : page === 'gates' ? <GateHistory />
          : page === 'admin' ? <Admin role={user.role} username={user.username} />
          : page === 'policies' ? <Policies role={user.role} />
          : page === 'ci' ? <CiGuide />
          : <Overview />}
      </main>
    </>
  )
}
