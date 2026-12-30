import type { Row } from '../api'
import { Badge, State, useFetch } from '../ui'

const LEVELS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN']

export function Overview() {
  const state = useFetch<Row>('/reports/overview', 10000)
  const data = state.data
  return (
    <section>
      <h1>Security overview</h1>
      <State {...state}>
        {data && (
          <>
            <div className="cards">
              <div className="card"><span>Projects</span><strong>{data.projects}</strong></div>
              {Object.entries(data.decisions as Record<string, number>).map(([name, n]) => (
                <div className="card" key={name}><Badge value={name} /><strong>{n}</strong></div>
              ))}
            </div>
            <h2>Open findings by severity</h2>
            {Object.keys(data.open_findings).length === 0 && <p className="empty">No open findings recorded.</p>}
            {Object.entries(data.open_findings as Record<string, Record<string, number>>).map(([category, counts]) => (
              <div key={category} className="panel">
                <h3>{category}</h3>
                {LEVELS.filter((l) => counts[l]).map((l) => <span key={l} className="count"><Badge value={l} /> {counts[l]}</span>)}
              </div>
            ))}
            {data.scans.not_run > 0 && <p className="alert">{data.scans.not_run} scan(s) did not run. Their results are missing, not clean.</p>}
          </>
        )}
      </State>
    </section>
  )
}
