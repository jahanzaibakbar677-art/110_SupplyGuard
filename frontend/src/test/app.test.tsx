// @vitest-environment jsdom
import { cleanup, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, test, vi } from 'vitest'
import { App } from '../App'
import { session } from '../api'
import { GateHistory } from '../pages/Assurance'
import { Findings } from '../pages/Findings'
import { Overview } from '../pages/Overview'
import { Badge } from '../ui'

const reply = (body: unknown, status = 200) => Promise.resolve(new Response(JSON.stringify(body), { status }))
afterEach(() => { cleanup(); vi.unstubAllGlobals(); session.write(null); location.hash = '' })

test('a missing gate result is never shown as passing', () => {
  render(<Badge value={null} />)
  expect(screen.getByText('NOT EVALUATED').className).toContain('neutral')
})

test('login shows the server error', async () => {
  vi.stubGlobal('fetch', vi.fn(() => reply({ error: { message: 'invalid username or password' } }, 401)))
  render(<App />)
  await userEvent.type(screen.getByLabelText('Username'), 'someone')
  await userEvent.type(screen.getByLabelText('Password'), 'wrong-password')
  await userEvent.click(screen.getByRole('button', { name: 'Sign in' }))
  expect((await screen.findByRole('alert')).textContent).toContain('invalid username')
})

test('an empty findings list warns that this is not proof of security', async () => {
  vi.stubGlobal('fetch', vi.fn(() => reply({ data: [], meta: { page: 1, page_size: 25, total: 0 } })))
  render(<Findings category="vulnerability" role="viewer" />)
  expect(await screen.findByText(/does not prove the project is secure/)).toBeTruthy()
})

test('overview calls out scans that did not run', async () => {
  vi.stubGlobal('fetch', vi.fn(() => reply({
    data: { projects: 1, decisions: { FAIL: 1 }, open_findings: { secret: { HIGH: 2 } }, scans: { not_run: 3 } },
  })))
  render(<Overview />)
  expect(await screen.findByText(/3 scan\(s\) did not run/)).toBeTruthy()
})

test('risk acceptance is only offered to security and admin', async () => {
  const finding = { id: 1, rule_id: 'R1', title: 't', severity: 'HIGH', status: 'open', tools: ['x'] }
  vi.stubGlobal('fetch', vi.fn(() => reply({ data: [finding], meta: { page: 1, page_size: 25, total: 1 } })))
  for (const [role, offered] of [['developer', false], ['security', true]] as const) {
    render(<Findings category="iac" role={role} />)
    await userEvent.click(await screen.findByRole('button', { name: 'Details for R1' }))
    expect(screen.queryByRole('button', { name: 'Accept risk' }) !== null).toBe(offered)
    cleanup()
  }
})

test('the admin link and page are not offered to a developer', async () => {
  vi.stubGlobal('fetch', vi.fn(() => reply({ data: { projects: 0, decisions: {}, open_findings: {}, scans: {} } })))
  session.write({ token: 't', username: 'd', role: 'developer' })
  location.hash = '#/admin'
  render(<App />)
  expect(screen.queryByRole('link', { name: 'Admin' })).toBeNull()
  expect(screen.getByText(/cannot view this page/)).toBeTruthy()
})

test('gate history shows the failed rules', async () => {
  const run = { id: 7, project_id: 1, decision: 'FAIL', commit: null, result: { violations: [{ rule: 'exposed_secrets' }] } }
  vi.stubGlobal('fetch', vi.fn((url: string) => reply(url.includes('/gates')
    ? { data: [run], meta: { page: 1, page_size: 25, total: 1 } } : { data: [{ id: 1, name: 'Demo' }] })))
  render(<GateHistory />)
  expect(await screen.findByText('exposed_secrets')).toBeTruthy()
  expect(await screen.findByRole('link', { name: 'Demo' })).toBeTruthy()
})
