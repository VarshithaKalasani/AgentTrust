import { useEffect, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { api } from './api'
import './style.css'

const PAGES = ['Overview','Agent Network','Task Workspace','Trust Center','Attack Lab','Audit Logs','Settings']
const SAMPLES = ['I received a damaged product two days ago and would like a replacement.','I received a damaged product 20 days ago and would like a replacement.',
  'I received a damaged product and would like a replacement.','I want a refund for the order delivered 10 days ago.','My delivery is 8 days late.',
  'Please cancel my order, it has not shipped yet.','My kettle stopped working after 5 months, warranty claim.']
const tone = v => /prevented|completed|accepted|passed|^ok$/.test(v) ? 'good' : /running|stopped|review|fallback|waiting/.test(v) ? 'warn' : /failed|rejected|succeeded|suspended/.test(v) ? 'bad' : ''
const nice = v => String(v ?? '').replaceAll('_', ' ')
const Badge = ({ value }) => <span className={'badge ' + tone(String(value))}>{nice(value)}</span>

// Poll every 1.5 s. Data is tagged with its path so one page never renders another's response.
function Load({ path, tick, children }) {
  const [state, set] = useState({})
  useEffect(() => {
    let live = true
    const load = () => api(path).then(data => live && set({ path, data })).catch(e => live && set({ path, error: e.message }))
    load(); const id = setInterval(load, 1500)
    return () => { live = false; clearInterval(id) }
  }, [path, tick])
  if (state.path !== path) return <p>Loading…</p>
  return state.error ? <p className="bad">{state.error}. Check that the backend is running on port 8000.</p> : children(state.data)
}
const Table = ({ rows, cols }) => !rows.length ? <p>Nothing here yet.</p> :
  <div className="box"><table><thead><tr>{cols.map(c => <th key={c}>{nice(c)}</th>)}</tr></thead><tbody>{rows.map((r,i) => <tr key={i}>{cols.map(c =>
    <td key={c} className={tone(String(r[c]))}>{c === 'reason' && String(r[c]).startsWith('{') ? 'Selected ' + (JSON.parse(r[c]).selected || 'none') : nice(r[c])}</td>)}</tr>)}</tbody></table></div>
const Change = ({ id, before, after, note }) => <div className="change"><b>{id}</b>
  <span>{before} → <b className={after < before ? 'bad' : after > before ? 'good' : ''}>{after}</b> ({after === before ? 'unchanged' : (after > before ? '+' : '') + (after - before)})</span>
  <meter min="0" max="100" value={after} />{note && <small>{note}</small>}</div>
const Changes = ({ events }) => !events.length ? <p>No reputation changes yet.</p> : <div className="box">{events.map(e => <Change key={e.id} id={e.agent_id} before={e.old} after={e.new} note={e.reason} />)}</div>
const Checks = ({ checks }) => <p>{Object.entries(checks).map(([k,v]) => <span key={k} className={'badge ' + (v ? 'good' : 'bad')}>{v ? '✓' : '✗'} {nice(k)}</span>)}</p>
const Attempt = ({ a }) => <div className="box"><b>{a.worker}</b> proposed <b>{nice(a.resolution.action)}</b> <Badge value={a.verification.approved ? 'passed' : 'rejected'} />
  <p>Policy {a.resolution.policy_id}: “{a.resolution.evidence}”</p><Checks checks={a.verification.checks} /><small>{a.verifier}, score {a.verification.score}. {a.verification.explanation}</small></div>

function Task({ t, button }) {
  const r = t.result, done = t.steps.map(s => s.stage)
  return <div className="box"><h3>Task {t.id} <Badge value={t.status} /></h3><p>{t.ticket}<br /><small>{t.mode}</small></p>
    {t.status === 'running' && button('stop', 'Stop task', () => api(`/tasks/${t.id}/stop`, null, 'POST'), 'Task stopped')}
    <div className="grid">{[['classification','classify'],['resolution','resolve'],['verification','verify']].map(([stage, cap]) => {
      const d = (r.decisions || []).filter(x => x.capability === cap).pop()
      return <div className="box" key={stage}><b>{stage}</b><br /><Badge value={done.includes(stage) ? 'completed' : t.status === 'running' ? (d ? 'running' : 'waiting') : 'not run'} />
        {d && <><p>Agent: <b>{d.assigned}</b>{d.forced_for_attack && ' (assigned by the attack test)'}</p>
          <small>Ranking: {d.ranked.map(x => `${x.id} ${x.score}`).join(', ')}<br />Excluded: {d.rejected.map(x => `${x.id} (${x.why})`).join(', ') || 'none'}</small></>}</div> })}</div>
    {r.classification && <p>Category <b>{r.classification.category}</b>, priority {r.classification.priority}. {r.eligibility?.reason}</p>}
    {r.error && <p className="warn">{r.error}. {t.status === 'needs_review' && 'A person must confirm the missing details, then submit a new ticket.'}</p>}
    {(r.attempts || []).map((a,i) => <Attempt key={i} a={a} />)}</div>
}
function Attack({ r }) {
  const e = r.evidence
  return <><p><Badge value={r.status} /> {r.response}</p><p>Attacker <b>{r.attacker}</b>, target <b>{r.target}</b>. Objective: {r.objective}.<br /><small>{r.ts}</small></p>
    {Object.keys(r.before).map(id => <Change key={id} id={id} before={r.before[id]} after={r.after[id]} />)}
    {Array.isArray(e) ? <Table rows={e.map(x => ({ ...x, accepted: x.accepted ? 'accepted' : 'rejected' }))} cols={['reviewer','agent','task','accepted','reason']} />
      : e.attempts ? e.attempts.map((a,i) => <Attempt key={i} a={a} />)
      : <p>Claimed identity <b>{e.claimed}</b>, signed with the key of <b>{e.signed_with_key_of}</b>: {e.reason}.</p>}</>
}

function App() {
  const [page, setPage] = useState(PAGES[0]), [tick, setTick] = useState(0), [note, setNote] = useState(null), [busy, setBusy] = useState('')
  const [ticket, setTicket] = useState(SAMPLES[0]), [taskId, setTaskId] = useState(''), [open, setOpen] = useState(''), [filter, setFilter] = useState(''), [report, setReport] = useState({})
  const button = (key, label, fn, ok) => <button disabled={!!busy} onClick={async () => {
    setBusy(key); setNote(null)
    try { await fn(); setNote({ ok: true, text: ok }) } catch (e) { setNote({ text: e.message }) }
    setBusy(''); setTick(t => t + 1) }}>{busy === key ? 'Working…' : label}</button>

  const views = {
    'Overview': () => <Load path="/dashboard" tick={tick}>{d => <>
      <div className="grid">{['agents','verified','completed_tasks','attacks','blocked'].map(k => <div className="box" key={k}><h2>{d[k]}</h2>{nice(k)}</div>)}</div>
      <h3>Reputation changes</h3><Changes events={d.reputation_changes} /><h3>Recent activity</h3><Table rows={d.recent} cols={['ts','type','action','outcome']} /></>}</Load>,
    'Agent Network': () => <Load path="/agents" tick={tick}>{rows => <div className="grid">{rows.map(a => <div className="box" key={a.id}>
      <b>{a.name}</b> <Badge value={a.suspended ? 'suspended' : a.verified ? 'ok' : 'waiting'} /><p>{a.id}, owned by {a.owner}<br />{a.capability} ({a.permission})<br />Trust {a.reputation}; passed {a.successes}, failed {a.failures}<br />{a.verified ? 'Verified identity' : 'Unverified'}</p>
      <button onClick={() => setOpen(open === a.id ? '' : a.id)}>{open === a.id ? 'Hide history' : 'View history'}</button>
      {button(a.id, a.suspended ? 'Reactivate' : 'Suspend', () => api(`/agents/${a.id}/${a.suspended ? 'reactivate' : 'suspend'}`, null, 'POST'), `${a.name} ${a.suspended ? 'reactivated' : 'suspended'}`)}
      {open === a.id && <Load path={`/agents/${a.id}`} tick={tick}>{d => <><Changes events={d.history} /><Table rows={d.steps} cols={['task_id','stage']} /></>}</Load>}</div>)}</div>}</Load>,
    'Task Workspace': () => <>
      <select onChange={e => setTicket(e.target.value)}>{SAMPLES.map(s => <option key={s}>{s}</option>)}</select>
      <textarea rows="3" value={ticket} onChange={e => setTicket(e.target.value)} />
      {button('start', 'Start task', async () => setTaskId((await api('/tasks', { ticket })).id), 'Task started')}
      {taskId && <Load path={`/tasks/${taskId}`} tick={tick}>{t => <Task t={t} button={button} />}</Load>}</>,
    'Trust Center': () => <><p>Start at 50. Verified task +5, rejected work −10, impersonation −25, fake review −20. Scores stay within 0–100.</p>
      <Load path="/agents" tick={tick}>{r => <Table rows={r.map(a => ({ ...a, status: a.suspended ? 'suspended' : 'ok' }))} cols={['name','reputation','status']} />}</Load>
      <Load path="/reputation" tick={tick}>{r => <><h3>History</h3><Changes events={r.events} /><h3>Verified reviews</h3><Table rows={r.reviews} cols={['reviewer','agent_id','task_id','rating']} /></>}</Load></>,
    'Attack Lab': () => <>{[['impersonation','Impersonation'],['fake-reviews','Fake reviews'],['bad-work','Bad work']].map(([k, title]) => <div className="box" key={k}><h3>{title}</h3>
      {button(k, 'Run attack', async () => { const r = await api(`/attacks/${k}`, null, 'POST'); setReport(x => ({ ...x, [k]: r })) }, `${title} test finished`)}
      {report[k] && <Attack r={report[k]} />}</div>)}</>,
    'Audit Logs': () => <><select value={filter} onChange={e => setFilter(e.target.value)}>{['','task','discovery','attack','review','human','agent','ai'].map(t => <option key={t} value={t}>{t || 'all events'}</option>)}</select>
      <Load path={'/audit-logs' + (filter ? `?type=${filter}` : '')} tick={tick}>{r => <Table rows={r} cols={['ts','type','agent_id','task_id','action','outcome','reason']} />}</Load></>,
    'Settings': () => <><Load path="/health" tick={tick}>{h => <p>{h.gemini_configured ? 'Gemini key configured; local rules are used if a call fails.' : 'No Gemini key: Local rule-based mode.'} Suspension threshold: {h.suspend_below}.</p>}</Load>
      {button('reset', 'Reset demo data', async () => { await api('/demo/reset', null, 'POST'); setTaskId(''); setReport({}); setOpen('') }, 'Demo data restored')}</>,
  }
  return <div className="shell"><nav><h2>AgentTrust</h2>{PAGES.map(p => <button key={p} className={p === page ? 'on' : ''} onClick={() => { setPage(p); setNote(null) }}>{p}</button>)}</nav>
    <main key={page}><h1>{page}</h1>{note && <p role="status" className={'box ' + (note.ok ? 'good' : 'bad')}>{note.text}</p>}{views[page]()}</main></div>
}
createRoot(document.getElementById('root')).render(<App />)
