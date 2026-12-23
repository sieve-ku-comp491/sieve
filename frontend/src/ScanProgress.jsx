import { useEffect, useState } from 'react'
import './scan.css'
import { postJson } from './api.js'
import { UNDECIDED, classes, money, plural, repoName, toolName, when } from './format.js'
import { Banner, Button, Empty, PageHead, Panel, Problem, Step, ToolMark } from './ui.jsx'

// A scan's progress page (issue #123): where the worker is with the scan, from
// the queue through the checkout and the analyzers to the triage run. `scan`
// is App's read of GET /scans/{id}, which has all of it: the scan's status,
// its plug-in runs, its latest triage run and its findings per state. While
// something is still going, the page reads it again every two seconds.

const REFRESH_MS = 2000
// The worker records the triage run as soon as the scan job ends (app.worker),
// so a scan that has just ended with findings and no run yet is read a little
// longer before the page says no run was queued.
const GRACE_MS = 30_000
const ENDED = ['completed', 'partial', 'failed']
const RUN_ENDED = ['succeeded', 'skipped', 'failed', 'timed_out']
const NOT_TRIAGED = ['new', 'grouped']

function words(status) {
  return status.replaceAll('_', ' ')
}

function duration(ms) {
  const s = Math.max(0, Math.round(ms / 1000))
  if (s < 60) return `${s} s`
  const m = Math.floor(s / 60)
  if (m < 60) return s % 60 ? `${m} min ${s % 60} s` : `${m} min`
  return `${Math.floor(m / 60)} h ${m % 60} min`
}

function sentence(text) {
  return /[.!?]$/.test(text) ? text : `${text}.`
}

// How long from start to end, or to now while there is no end.
function span(start, end, now) {
  if (!start) return ''
  return duration((end ? Date.parse(end) : now) - Date.parse(start))
}

// The analyzers the scan asked for, or every one when it asked for none
// (issue #125).
function analyzers(scan) {
  if (!scan.plugins) return 'every analyzer'
  const names = scan.plugins.map(toolName)
  return names.length === 1 ? names[0] : `${names.slice(0, -1).join(', ')} and ${names.at(-1)}`
}

// The languages found in the checkout, without the * of a plug-in that reads
// every language.
function languagesOf(scan) {
  return scan.languages.filter((name) => name !== '*')
}

// What the scan asked for: a branch, tag or short hash, a full hash, or HEAD,
// which the API records for the default branch (app.scan.exporter).
function asked(scan) {
  if (scan.requested_ref === 'HEAD') return 'the default branch'
  return scan.requested_ref ?? scan.commit_sha?.slice(0, 12) ?? 'the default branch'
}

// With accounts, no run comes by itself while no AI key is connected.
function awaitsTriage(scan, now, account) {
  return (
    !(account?.accounts && account.triage_models.length === 0) &&
    scan.status !== 'failed' &&
    scan.finding_count > 0 &&
    !scan.triage_run &&
    now - Date.parse(scan.finished_at) < GRACE_MS
  )
}

function isLive(scan, now, account) {
  if (!scan) return false
  if (!ENDED.includes(scan.status)) return true
  if (scan.triage_run) return scan.triage_run.status === 'running'
  return awaitsTriage(scan, now, account)
}

export default function ScanProgress({ scan, scanId, account }) {
  const data = scan.data
  const [now, setNow] = useState(() => Date.now())
  const live = isLive(data, now, account)
  const reload = scan.reload
  useEffect(() => {
    if (!live) return undefined
    const poll = window.setInterval(reload, REFRESH_MS)
    const tick = window.setInterval(() => setNow(Date.now()), 1000)
    return () => {
      window.clearInterval(poll)
      window.clearInterval(tick)
    }
  }, [live, reload])

  if (!data) {
    return scan.error ? <Problem error={scan.error} /> : <Empty loading>Reading the scan.</Empty>
  }

  const { runs, triage_run: triage, state_counts: counts } = data
  const total = Object.values(counts).reduce((sum, count) => sum + count, 0)
  const triaged = total - NOT_TRIAGED.reduce((sum, state) => sum + (counts[state] ?? 0), 0)
  // The findings still waiting for a decision. state_counts leaves out the
  // hidden findings, which an earlier review already decided.
  const undecided = UNDECIDED.reduce((sum, state) => sum + (counts[state] ?? 0), 0)
  const ended = ENDED.includes(data.status)
  const failed = data.status === 'failed'
  const checkedOut = runs.length > 0 || data.languages.length > 0 || (ended && !failed)
  const waiting = awaitsTriage(data, now, account)
  const ready = ended && !failed && !waiting && (!triage || triage.status !== 'running')
  const facts = {
    data,
    runs,
    triage,
    total,
    triaged,
    undecided,
    ended,
    failed,
    checkedOut,
    waiting,
    now,
  }
  const queue = `#/scans/${scanId}`

  return (
    <div className="s-page">
      <PageHead
        state={live ? 'triaged' : ready ? 'approved' : undefined}
        crumbs={[{ href: '#/scan', text: 'Start a scan' }]}
        eyebrow={data.commit_sha?.slice(0, 7) ?? (data.requested_ref === 'HEAD' ? '' : asked(data))}
        title={repoName(data.repo_url)}
        meta={<span aria-live="polite">{headline(facts)}</span>}
      />
      {scan.error && <Problem error={scan.error} />}
      {failed && (
        <Banner kind="err" title="The scan failed.">
          {data.error ?? 'No analyzer ran.'}
        </Banner>
      )}
      {triage?.status === 'failed' && (
        <Banner kind="err" title="Triage failed.">
          {sentence(triage.error ?? 'No reason given')} The findings can still be reviewed without
          verdicts.
          {account?.accounts && (
            <>
              {' '}
              <a href="#/account">Your AI keys</a>
            </>
          )}
        </Banner>
      )}
      {ready && total > 0 && (
        <Banner
          title={undecided > 0 ? 'Ready to review.' : 'Reviewed.'}
          action={
            <Button variant={undecided > 0 ? 'primary' : undefined} className="s-wide" href={queue}>
              Open the review queue
            </Button>
          }
        >
          {waitText(undecided)}
        </Banner>
      )}
      <div className="s-cols">
        <div className="s-main">
          <Panel
            label="Progress"
            flush
            right={
              live ? 'Updates every 2 seconds' : ended ? `Ended ${when(data.finished_at)}` : null
            }
          >
            <ol className="s-steps">
              <QueuedStep {...facts} />
              <CheckoutStep {...facts} />
              <AnalyzersStep {...facts} />
              <TriageStep {...facts} scanId={scanId} account={account} reload={reload} />
              <ReviewStep {...facts} ready={ready} queue={queue} />
            </ol>
          </Panel>
        </div>
        <div className="s-rail">
          <Panel label="Scan">
            <Facts {...facts} />
          </Panel>
        </div>
      </div>
    </div>
  )
}

// How many findings wait for a decision, or that none does.
function waitText(undecided) {
  if (undecided === 0) return 'Every finding has a decision.'
  return `${undecided} ${plural(undecided, 'finding waits', 'findings wait')} for a decision.`
}

function headline({ data, runs, triage, total, triaged, undecided, failed, checkedOut, waiting }) {
  const runsEnded = runs.filter((run) => RUN_ENDED.includes(run.status)).length
  if (data.status === 'queued') return 'Waiting for the worker.'
  if (failed) return 'The scan failed.'
  if (data.status === 'running') {
    return checkedOut
      ? `Running the analyzers: ${runsEnded} of ${runs.length} done.`
      : 'Cloning the repository.'
  }
  if (waiting) return 'Queueing the triage run.'
  if (triage?.status === 'running') return `Triaging: ${triaged} of ${total} findings.`
  if (triage?.status === 'failed') return 'Triage failed.'
  if (data.finding_count === 0) return 'Done: the analyzers found nothing to review.'
  if (total === 0) return 'Done: earlier reviews already decided every finding.'
  if (triage?.status === 'stopped_at_budget') {
    return `Triage stopped at its budget with ${total - triaged} ${plural(total - triaged, 'finding', 'findings')} untriaged. ${waitText(undecided)}`
  }
  const cost = triage ? ` Triage cost ${money(triage.cost_usd)}.` : ''
  return `${waitText(undecided)}${cost}`
}

function QueuedStep({ data, now }) {
  if (data.status === 'queued') {
    return (
      <Step
        state="now"
        word="waiting"
        title="Queued"
        note={`Waiting for the worker: ${span(data.created_at, null, now)} so far.`}
      />
    )
  }
  const after = data.started_at ? ` after ${span(data.created_at, data.started_at, now)}` : ''
  return <Step state="done" title="Queued" note={`The worker picked the scan up${after}.`} />
}

function CheckoutStep({ data, failed, checkedOut }) {
  const ref = asked(data)
  if (data.status === 'queued') {
    return <Step state="wait" title="Checkout" note={`Clones the repository at ${ref}.`} />
  }
  if (failed && !checkedOut) return <Step state="bad" title="Checkout" note={data.error} />
  if (!checkedOut) {
    return <Step state="now" title="Checkout" note={`Cloning the repository at ${ref}.`} />
  }
  const found = languagesOf(data)
  const languages = found.length > 0 ? `, ${found.join(', ')}` : ''
  const commit = data.commit_sha ? `Commit ${data.commit_sha.slice(0, 7)}` : 'Checked out'
  return <Step state="done" title="Checkout" note={`${commit}${languages}.`} />
}

function AnalyzersStep({ data, runs, ended, failed, checkedOut, now }) {
  const runsEnded = runs.filter((run) => RUN_ENDED.includes(run.status)).length
  const results = runs.reduce((sum, run) => sum + (run.result_count ?? 0), 0)
  let state = 'done'
  let note = `${runs.length} ${plural(runs.length, 'analyzer', 'analyzers')} found ${data.finding_count} ${plural(data.finding_count, 'finding', 'findings')}.`
  if (!checkedOut) {
    state = failed ? 'skip' : 'wait'
    note = failed
      ? 'Did not run.'
      : `Runs ${analyzers(data)} for the languages of the checkout, two at a time.`
  } else if (!ended) {
    state = 'now'
    note =
      runs.length === 0
        ? 'Choosing the analyzers.'
        : `${runsEnded} of ${runs.length} done, ${results} ${plural(results, 'result', 'results')} so far.`
  } else if (failed) {
    state = 'bad'
    note = data.error
  } else if (data.status === 'partial') {
    state = 'warn'
    note = `Not every analyzer succeeded. ${note}`
  }
  return (
    <Step state={state} title="Analyzers" note={note}>
      {runs.length > 0 && <Runs runs={runs} now={now} />}
    </Step>
  )
}

const RUN_TONE = {
  building: 'is-now',
  running: 'is-now',
  succeeded: 'is-ok',
  failed: 'is-bad',
  timed_out: 'is-bad',
}

function Runs({ runs, now }) {
  return (
    <table className="s-runs">
      <thead>
        <tr>
          <th scope="col">Analyzer</th>
          <th scope="col">Status</th>
          <th scope="col" className="s-num">
            Files
          </th>
          <th scope="col" className="s-num">
            Results
          </th>
          <th scope="col" className="s-num">
            Time
          </th>
        </tr>
      </thead>
      <tbody>
        {runs.map((run) => (
          <tr key={run.id}>
            <td>
              <ToolMark tool={run.plugin} /> <span className="mono">{run.tool_version}</span>
              {run.reason && (
                <span className={classes('s-why', RUN_TONE[run.status])}>{words(run.reason)}</span>
              )}
            </td>
            <td className={classes('s-st', RUN_TONE[run.status])}>{words(run.status)}</td>
            <td className="s-num">{run.files_scanned ?? ''}</td>
            <td className="s-num">
              {run.result_count ?? ''}
              {run.dropped_count > 0 && `, ${run.dropped_count} dropped`}
            </td>
            <td className="s-num">{span(run.started_at, run.finished_at, now)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

function TriageStep({
  data,
  triage,
  total,
  triaged,
  ended,
  failed,
  waiting,
  now,
  scanId,
  account,
  reload,
}) {
  let state
  let note
  if (failed) {
    state = 'skip'
    note = 'Runs only after a completed or partial scan.'
  } else if (!ended) {
    state = 'wait'
    note =
      'Starts when the scan ends: the false-positive check and a CVSS v4.0 score for each finding.'
  } else if (waiting) {
    state = 'now'
    note = 'Queueing the triage run.'
  } else if (!triage) {
    state = 'skip'
    note =
      data.finding_count === 0
        ? 'No findings to triage.'
        : !account || account.triage_models.length > 0
          ? 'This scan has not been triaged.'
          : account.accounts
            ? 'No AI key is connected, so the findings have no AI verdicts.'
            : 'Triage is turned off with SIEVE_TRIAGE_MODELS.'
  } else if (triage.status === 'running') {
    state = 'now'
    note = `${triaged} of ${total} ${plural(total, 'finding', 'findings')} triaged, ${span(triage.created_at, null, now)} so far.`
  } else if (triage.status === 'failed') {
    state = 'bad'
    note = `Stopped: ${triage.error ?? 'no reason given'}`
  } else if (triage.status === 'stopped_at_budget') {
    state = 'warn'
    note = `Stopped at its budget: ${triaged} of ${total} findings triaged, the others stay untriaged.`
  } else {
    state = 'done'
    note = `${triaged} of ${total} ${plural(total, 'finding', 'findings')} triaged in ${span(triage.created_at, triage.finished_at, now)}.`
  }
  const left = ended && !failed && !waiting && triage?.status !== 'running' && triaged < total
  const share = total > 0 ? Math.round((triaged / total) * 100) : 0
  const spent =
    triage?.budget_usd > 0 ? Math.min(100, (triage.cost_usd / triage.budget_usd) * 100) : 0
  return (
    <Step state={state} title="Triage" note={note}>
      {triage && (
        <div className="s-meters">
          <div>
            <p className="s-kv-line">
              <span>Findings triaged</span>
              <span>{share}%</span>
            </p>
            <div
              className="s-bar"
              role="img"
              aria-label={`${share} percent of the findings triaged`}
            >
              <i style={{ width: `${share}%` }} />
            </div>
          </div>
          <div>
            <p className="s-kv-line">
              <span>Spent</span>
              <span>
                {money(triage.cost_usd)} of {money(triage.budget_usd)}
              </span>
            </p>
            <div
              className="s-bar is-spend"
              role="img"
              aria-label={`${Math.round(spent)} percent of the triage budget spent`}
            >
              <i style={{ width: `${spent}%` }} />
            </div>
          </div>
        </div>
      )}
      {left && (
        <StartTriage scanId={scanId} account={account} reload={reload}>
          {!triage ? 'Triage now' : triaged > 0 ? 'Triage the rest' : 'Try again'}
        </StartTriage>
      )}
    </Step>
  )
}

// Triage that the worker didn't start by itself, or that ended before it was
// through. Findings that have a verdict keep it.
function StartTriage({ scanId, account, reload, children }) {
  const [sending, setSending] = useState(false)
  const [problem, setProblem] = useState(null)
  if (!account) return null
  if (account.triage_models.length === 0) {
    if (!account.accounts) return null
    return (
      <span className="s-act">
        <Button variant="primary" className="s-wide" href="#/account">
          Connect an AI key
        </Button>
      </span>
    )
  }

  async function start() {
    setSending(true)
    setProblem(null)
    try {
      await postJson(`/scans/${scanId}/triage`, {})
      // The button goes away once the page has read the new run, so it stays off until then.
      reload()
    } catch (error) {
      setProblem(error)
      setSending(false)
    }
  }

  return (
    <>
      {problem && <Problem error={problem} />}
      <span className="s-act">
        <Button className="s-wide" disabled={sending} busy={sending} onClick={start}>
          {children}
        </Button>
      </span>
    </>
  )
}

function ReviewStep({ data, triage, total, undecided, failed, ready, queue }) {
  if (failed) return <Step state="skip" title="Review" note="Nothing to review." />
  if (ready && total === 0) {
    const note =
      data.finding_count === 0
        ? 'The analyzers found nothing to review.'
        : 'Earlier reviews already decided every finding.'
    return <Step state="done" title="Review" note={note} />
  }
  if (ready && undecided === 0) {
    return (
      <Step state="done" title="Review" note="Every finding has a decision.">
        <span className="s-act">
          <Button className="s-wide" href={queue}>
            Open the review queue
          </Button>
        </span>
      </Step>
    )
  }
  if (ready) {
    return (
      <Step state="now" word="next" title="Review" note={waitText(undecided)}>
        <span className="s-act">
          <Button variant="primary" className="s-wide" href={queue}>
            Open the review queue
          </Button>
        </span>
      </Step>
    )
  }
  if (total > 0 && triage) {
    return (
      <Step
        state="wait"
        title="Review"
        note="The queue already lists the findings, and verdicts appear as triage saves them."
      >
        <span className="s-act">
          <Button className="s-wide" href={queue}>
            Open the review queue
          </Button>
        </span>
      </Step>
    )
  }
  return <Step state="wait" title="Review" note="Opens once the scan has findings." />
}

function Facts({ data, triage, total, ended, now }) {
  const models = triage ? [triage.model, triage.second_model].filter(Boolean).join(', then ') : ''
  return (
    <dl className="s-facts">
      <dt>Repository</dt>
      <dd className="mono">{data.repo_url.replace(/^https:\/\//, '')}</dd>
      <dt>Asked for</dt>
      <dd>{asked(data)}</dd>
      {data.commit_sha && (
        <>
          <dt>Commit</dt>
          <dd className="mono">{data.commit_sha.slice(0, 12)}</dd>
        </>
      )}
      {languagesOf(data).length > 0 && (
        <>
          <dt>Languages</dt>
          <dd>{languagesOf(data).join(', ')}</dd>
        </>
      )}
      <dt>Analyzers</dt>
      <dd>
        {data.plugins ? data.plugins.map(toolName).join(', ') : 'every one for its languages'}
      </dd>
      <dt>Queued</dt>
      <dd>{when(data.created_at)}</dd>
      {data.started_at && (
        <>
          <dt>Scan time</dt>
          <dd>{span(data.started_at, data.finished_at, now)}</dd>
        </>
      )}
      {ended && (
        <>
          <dt>Findings</dt>
          <dd>
            {data.finding_count}
            {data.hidden_count > 0 && `, ${data.hidden_count} hidden by earlier reviews`}
          </dd>
        </>
      )}
      {triage && (
        <>
          <dt>Models</dt>
          <dd>{models}</dd>
          <dt>Budget</dt>
          <dd>{money(triage.budget_usd)}</dd>
          {triage.status !== 'running' && total > 0 && (
            <>
              <dt>Per finding</dt>
              <dd>{money(triage.cost_usd / total)}</dd>
            </>
          )}
        </>
      )}
    </dl>
  )
}
