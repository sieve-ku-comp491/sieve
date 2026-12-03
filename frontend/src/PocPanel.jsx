import { useEffect, useState } from 'react'
import { postJson, useApi } from './api.js'
import { when } from './format.js'
import { Button, Icon, Panel, PocMark, Section } from './ui.jsx'

// The proof of concept of a report (docs/poc.md), beside the export check: the
// guide's steps, its approval and the sandbox check of its PoC against a local
// copy of the target. A guide from the model and a check are jobs that the
// worker runs, so the panel reads the PoC again while one is going.

const POLL_MS = 3000
const NO_NAME = 'Type your name in the Researcher field at the top first.'

function active(job) {
  return job?.status === 'queued' || job?.status === 'running'
}

function madeBy(guide) {
  return guide.source === 'llm_draft'
    ? 'drafted by the AI'
    : `written by ${guide.author ?? 'a reviewer'}`
}

// What has to be in the last answer for a check to say verified. The approval
// is where a person makes sure that only the attack can produce it.
function Success({ poc }) {
  const success = poc?.success ?? {}
  return (
    <>
      Verified means the last answer
      {success.status != null && ` has status ${success.status} and`} contains{' '}
      <code className="poc-mark">{success.body_contains}</code>. Read the guide below and approve
      it only if a normal answer can&apos;t contain that.
    </>
  )
}

// One step of the PoC as a row of the export check: a mark, what it is, and the
// button that does what is missing.
function Row({ ok, note, action, children }) {
  return (
    <li className={ok ? 'r-ok' : undefined}>
      <span className="r-well">
        <Icon name={ok ? 'check' : 'cross'} size={12} />
      </span>
      <span className="r-what">
        {children}
        {note && <span className="r-note">{note}</span>}
        {action && <span className="r-act">{action}</span>}
      </span>
      <span className="r-state">{ok ? 'done' : 'missing'}</span>
    </li>
  )
}

export default function PocPanel({ report, reviewer }) {
  const path = `/reports/${report.id}/poc`
  const poc = useApi(path)
  const [busy, setBusy] = useState(null)
  const [problem, setProblem] = useState(null)

  const data = poc.data
  const working = active(data?.guide_job) || active(data?.check_job)
  const reload = poc.reload
  useEffect(() => {
    if (!working) return undefined
    const timer = window.setInterval(reload, POLL_MS)
    return () => window.clearInterval(timer)
  }, [working, reload])

  if (!data) return null

  async function act(kind, send) {
    if (!reviewer) {
      setProblem(NO_NAME)
      document.getElementById('reviewer')?.focus()
      return
    }
    setBusy(kind)
    setProblem(null)
    try {
      await send()
    } catch (error) {
      setProblem(error.message)
    } finally {
      reload()
      setBusy(null)
    }
  }

  const guide = data.guide
  const latest = data.checks.find((check) => check.guide_version === guide?.version) ?? null
  const locked = Boolean(busy) || working
  const guideJob = data.guide_job
  const checkJob = data.check_job

  const write = () => act('write', () => postJson(path, {}))
  const approve = () =>
    act('approve', () => postJson(`${path}/approve`, { approver: reviewer, version: guide.version }))
  const run = () => act('check', () => postJson(`${path}/check`, {}))

  let guideNote = guide ? `version ${guide.version}, ${madeBy(guide)}` : undefined
  if (active(guideJob)) guideNote = 'the worker asks the model for a guide'
  else if (guideJob?.status === 'failed') guideNote = `the last draft failed: ${guideJob.error}`
  let checkNote = latest
    ? `${latest.reason}, ${when(latest.finished_at)}`
    : 'runs the PoC against a local copy of the target, on a network that reaches nothing else'
  if (active(checkJob)) checkNote = 'the sandbox is running the PoC, which takes up to a few minutes'
  else if (checkJob?.status === 'failed') checkNote = `the last check failed: ${checkJob.error}`

  return (
    <>
      <Panel label="Proof of concept" right={<PocMark status={data.status} />} flush>
        {!data.target && (
          <p className="poc-say">
            No PoC for this report: {data.target_problem}. A PoC runs only against a local copy of
            the target, never a live system.
          </p>
        )}
        {data.target && (
          <>
            <ul className="r-checks">
              <Row
                ok={Boolean(guide)}
                note={guideNote}
                action={
                  <Button disabled={locked} busy={busy === 'write'} onClick={write}>
                    {guide ? 'Draft again' : 'Write PoC guide'}
                  </Button>
                }
              >
                The report has a PoC guide
              </Row>
              <Row
                ok={Boolean(guide?.approved_by)}
                note={
                  guide?.approved_by ? (
                    `approved by ${guide.approved_by}, ${when(guide.approved_at)}`
                  ) : guide ? (
                    <Success poc={guide.poc} />
                  ) : (
                    'only an approved guide runs and goes into the export'
                  )
                }
                action={
                  guide &&
                  !guide.approved_by && (
                    <Button disabled={locked} busy={busy === 'approve'} onClick={approve}>
                      Approve guide
                    </Button>
                  )
                }
              >
                The guide is approved
              </Row>
              <Row
                ok={data.status === 'verified'}
                note={checkNote}
                action={
                  guide?.approved_by && (
                    <Button
                      variant={latest ? undefined : 'primary'}
                      disabled={locked}
                      busy={busy === 'check'}
                      onClick={run}
                    >
                      {latest ? 'Run the check again' : 'Run the check'}
                    </Button>
                  )
                }
              >
                The PoC is verified in the sandbox
              </Row>
            </ul>
            {problem && (
              <p className="poc-say poc-err" role="alert">
                {problem}
              </p>
            )}
            <p className="poc-say mono">
              {data.target.name} at {data.target.base_url}
            </p>
          </>
        )}
      </Panel>
      {guide && (
        <Section
          id="poc-guide"
          label="PoC guide"
          summary={`version ${guide.version}`}
          forced={!guide.approved_by}
        >
          <ol className="poc-steps">
            {guide.steps.map((step, index) => (
              <li key={index}>{step}</li>
            ))}
          </ol>
          <pre className="poc-code">{JSON.stringify(guide.poc, null, 2)}</pre>
        </Section>
      )}
      {latest && (
        <Section id="poc-log" label="Check log" summary={latest.target}>
          <pre className="poc-code">{latest.log}</pre>
        </Section>
      )}
    </>
  )
}

