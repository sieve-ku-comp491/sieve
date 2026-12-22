import { Fragment, useEffect, useLayoutEffect, useRef, useState } from 'react'
import { patchJson, postJson, useApi } from './api.js'
import PocPanel from './PocPanel.jsx'
import {
  findingTitle,
  levelLabel,
  linesLoaded,
  maskedLines,
  queueHref,
  quotesMasked,
  reportFindings,
  when,
} from './format.js'
import { cancelOnEscape } from './keys.js'
import {
  Banner,
  Button,
  Dot,
  Empty,
  Field,
  Icon,
  PageHead,
  Panel,
  Problem,
  Section,
  ToolButton,
} from './ui.jsx'
import './report.css'

// The report preview (docs/ui-mockups.md, "Report preview"). Export is
// disabled until the finding is approved, and until a person approves the
// report's current text (requirement F5). The report endpoints check both
// again when they export, so no client can skip them: this screen lists the
// report's own refusals as the API gives them, and offers Export only when
// there are none.

const DRAFT_POLL_MS = 3000
const NO_NAME = 'Enter your name as the researcher at the top right first.'
// The refusals of the API (export_refusals in migration 0004) that the first
// two lines of the export check already show. Every other refusal is listed as
// the API words it, such as a text that no longer fits its approved findings.
const COVERED = [
  /^current report text is not approved$/,
  /^finding \S+ is \w+, not decided$/,
  /^no approved finding in the report$/,
  /^report is already exported( as \w+)?$/,
]
// The formats the export endpoint takes (docs/interfaces.md, Report schema).
const FORMATS = { markdown: 'Markdown', hackerone: 'HackerOne', bugcrowd: 'Bugcrowd' }

function isActive(job) {
  return Boolean(job) && ['queued', 'running'].includes(job.status)
}

// Who made a version of the text: "the AI's draft" or "ali's edit".
function madeBy(text) {
  return text.source === 'llm_draft' ? "the AI's draft" : `${text.author ?? 'a reviewer'}'s edit`
}

// The API's reasons are lowercase clauses, so one that ends a banner's
// sentence gets its full stop.
function sentence(text) {
  if (!text) return ''
  return /[.!?]$/.test(text.trim()) ? text.trim() : `${text.trim()}.`
}

function lines(location) {
  return location.start_line === location.end_line
    ? `line ${location.start_line}`
    : `lines ${location.start_line} to ${location.end_line}`
}

// Each file of an exported report, to save it, and who exported it.
function ExportedTo({ report }) {
  return report.exports.map((done) => (
    <Fragment key={done.format}>
      <a href={`/api/reports/${report.id}/exports/${done.format}`} download>
        Download the {FORMATS[done.format] ?? done.format} file
      </a>
      , exported by {done.exported_by}, {when(done.exported_at)}.{' '}
    </Fragment>
  ))
}

// The final cases get a banner. In every other case the export check and the
// sheet say what is missing, so nothing is said twice.
function closed(finding, covered, report) {
  const exported = report?.status === 'exported'
  // A rejected finding is left out of every report, also when other members
  // of its group are approved or already exported, so its own state comes first.
  if (finding.state === 'rejected') {
    const inGroup = finding.group && covered.approved > 0
    return {
      title: 'No report.',
      text: (
        <>
          {inGroup
            ? "This finding was rejected, so it is left out of its group's report, which covers the approved members."
            : 'This finding was rejected, and a rejected finding never gets a report.'}
          {inGroup && exported && (
            <>
              {' '}
              <ExportedTo report={report} />
            </>
          )}
        </>
      ),
    }
  }
  if (exported) {
    return {
      title: 'Exported.',
      text: (
        <>
          <ExportedTo report={report} />
          The report has left Sieve, so its findings are final.
        </>
      ),
    }
  }
  if (covered.reported) {
    return {
      title: 'Exported.',
      text: "This finding's report has left Sieve, so the finding is final.",
    }
  }
  if (covered.approved === 0 && covered.waiting === 0) {
    return {
      title: 'No report.',
      text: `${
        finding.group ? 'Every finding of this group was' : 'This finding was'
      } rejected, and a rejected finding never gets a report.`,
    }
  }
  return null
}

// The counts of a group, under the first check: "2 of 5 approved, 2 wait
// for a decision, 1 rejected and left out".
function groupCounts(covered) {
  const parts = [`${covered.approved} of ${covered.size} approved`]
  if (covered.waiting > 0) {
    parts.push(`${covered.waiting} ${covered.waiting === 1 ? 'waits' : 'wait'} for a decision`)
  }
  if (covered.rejected > 0) parts.push(`${covered.rejected} rejected and left out`)
  return parts.join(', ')
}

// Why Export is not offered, printed above the button.
function exportReason(finding, covered, report, drafting, done) {
  if (done) return 'Already exported in this format.'
  if (!report && covered.reported) return 'Already exported.'
  if (drafting) return 'Wait for the draft.'
  if (!report) {
    if (finding.state === 'rejected') return 'A rejected finding gets no report.'
    if (covered.approved === 0 && covered.waiting === 0) {
      return 'A rejected finding has nothing to export.'
    }
    return covered.ready ? 'Draft the report first.' : 'Approve the finding to get a report.'
  }
  if (!report.text.approved_by) return 'Approve the text of the report to export it.'
  return 'The export check above lists what is still missing.'
}

// One line of the export check. A missing check is what blocks the export,
// so it is the strong row and a passed one steps back. `action` is the
// button that does what is missing.
function Check({ ok, note, action, children }) {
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

// No report has text yet, so the sheet is a plain tile. It turns to paper
// when there is a report to read.
function NoReport({ finding, covered, job, busy, onDraft }) {
  const rejected =
    finding.state === 'rejected' || (covered.approved === 0 && covered.waiting === 0)
  let body
  if (rejected) {
    body = (
      <>
        <h2>No report</h2>
        <p>
          No report text is drafted from a rejected finding. Its{' '}
          <a href={`#/findings/${finding.id}`}>detail page</a> has the decision.
        </p>
      </>
    )
  } else if (!covered.ready) {
    body = (
      <>
        <h2>No report yet</h2>
        <p>
          Approve the finding on its <a href={`#/findings/${finding.id}`}>detail page</a>.
          Sieve then drafts the report from the finding as you left it, including your edits.
        </p>
        <p>Rejected and unreviewed findings never get a report.</p>
      </>
    )
  } else if (isActive(job)) {
    body = (
      <>
        <h2>Drafting the report</h2>
        <p>
          The worker asks the model for a draft, which takes up to a minute. This page updates
          when it&apos;s done.
        </p>
      </>
    )
  } else {
    body = (
      <>
        <h2>No report text yet</h2>
        <p>
          The AI drafts the report from the finding as you left it. Every draft and every edit
          is a version of its own, and a person approves the text before export.
        </p>
        <div className="r-draft">
          <Button variant="primary" disabled={busy} onClick={onDraft}>
            {job?.status === 'failed' ? 'Draft again' : 'Draft the report'}
          </Button>
        </div>
      </>
    )
  }
  return (
    <section className="r-sheet r-none" aria-label="Report">
      <div className="r-text" aria-live="polite">
        {body}
      </div>
    </section>
  )
}

// The report as it reads once exported: every part of the Markdown file.
function ReportText({ text, finding }) {
  return (
    <article className="r-sheet" aria-label="Report">
      <div className="r-text r-doc">
        <h2>{text.title}</h2>
        <dl className="r-facts">
          <div>
            <dt>Severity</dt>
            <dd>
              {levelLabel(text.cvss_v4_level)}, CVSS 4.0 score{' '}
              <span className="r-num">{Number(text.cvss_v4_score).toFixed(1)}</span>
            </dd>
          </div>
          <div>
            <dt>Vector</dt>
            <dd>
              <code>{text.cvss_v4_vector}</code>
            </dd>
          </div>
          <div>
            <dt>{text.locations.length === 1 ? 'Location' : 'Locations'}</dt>
            <dd>
              {text.locations.map((location) => (
                <span
                  key={`${location.file}:${location.start_line}:${location.end_line}`}
                  className="r-loc"
                >
                  <code>{location.file}</code>, {lines(location)}
                </span>
              ))}
            </dd>
          </div>
          {finding.repo_url && (
            <div>
              <dt>Repository</dt>
              <dd>
                {finding.repo_url.replace(/^https?:\/\//, '')}
                {finding.commit_sha && ` at ${finding.commit_sha.slice(0, 7)}`}
              </dd>
            </div>
          )}
        </dl>
        <section className="r-sec">
          <h3 className="r-sec-label">Summary</h3>
          <Prose text={text.summary} />
        </section>
        <section className="r-sec">
          <h3 className="r-sec-label">Impact</h3>
          <Prose text={text.impact} />
        </section>
        <section className="r-sec">
          <h3 className="r-sec-label">Steps to reproduce</h3>
          <ol className="r-steps">
            {text.steps_to_reproduce.map((step, index) => (
              <li key={index}>
                <Prose text={step} inline />
              </li>
            ))}
          </ol>
        </section>
        <section className="r-sec">
          <h3 className="r-sec-label">Fix</h3>
          <Prose text={text.fix} />
        </section>
        <section className="r-sec">
          <h3 className="r-sec-label">References</h3>
          <ul className="r-refs">
            {text.references.map((reference) => (
              <li key={reference}>{reference}</li>
            ))}
          </ul>
        </section>
      </div>
    </article>
  )
}

// Text as React renders it, never as HTML: a ``` fence becomes a code block,
// `code` becomes inline code, and blank lines separate paragraphs. A single
// line break stays in its paragraph. Model text is data, so nothing in it can
// add markup to the page.
function Prose({ text, inline = false }) {
  const parts = (text ?? '').split(/```[a-zA-Z0-9_+-]*\n?/)
  return parts.map((part, index) =>
    index % 2 === 1 ? (
      <pre key={index}>{part.replace(/\n$/, '')}</pre>
    ) : (
      part
        .split(/\n\s*\n/)
        .filter((paragraph) => paragraph.trim())
        .map((paragraph, p) =>
          inline ? (
            <span key={`${index}-${p}`} className="r-line">
              <Inline text={paragraph.replace(/^\n+|\n+$/g, '')} />
            </span>
          ) : (
            <p key={`${index}-${p}`}>
              <Inline text={paragraph.replace(/^\n+|\n+$/g, '')} />
            </p>
          ),
        )
    ),
  )
}

function Inline({ text }) {
  return text.split(/(`[^`]+`)/).map((piece, index) =>
    piece.length > 1 && piece.startsWith('`') && piece.endsWith('`') ? (
      <code key={index}>{piece.slice(1, -1)}</code>
    ) : (
      <Fragment key={index}>{piece}</Fragment>
    ),
  )
}

const PARTS = ['title', 'summary', 'impact', 'steps_to_reproduce', 'fix', 'references']

// The form keeps the version and the values it was opened with, whatever is
// read from the API while it is open, so a version saved meanwhile stays a 409
// until the reviewer reopens it. Each step has its own field, since a step can
// have several lines, such as a command or a code block.
function ReportEditForm({ opened, latest, busy, error, onCancel, onSave }) {
  const [initial] = useState(() => ({
    title: opened.title,
    summary: opened.summary,
    impact: opened.impact,
    steps_to_reproduce: [...opened.steps_to_reproduce],
    fix: opened.fix,
    references: opened.references.join('\n'),
  }))
  const [values, setValues] = useState(initial)
  const first = useRef(null)
  const set = (name, value) => setValues({ ...values, [name]: value })
  const steps = values.steps_to_reproduce
  const setStep = (index, value) =>
    set(
      'steps_to_reproduce',
      steps.map((old, at) => (at === index ? value : old)),
    )

  useEffect(() => {
    first.current?.focus({ preventScroll: true })
  }, [])

  // Only what changed is sent: a part left out keeps its text.
  const changes = {}
  for (const name of PARTS) {
    if (JSON.stringify(values[name]) === JSON.stringify(initial[name])) continue
    if (name === 'steps_to_reproduce') {
      changes[name] = values[name].filter((step) => step.trim())
    } else if (name === 'references') {
      changes[name] = values[name]
        .split('\n')
        .map((line) => line.trim())
        .filter(Boolean)
    } else {
      changes[name] = values[name]
    }
  }
  const stale = latest !== opened.version
  const next = opened.version + 1

  return (
    <Panel label={`Edit the text of version ${opened.version}`} className="r-edit">
      <form
        onKeyDown={cancelOnEscape(onCancel)}
        onSubmit={(event) => {
          event.preventDefault()
          onSave(changes)
        }}
      >
        {stale ? (
          <p className="field-err" role="alert">
            Version {latest} was saved while this form was open, so saving here would undo it.
            Cancel, read version {latest} and edit it again.
          </p>
        ) : (
          <p className="r-hint">
            Saving makes version {next}. The earlier versions stay, and the new one needs a new
            approval. The severity and locations come from the approved findings, so only a new
            draft changes them.
          </p>
        )}
        <Field label="Title">
          <input
            ref={first}
            className="input"
            value={values.title}
            onChange={(event) => set('title', event.target.value)}
          />
        </Field>
        <Field label="Summary">
          <Area
            least={4}
            value={values.summary}
            onChange={(event) => set('summary', event.target.value)}
          />
        </Field>
        <Field label="Impact">
          <Area
            least={4}
            value={values.impact}
            onChange={(event) => set('impact', event.target.value)}
          />
        </Field>
        <fieldset className="r-steps-f">
          <legend className="field-label">Steps to reproduce</legend>
          {steps.map((step, index) => (
            <div key={index} className="r-step">
              <Field label={`Step ${index + 1}`}>
                <Area
                  least={2}
                  value={step}
                  onChange={(event) => setStep(index, event.target.value)}
                />
              </Field>
              <ToolButton
                disabled={steps.length === 1}
                aria-label={`Remove step ${index + 1}`}
                onClick={() =>
                  set(
                    'steps_to_reproduce',
                    steps.filter((_, at) => at !== index),
                  )
                }
              >
                Remove
              </ToolButton>
            </div>
          ))}
          <ToolButton onClick={() => set('steps_to_reproduce', [...steps, ''])}>
            Add a step
          </ToolButton>
        </fieldset>
        <Field label="Fix">
          <Area
            least={8}
            value={values.fix}
            onChange={(event) => set('fix', event.target.value)}
          />
        </Field>
        <Field label="References" hint="One URL per line.">
          <Area
            least={3}
            value={values.references}
            onChange={(event) => set('references', event.target.value)}
          />
        </Field>
        {error && !stale && (
          <p className="field-err" role="alert">
            {error}
          </p>
        )}
        <div className="r-form-btns">
          <Button
            type="submit"
            variant="primary"
            disabled={busy || Object.keys(changes).length === 0}
            busy={busy}
          >
            Save as version {next}
          </Button>
          <Button onClick={onCancel}>Cancel</Button>
        </div>
      </form>
    </Panel>
  )
}

// A textarea opens as tall as its text, between `least` and 16 rows, so its
// last line is whole.
function Area({ least, ...props }) {
  const field = useRef(null)
  useLayoutEffect(() => {
    const area = field.current
    const style = window.getComputedStyle(area)
    const line = parseFloat(style.lineHeight)
    const pad = parseFloat(style.paddingTop) + parseFloat(style.paddingBottom)
    const rows = Math.ceil((area.scrollHeight - pad) / line)
    area.rows = Math.max(least, Math.min(16, rows || least))
  }, [least])
  return <textarea ref={field} className="textarea" rows={least} {...props} />
}

// Every version of the text, newest first, with who drafted, edited and
// approved it.
function Versions({ report }) {
  const current = report.text
  const versions = [...report.versions].reverse()
  return (
    <Section
      id="report-versions"
      label="Text versions"
      count={versions.length}
      summary={
        current.approved_by
          ? `version ${current.version} approved by ${current.approved_by}`
          : `version ${current.version} not approved`
      }
    >
      <ul className="r-vers">
        {versions.map((version) => (
          <li key={version.version} className={version.approved_by ? 'r-ok' : undefined}>
            <span className="r-v-mk">
              {version.approved_by ? <Icon name="check" size={12} /> : null}
            </span>
            <span className="r-v">
              Version {version.version}
              <span className="r-v-by">
                {version.source === 'llm_draft'
                  ? ', drafted by the AI'
                  : `, edited by ${version.author ?? 'a reviewer'}`}
              </span>
            </span>
            <span className="mono r-v-at">{when(version.created_at)}</span>
            <span className="r-v-under">
              {version.approved_by
                ? `approved by ${version.approved_by}${
                    version.approved_at ? `, ${when(version.approved_at)}` : ''
                  }`
                : version.version === current.version
                  ? 'current, not approved'
                  : 'kept as an earlier version'}
            </span>
          </li>
        ))}
      </ul>
    </Section>
  )
}

export default function ReportPreview({ findingId, reviewer, onScan }) {
  const finding = useApi(`/findings/${findingId}`)
  const item = useApi(`/findings/${findingId}/report`)
  // What is being sent: 'draft', 'redraft', 'approve', 'export' or 'edit'.
  const [busy, setBusy] = useState(null)
  // The text the edit form was opened on, or null. A save sends that version.
  const [editing, setEditing] = useState(null)
  const [view, setView] = useState('report')
  const [problem, setProblem] = useState(null)
  const [format, setFormat] = useState('markdown')
  const focusFrom = useRef(null)

  const scanId = finding.data?.scan_id
  useEffect(() => {
    if (scanId && onScan) onScan(scanId)
  }, [scanId, onScan])

  const report = item.data?.report ?? null
  const job = report?.draft_job ?? item.data?.draft_job ?? null
  const drafting = isActive(job)

  // While the worker drafts, the report is read again until its job ends.
  const reloadItem = item.reload
  useEffect(() => {
    if (!drafting) return undefined
    const timer = window.setInterval(reloadItem, DRAFT_POLL_MS)
    return () => window.clearInterval(timer)
  }, [drafting, reloadItem])

  // A button is disabled while it sends, which drops the focus. Once it ends
  // the focus returns to that button, or to the title if it is gone.
  useEffect(() => {
    if (busy) return
    const from = focusFrom.current
    focusFrom.current = null
    if (!from || document.activeElement !== document.body) return
    if (from.isConnected && !from.disabled) from.focus()
    else document.querySelector('.hd h1')?.focus()
  }, [busy])

  if (finding.error) return <Problem error={finding.error} />
  const f = finding.data
  if (!f) return <Empty loading>Loading the finding</Empty>

  const covered = reportFindings(f)
  const { start_line: start, end_line: end } = f.location
  const secret = quotesMasked(
    f.tool,
    start,
    end,
    maskedLines(f.code),
    f.rule_id,
    linesLoaded(f.code, start, end),
  )

  async function act(kind, send, done) {
    if (!reviewer) {
      setProblem({ text: NO_NAME, noName: true })
      document.getElementById('reviewer')?.focus()
      return
    }
    const from = document.activeElement
    focusFrom.current = from === document.body ? null : from
    setBusy(kind)
    setProblem(null)
    try {
      const result = await send()
      done?.(result)
    } catch (error) {
      // A 409 means another page saved a newer version, or an approval is
      // missing. Either way the report is read again below, so what is on
      // screen is what the API has.
      setProblem({ text: error.message })
    } finally {
      item.reload()
      finding.reload()
      setBusy(null)
    }
  }

  const draft = () => act('draft', () => postJson('/reports', { finding_id: f.id }))
  const redraft = () => act('redraft', () => postJson(`/reports/${report.id}/redraft`, {}))
  const approve = () =>
    act('approve', () =>
      postJson(`/reports/${report.id}/approve`, {
        approver: reviewer,
        version: report.text.version,
      }),
    )
  const exportReport = () =>
    act('export', () =>
      postJson(`/reports/${report.id}/export`, { exported_by: reviewer, format }),
    )
  const saveEdit = (changes) =>
    act(
      'edit',
      () =>
        patchJson(`/reports/${report.id}`, {
          editor: reviewer,
          version: editing.version,
          ...changes,
        }),
      () => setEditing(null),
    )

  const text = report?.text
  const final = report?.status === 'exported'
  const textApproved = Boolean(text?.approved_by)
  // The API lists its refusals for Markdown. They hold for the other formats
  // too, apart from a file that was already written, and the export endpoint
  // checks the chosen format again.
  const done = Boolean(report?.exports.some((file) => file.format === format))
  const exportable =
    Boolean(report) &&
    !done &&
    report.refusals.every((reason) => reason.startsWith('report is already exported'))
  const locked = Boolean(busy) || drafting || final || Boolean(editing)
  const shut = closed(f, covered, report)
  // The message about the name goes away once there is one.
  const shown = problem?.noName && reviewer ? null : problem

  const findingsNote = f.group ? groupCounts(covered) : undefined
  // The API's own list of what blocks the export. The first two lines are what
  // a reviewer looks for first; anything else it refuses for, such as a text
  // that no longer fits its findings, is listed under them as it says it.
  const others = (report?.refusals ?? []).filter(
    (reason) => !COVERED.some((pattern) => pattern.test(reason)),
  )
  const textNote = text
    ? textApproved
      ? `version ${text.version}, approved by ${text.approved_by}${
          text.approved_at ? `, ${when(text.approved_at)}` : ''
        }`
      : `version ${text.version}, ${madeBy(text)}`
    : undefined

  return (
    <div className="r-page">
      <PageHead
        state={f.state}
        crumbs={[
          { href: queueHref(), text: 'Review queue' },
          {
            href: `#/findings/${f.id}`,
            text: f.group ? `Duplicate group of ${f.group.members.length} findings` : 'Finding',
          },
        ]}
        title="Report preview"
        meta={findingTitle(f, secret)}
      />
      {shut && (
        <Banner kind="info" title={shut.title}>
          {shut.text}
        </Banner>
      )}
      {report && drafting && (
        <Banner kind="info" title="Drafting the report again.">
          The worker asks the model for a draft, which takes up to a minute. This page updates
          when it&apos;s done.
        </Banner>
      )}
      {job?.status === 'failed' && (
        <Banner kind="err" title="The draft failed.">
          {sentence(job.error) || 'The worker gave no reason.'}{' '}
          {report ? 'The sheet shows the last version.' : 'You can draft it again.'}
        </Banner>
      )}
      {shown && !editing && (
        <Banner kind="err" role="alert">
          {shown.text}
        </Banner>
      )}
      {item.error && <Problem error={item.error} />}

      <div className="r-cols">
        <div className="r-main">
          {report && editing ? (
            <ReportEditForm
              opened={editing}
              latest={text.version}
              busy={busy === 'edit'}
              error={shown?.text}
              onCancel={() => {
                setEditing(null)
                setProblem(null)
              }}
              onSave={saveEdit}
            />
          ) : report ? (
            <>
              <div className="r-bar">
                <span className="r-tabs">
                  <ToolButton pressed={view === 'report'} onClick={() => setView('report')}>
                    Report
                  </ToolButton>
                  <ToolButton pressed={view === 'markdown'} onClick={() => setView('markdown')}>
                    Markdown file
                  </ToolButton>
                </span>
                <span className="r-bar-ver">
                  Version {text.version}
                  <Dot />
                  {madeBy(text)}
                </span>
                {!final && (
                  <span className="r-tools">
                    <ToolButton disabled={locked} onClick={() => setEditing(text)}>
                      Edit text
                    </ToolButton>
                    <ToolButton disabled={locked} onClick={redraft}>
                      Draft again
                    </ToolButton>
                  </span>
                )}
              </div>
              {view === 'markdown' ? (
                <section className="r-sheet" aria-label="Markdown file">
                  <pre className="r-md">{report.markdown}</pre>
                </section>
              ) : (
                <ReportText text={text} finding={f} />
              )}
            </>
          ) : (
            <NoReport
              finding={f}
              covered={covered}
              job={job}
              busy={Boolean(busy)}
              onDraft={draft}
            />
          )}
        </div>

        <div className="r-rail">
          <Panel label="Export check" flush>
            <ul className="r-checks">
              <Check ok={covered.ready} note={findingsNote}>
                Every finding in the report is approved
              </Check>
              <Check
                ok={textApproved || final || covered.reported}
                note={textNote}
                action={
                  report &&
                  !final &&
                  !textApproved && (
                    <Button
                      variant="primary"
                      disabled={locked}
                      busy={busy === 'approve'}
                      onClick={approve}
                    >
                      Approve text
                    </Button>
                  )
                }
              >
                The current text is approved
              </Check>
              {report && others.length === 0 && (
                <Check ok>Title, summary, impact, steps, fix and references are filled in</Check>
              )}
              {others.map((reason) => (
                <Check key={reason} ok={false}>
                  {reason}
                </Check>
              ))}
            </ul>
            <div className="r-export">
              <Field label="Format">
                <select
                  className="select"
                  value={format}
                  disabled={Boolean(busy)}
                  onChange={(event) => {
                    setFormat(event.target.value)
                    setProblem(null)
                  }}
                >
                  {Object.entries(FORMATS).map(([value, label]) => (
                    <option key={value} value={value}>
                      {label}
                    </option>
                  ))}
                </select>
              </Field>
              <div className="r-go">
                {!exportable && (
                  <p className="r-reason" id="r-reason">
                    {exportReason(f, covered, report, drafting, done)}
                  </p>
                )}
                <Button
                  variant="primary"
                  size="xl"
                  disabled={!exportable || Boolean(busy) || drafting || Boolean(editing)}
                  busy={busy === 'export'}
                  aria-describedby={exportable ? undefined : 'r-reason'}
                  onClick={exportReport}
                >
                  Export
                </Button>
              </div>
              <p className="r-hint">
                {!exportable
                  ? 'The report service checks all of this again when it exports, so no client can skip it.'
                  : final
                    ? `Exporting makes one more file to download, in the ${FORMATS[format]} format.`
                    : `Exporting makes one ${FORMATS[format]} file to download and marks the ${
                        covered.approved === 1
                          ? 'approved finding'
                          : `${covered.approved} approved findings`
                      } reported.`}
              </p>
            </div>
          </Panel>
          {report && <PocPanel report={report} reviewer={reviewer} />}
          {report && <Versions report={report} />}
        </div>
      </div>
    </div>
  )
}
