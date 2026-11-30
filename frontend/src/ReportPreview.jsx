import { Fragment, useEffect, useState } from 'react'
import { patchJson, postJson, useApi } from './api.js'
import { levelLabel, reportFindings, when } from './format.js'
import { Problem } from './Queue.jsx'

// The report preview (docs/ui-mockups.md, "Report preview"). Export is
// disabled until the finding is approved, and until a person approves the
// report's current text (requirement F5). The report endpoints check both
// again when they export, so no client can skip them: this screen lists the
// report's own refusals as the API gives them, and offers Export only when
// there are none.

const DRAFT_POLL_MS = 3000
const PARTS = [
  ['title', 'Title'],
  ['summary', 'Summary'],
  ['impact', 'Impact'],
  ['steps_to_reproduce', 'Steps to reproduce, one per line'],
  ['fix', 'Fix'],
  ['references', 'References, one URL per line'],
]
const LISTS = ['steps_to_reproduce', 'references']

function isActive(job) {
  return Boolean(job) && ['queued', 'running'].includes(job.status)
}

export default function ReportPreview({ findingId, reviewer }) {
  const finding = useApi(`/findings/${findingId}`)
  const item = useApi(`/findings/${findingId}/report`)
  const [busy, setBusy] = useState(false)
  const [editing, setEditing] = useState(false)
  const [view, setView] = useState('report')
  const [message, setMessage] = useState(null)
  const [exported, setExported] = useState(null)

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

  if (finding.error) return <Problem error={finding.error} />
  const f = finding.data
  if (!f) return <div className="empty-state">Loading the finding…</div>

  const covered = reportFindings(f)

  async function act(send, done) {
    if (!reviewer) {
      setMessage('Enter your name as the researcher at the top first.')
      return
    }
    setBusy(true)
    setMessage(null)
    try {
      const result = await send()
      done?.(result)
    } catch (error) {
      // A 409 means another page saved a newer version, or an approval is
      // missing. Either way the report is read again below, so what is on
      // screen is what the API has.
      setMessage(error.message)
    } finally {
      item.reload()
      finding.reload()
      setBusy(false)
    }
  }

  const draft = () => act(() => postJson('/reports', { finding_id: f.id }))
  const redraft = () => act(() => postJson(`/reports/${report.id}/redraft`, {}))
  const approve = () =>
    act(() => postJson(`/reports/${report.id}/approve`, { approver: reviewer, version: report.text.version }))
  const exportReport = () =>
    act(
      () => postJson(`/reports/${report.id}/export`, { exported_by: reviewer }),
      (result) => setExported(result),
    )
  const saveEdit = (changes) =>
    act(
      () => patchJson(`/reports/${report.id}`, { editor: reviewer, version: report.text.version, ...changes }),
      () => setEditing(false),
    )

  const text = report?.text
  const final = report?.status === 'exported'
  const textApproved = Boolean(text?.approved_by)
  const exportable = Boolean(report) && !final && report.refusals.length === 0
  const locked = busy || drafting || final

  return (
    <>
      <div className="crumbs">
        <a href="#/">Review queue</a> /{' '}
        <a href={`#/findings/${f.id}`}>
          {f.group ? `Duplicate group of ${f.group.members.length} findings` : 'Finding'}
        </a>{' '}
        / Report
      </div>
      <div className="title-row">
        <div>
          <h1>
            Report preview <span className={`pill state-${f.state}`}>finding {f.state}</span>{' '}
            {report && (
              <span className={`pill ${final ? 'state-reported' : textApproved ? 'state-approved' : 'state-new'}`}>
                {final ? 'exported' : textApproved ? 'text approved' : 'text not approved'}
              </span>
            )}
          </h1>
        </div>
        <div className="actions">
          <label className="format">
            Format
            <select value="markdown" disabled>
              <option value="markdown">Markdown</option>
            </select>
          </label>
          {report && !final && (
            <>
              <button type="button" className="button" disabled={locked || editing} onClick={() => setEditing(true)}>
                Edit text
              </button>
              <button type="button" className="button" disabled={locked || editing} onClick={redraft}>
                Draft again
              </button>
              {!textApproved && (
                <button type="button" className="button" disabled={locked || editing} onClick={approve}>
                  Approve text
                </button>
              )}
            </>
          )}
          <button
            type="button"
            className="button primary"
            disabled={!exportable || locked || editing}
            onClick={exportReport}
            title={exportTitle(f, covered, report)}
          >
            Export
          </button>
        </div>
      </div>

      <Banner finding={f} covered={covered} report={report} job={job} />
      {message && <div className="banner error">{message}</div>}
      {item.error && <Problem error={item.error} />}

      <div className="report">
        <div>
          {report && editing ? (
            <ReportEditForm text={text} busy={busy} onCancel={() => setEditing(false)} onSave={saveEdit} />
          ) : report ? (
            <>
              <div className="tabs">
                <button type="button" className={view === 'report' ? 'active' : ''} onClick={() => setView('report')}>
                  Report
                </button>
                <button
                  type="button"
                  className={view === 'markdown' ? 'active' : ''}
                  onClick={() => setView('markdown')}
                >
                  Markdown file
                </button>
              </div>
              {view === 'markdown' ? (
                <pre className="panel markdown-file">{exported?.markdown ?? report.markdown}</pre>
              ) : (
                <ReportText text={text} finding={f} />
              )}
            </>
          ) : (
            <NoReport finding={f} covered={covered} job={job} busy={busy} onDraft={draft} />
          )}
        </div>
        <aside>
          <ExportCheck covered={covered} finding={f} report={report} />
          {report && <Versions report={report} />}
          {(report || covered.ready) && <Covered finding={f} covered={covered} />}
        </aside>
      </div>
    </>
  )
}

function exportTitle(finding, covered, report) {
  if (finding.state === 'rejected') return 'A rejected finding gets no report'
  if (!report) return covered.ready ? 'Draft the report first' : 'Approve the finding to get a report'
  if (report.status === 'exported') return 'The report was exported'
  if (report.refusals.length > 0) return report.refusals.join('; ')
  return 'Write the Markdown file to ./exports'
}

function Banner({ finding, covered, report, job }) {
  if (report?.status === 'exported') {
    return (
      <div className="banner success">
        <b>Exported.</b> The Markdown file was written to <code>{report.export_path}</code>
        {report.exported_by && ` by ${report.exported_by}`}
        {report.exported_at && `, ${when(report.exported_at)}`}. The report has left Sieve, so its findings are final.
      </div>
    )
  }
  if (finding.state === 'rejected') {
    return (
      <div className="banner info">
        <b>No report for this finding.</b> It was rejected, so{' '}
        {finding.group && covered.approved > 0
          ? "it is left out of its group's report, which covers the approved members."
          : 'it never gets a report.'}
      </div>
    )
  }
  if (!report && covered.approved === 0 && covered.waiting === 0) {
    return (
      <div className="banner info">
        <b>No report.</b> {finding.group ? 'Every finding of this group was' : 'This finding was'} rejected, and a
        rejected finding never gets a report.
      </div>
    )
  }
  if (!report && !covered.ready) {
    return (
      <div className="banner info">
        <b>Export is disabled until the finding is approved.</b>{' '}
        {finding.group && covered.size > 1
          ? `${covered.waiting} of the group's ${covered.size} findings ${
              covered.waiting === 1 ? 'still waits' : 'still wait'
            } for a decision. `
          : ''}
        Sieve drafts the report after you approve the finding, from the finding as you left it, including your edits.
      </div>
    )
  }
  if (isActive(job)) {
    return (
      <div className="banner info">
        <b>{report ? 'Drafting the report again.' : 'Drafting the report.'}</b> The worker asks the model for a draft,
        which takes up to a minute. This page updates when it&apos;s done.
      </div>
    )
  }
  if (job?.status === 'failed') {
    return (
      <div className="banner error">
        <b>The draft failed.</b> {job.error || 'The worker gave no reason.'}{' '}
        {report ? 'The text below is the last version.' : 'You can draft it again.'}
      </div>
    )
  }
  if (!report) {
    return (
      <div className="banner info">
        <b>The finding is approved.</b> Draft the report: the AI writes it from the finding as you left it, and a
        person approves the text before it can be exported.
      </div>
    )
  }
  const text = report.text
  const by = text.source === 'llm_draft' ? "the AI's draft" : `${text.author ?? 'a reviewer'}'s edit`
  if (!text.approved_by) {
    return (
      <div className="banner info">
        <b>Approve the text to export it.</b> Version {text.version}, {by}, isn&apos;t approved yet. Any later edit or
        new draft needs approving again.
      </div>
    )
  }
  if (report.refusals.length > 0) {
    return (
      <div className="banner info">
        <b>Not ready to export.</b> Version {text.version} is approved, but the export check below lists what is still
        missing.
      </div>
    )
  }
  return (
    <div className="banner success">
      <b>Ready to export.</b> Version {text.version} of the text was approved by {text.approved_by}
      {text.approved_at && `, ${when(text.approved_at)}`}. Exporting writes one Markdown file to ./exports and marks
      the {report.finding_ids.length === 1 ? 'finding' : `${report.finding_ids.length} findings`} reported.
    </div>
  )
}

function NoReport({ finding, covered, job, busy, onDraft }) {
  if (finding.state === 'rejected') {
    return (
      <section className="panel empty-state report-empty">
        <h2>Left out of the report</h2>
        <p>
          A reviewer rejected this finding on its <a href={`#/findings/${finding.id}`}>detail page</a>, so no report
          text is drafted from it.
        </p>
      </section>
    )
  }
  if (!covered.ready) {
    return (
      <section className="panel empty-state report-empty">
        <h2>No report yet</h2>
        <p>
          Approve the finding on its <a href={`#/findings/${finding.id}`}>detail page</a>. Rejected and unreviewed
          findings never get a report.
        </p>
      </section>
    )
  }
  return (
    <section className="panel empty-state report-empty">
      <h2>{isActive(job) ? 'Drafting…' : 'No report text yet'}</h2>
      <p>
        The AI drafts the report from the finding as you left it. Every draft and every edit is a version of its own,
        and a person approves the text before export.
      </p>
      {!isActive(job) && (
        <button type="button" className="button primary" disabled={busy} onClick={onDraft}>
          {job?.status === 'failed' ? 'Draft again' : 'Draft the report'}
        </button>
      )}
    </section>
  )
}

function ReportText({ text, finding }) {
  return (
    <article className="panel report-text">
      <h2 className="report-title">{text.title}</h2>
      <dl className="report-facts">
        <dt>Severity</dt>
        <dd>
          <span className={`pill level-${text.cvss_v4_level}`}>{levelLabel(text.cvss_v4_level)}</span> CVSS 4.0 score{' '}
          {Number(text.cvss_v4_score).toFixed(1)}
        </dd>
        <dt>Vector</dt>
        <dd>
          <code>{text.cvss_v4_vector}</code>
        </dd>
        <dt>Location</dt>
        <dd>
          {text.locations.map((location) => (
            <div key={`${location.file}:${location.start_line}:${location.end_line}`}>
              <code>
                {location.file},{' '}
                {location.start_line === location.end_line
                  ? `line ${location.start_line}`
                  : `lines ${location.start_line} to ${location.end_line}`}
              </code>
            </div>
          ))}
        </dd>
        {finding.repo_url && (
          <>
            <dt>Repository</dt>
            <dd>
              {finding.repo_url.replace(/^https?:\/\//, '')}
              {finding.commit_sha && ` at ${finding.commit_sha.slice(0, 7)}`}
            </dd>
          </>
        )}
      </dl>
      <h3>Summary</h3>
      <Prose text={text.summary} />
      <h3>Impact</h3>
      <Prose text={text.impact} />
      <h3>Steps to reproduce</h3>
      <ol>
        {text.steps_to_reproduce.map((step, index) => (
          <li key={index}>
            <Prose text={step} inline />
          </li>
        ))}
      </ol>
      <h3>Fix</h3>
      <Prose text={text.fix} />
      <h3>References</h3>
      <ul>
        {text.references.map((reference) => (
          <li key={reference}>{reference}</li>
        ))}
      </ul>
    </article>
  )
}

// Text as React renders it, never as HTML: a ``` fence becomes a code block,
// `code` becomes inline code, and blank lines separate paragraphs. Model text
// is data, so nothing in it can add markup to the page.
function Prose({ text, inline = false }) {
  const parts = (text ?? '').split(/```[a-zA-Z0-9_+-]*\n?/)
  return parts.map((part, index) =>
    index % 2 === 1 ? (
      <pre key={index} className="code-block">
        {part.replace(/\n$/, '')}
      </pre>
    ) : (
      part
        .split(/\n\s*\n/)
        .filter((paragraph) => paragraph.trim())
        .map((paragraph, p) =>
          inline ? (
            <Inline key={`${index}-${p}`} text={paragraph} />
          ) : (
            <p key={`${index}-${p}`}>
              <Inline text={paragraph} />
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

function ReportEditForm({ text, busy, onCancel, onSave }) {
  const initial = Object.fromEntries(
    PARTS.map(([name]) => [name, LISTS.includes(name) ? text[name].join('\n') : text[name]]),
  )
  const [values, setValues] = useState(initial)
  const changes = {}
  for (const [name] of PARTS) {
    if (values[name] === initial[name]) continue
    changes[name] = LISTS.includes(name)
      ? values[name]
          .split('\n')
          .map((line) => line.trim())
          .filter(Boolean)
      : values[name]
  }
  return (
    <form
      className="panel edit-form report-edit"
      onSubmit={(event) => {
        event.preventDefault()
        onSave(changes)
      }}
    >
      <h2>Edit the text of version {text.version}</h2>
      <p className="hint">
        Saving makes version {text.version + 1}. The earlier versions stay, and the new one needs a new approval. The
        severity and locations come from the approved findings, so only a new draft changes them.
      </p>
      {PARTS.map(([name, label]) => (
        <label key={name}>
          {label}
          {name === 'title' ? (
            <input value={values[name]} onChange={(event) => setValues({ ...values, [name]: event.target.value })} />
          ) : (
            <textarea
              rows={name === 'fix' ? 8 : 4}
              value={values[name]}
              onChange={(event) => setValues({ ...values, [name]: event.target.value })}
            />
          )}
        </label>
      ))}
      <div className="actions">
        <button type="button" className="button" disabled={busy} onClick={onCancel}>
          Cancel
        </button>
        <button type="submit" className="button primary" disabled={busy || Object.keys(changes).length === 0}>
          Save as version {text.version + 1}
        </button>
      </div>
    </form>
  )
}

function ExportCheck({ covered, finding, report }) {
  const findingsLine = finding.group
    ? `Every finding in the report is approved (${covered.approved} of ${covered.size}${
        covered.rejected > 0 ? `, ${covered.rejected} rejected and left out` : ''
      })`
    : 'Every finding in the report is approved'
  const textApproved = Boolean(report?.text?.approved_by)
  // The API's own list of what blocks the export. The first two lines are what
  // a reviewer looks for first; anything else it refuses for, such as a text
  // that no longer fits its findings, is listed under them as it says it.
  const final = report?.status === 'exported'
  const others = final ? [] : (report?.refusals ?? []).filter((reason) => !/approv/i.test(reason))
  return (
    <section className="panel export-check">
      <h2>Export check</h2>
      <ul>
        <li className={covered.ready ? 'ok' : 'missing'}>{findingsLine}</li>
        <li className={textApproved ? 'ok' : 'missing'}>The current text is approved</li>
        {report && others.length === 0 && (
          <li className="ok">Title, summary, impact, steps, fix and references are filled in</li>
        )}
        {others.map((reason) => (
          <li key={reason} className="missing">
            {reason}
          </li>
        ))}
      </ul>
      <p className="hint">The report service checks all of this again when it exports, so no client can skip it.</p>
    </section>
  )
}

function Versions({ report }) {
  const versions = [...report.versions].reverse()
  return (
    <section className="panel versions">
      <h2>Text versions</h2>
      <ul>
        {versions.map((version) => (
          <li key={version.version}>
            <b>Version {version.version}</b>,{' '}
            {version.source === 'llm_draft' ? 'drafted by the AI' : `edited by ${version.author ?? 'a reviewer'}`}
            {version.created_at && `, ${when(version.created_at)}`}
            {version.approved_by ? (
              <div className={version.version === report.text.version ? 'approved-line' : 'muted'}>
                approved by {version.approved_by}
                {version.approved_at && `, ${when(version.approved_at)}`}
              </div>
            ) : (
              <div className="muted">
                {version.version === report.text.version ? 'current, not approved' : 'kept as an earlier version'}
              </div>
            )}
          </li>
        ))}
      </ul>
    </section>
  )
}

function Covered({ finding, covered }) {
  return (
    <section className="panel covered">
      <h2>Findings covered</h2>
      {finding.group ? (
        <p>
          The {covered.approved} approved {covered.approved === 1 ? 'finding' : 'findings'} of the group&apos;s{' '}
          {covered.size}.{covered.rejected > 0 && ` ${covered.rejected} rejected and left out.`} A member you reject is
          left out of the report.
        </p>
      ) : (
        <p>This finding only.</p>
      )}
    </section>
  )
}
