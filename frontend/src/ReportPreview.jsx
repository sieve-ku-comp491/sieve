import { useApi } from './api.js'
import { reportFindings } from './format.js'
import { Problem } from './Queue.jsx'

// The report preview (docs/ui-mockups.md, "Report preview"). Export is
// disabled until the finding is approved, and until a person approves the
// report's current text (requirement F5). This screen only decides whether
// Export is offered: the report service checks both again when it exports,
// so no client can skip them.

function Why({ finding, covered }) {
  // A rejected finding is left out of every report, also when other members
  // of its group are approved or already exported, so its own state comes first.
  if (finding.state === 'rejected') {
    return (
      <>
        <b>No report for this finding.</b> It was rejected, so{' '}
        {finding.group && covered.approved > 0
          ? "it is left out of its group's report, which covers the approved members."
          : 'it never gets a report.'}
      </>
    )
  }
  if (covered.reported) {
    return (
      <>
        <b>Exported.</b> This finding&apos;s report has left Sieve, so the finding is final.
      </>
    )
  }
  if (covered.approved === 0 && covered.waiting === 0) {
    return (
      <>
        <b>No report.</b> {finding.group ? 'Every finding of this group was' : 'This finding was'}{' '}
        rejected, and a rejected finding never gets a report.
      </>
    )
  }
  if (!covered.ready) {
    return (
      <>
        <b>Export is disabled until the finding is approved.</b>{' '}
        {finding.group && covered.size > 1
          ? `${covered.waiting} of the group's ${covered.size} findings ${covered.waiting === 1 ? 'still waits' : 'still wait'} for a decision. `
          : ''}
        Sieve drafts the report after you approve the finding, from the finding as you left it,
        including your edits.
      </>
    )
  }
  return (
    <>
      <b>The finding is approved.</b> Export stays disabled until a person approves the report&apos;s
      current text. Drafting, editing and approving the text come with the report endpoints of
      T5.2 (#95).
    </>
  )
}

export default function ReportPreview({ findingId }) {
  const finding = useApi(`/findings/${findingId}`)
  if (finding.error) return <Problem error={finding.error} />
  const f = finding.data
  if (!f) return <div className="empty-state">Loading the finding…</div>

  const covered = reportFindings(f)
  // The text can't be approved before there is a report, and drafting a report
  // needs the report endpoints, so Export is never offered here yet.
  const textApproved = false
  const exportable = covered.ready && textApproved

  const findingsLine = f.group
    ? `Every finding in the report is approved (${covered.approved} of ${covered.size}${
        covered.rejected > 0 ? `, ${covered.rejected} rejected and left out` : ''
      })`
    : 'Every finding in the report is approved'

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
            Report preview <span className={`pill state-${f.state}`}>finding {f.state}</span>
          </h1>
        </div>
        <div className="actions">
          <label className="format">
            Format
            <select value="markdown" disabled>
              <option value="markdown">Markdown</option>
            </select>
          </label>
          <button
            type="button"
            className="button primary"
            disabled={!exportable}
            title={
              f.state === 'rejected'
                ? 'A rejected finding gets no report'
                : covered.ready
                  ? 'Approve the text of the report to export it'
                  : 'Approve the finding to get a report'
            }
          >
            Export
          </button>
        </div>
      </div>

      <div className="banner info">
        <Why finding={f} covered={covered} />
      </div>

      <div className="report">
        <section className="panel empty-state report-empty">
          {f.state === 'rejected' ? (
            <>
              <h2>Left out of the report</h2>
              <p>
                A reviewer rejected this finding on its{' '}
                <a href={`#/findings/${f.id}`}>detail page</a>, so no report text is drafted from it.
              </p>
            </>
          ) : covered.ready || covered.reported ? (
            <>
              <h2>No report text yet</h2>
              <p>
                The report is drafted from the finding as you left it. Its text appears here, with
                its versions, once the report endpoints are in (T5.2, #95).
              </p>
            </>
          ) : (
            <>
              <h2>No report yet</h2>
              <p>
                Approve the finding on its <a href={`#/findings/${f.id}`}>detail page</a>. Rejected
                and unreviewed findings never get a report.
              </p>
            </>
          )}
        </section>
        <section className="panel export-check">
          <h2>Export check</h2>
          <ul>
            <li className={covered.ready ? 'ok' : 'missing'}>{findingsLine}</li>
            <li className={textApproved ? 'ok' : 'missing'}>The current text is approved</li>
          </ul>
          <p className="hint">
            The report service checks both again when it exports, so no client can skip them.
          </p>
        </section>
      </div>
    </>
  )
}
