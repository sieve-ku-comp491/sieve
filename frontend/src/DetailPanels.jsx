import { Fragment, useEffect, useId, useRef, useState } from 'react'
import {
  V4_GROUPS,
  V4_METRICS,
  VERDICT_KEY,
  classes,
  fileParts,
  levelLabel,
  linesLoaded,
  metricWeight,
  metrics,
  plural,
  quotesMasked,
  range,
  ruleParts,
  shortPath,
  toolName,
  verdictName,
  webUrl,
  when,
} from './format.js'
import { useOpen, useShown } from './open.js'
import {
  CopyButton,
  Dot,
  Icon,
  Meter,
  Panel,
  Section,
  StateMark,
  ToolMark,
  VerdictMark,
} from './ui.jsx'

// The parts of the finding detail next to and under the code. The assessment
// is always on screen. The rest are sections that open when asked for.

// A place in the code: a link that jumps to it when it is in the finding's
// file, and plain text when it is in another one.
function Place({ place, file, onJump }) {
  const start = place.start_line ?? place.line
  const end = place.end_line ?? start
  const where = place.file ?? file
  if (where !== file) {
    return (
      <span className="mono">
        {shortPath(where)}:{range(start, end)}
      </span>
    )
  }
  return (
    <button type="button" className="loc-b" onClick={() => onJump(start, end)}>
      {fileParts(file).name}:{range(start, end)}
    </button>
  )
}

// A step's message can be the source text of its line, so it is left out
// when the line is masked.
function Places({ places, file, masked, onJump }) {
  const hidden = (place) =>
    (place.file ?? file) === file &&
    quotesMasked(null, place.start_line ?? place.line, place.end_line, masked)
  const numbered = places.some((place) => place.step != null)
  return (
    <div className={classes('d-steps', numbered && 'num')}>
      {places.map((place, index) => (
        <div key={`${place.file}:${place.start_line}:${index}`} className="d-step">
          {numbered && <span className="mono d-step-n">{place.step}</span>}
          <Place place={place} file={file} onJump={onJump} />
          <span className="mono d-step-say">{!hidden(place) && place.message}</span>
        </div>
      ))}
    </div>
  )
}

export function Analyzer({ finding, secret, masked, onJump }) {
  const file = finding.location.file
  const described = finding.rule_description && finding.rule_description !== finding.message
  // The rule's help link comes from the analyzer's SARIF file, so only a web
  // address becomes a link, and any other scheme is left out.
  const helpUrl = webUrl(finding.rule_help_uri)
  return (
    <Section
      id="analyzer"
      label="Analyzer"
      forced={!finding.verdict}
      summary={
        <>
          <ToolMark tool={finding.tool} />
          <span className="mono d-ver">{finding.tool_version}</span>
          <Dot />
          <span className="mono">{ruleParts(finding.rule_id).id}</span>
        </>
      }
    >
      <div className="sec-pad d-in">
        {secret ? (
          <p className="d-desc">
            The analyzer&apos;s message is not shown: it can quote the masked line.
          </p>
        ) : (
          <div className="read">
            <p>{finding.message}</p>
          </div>
        )}
        {described && <p className="d-desc">{finding.rule_description}</p>}
        <div className="facts">
          <div>
            <span>Rule</span>
            <span>
              <span className="mono">{finding.rule_id}</span>
              {helpUrl && (
                <a className="d-link" href={helpUrl} target="_blank" rel="noreferrer">
                  rule documentation
                </a>
              )}
            </span>
          </div>
          <div>
            <span>Tool</span>
            <span className="d-tool">
              <ToolMark tool={finding.tool} />
              <span className="mono">{finding.tool_version}</span>
            </span>
          </div>
          <div>
            <span>Tool severity</span>
            <span>
              {finding.tool_severity}
              {finding.tool_confidence && `, confidence ${finding.tool_confidence}`}
            </span>
          </div>
          {finding.cwe.length > 0 && (
            <div>
              <span>CWE</span>
              <span className="mono">{finding.cwe.join(', ')}</span>
            </div>
          )}
          {finding.data_flow.length > 0 && (
            <div>
              <span>Data flow</span>
              <Places places={finding.data_flow} file={file} masked={masked} onJump={onJump} />
            </div>
          )}
          {finding.related_locations.length > 0 && (
            <div>
              <span>Related</span>
              <Places
                places={finding.related_locations}
                file={file}
                masked={masked}
                onJump={onJump}
              />
            </div>
          )}
          <div>
            <span>Fingerprint</span>
            <span className="d-fp">
              <span className="mono">{finding.fingerprint}</span>
              {finding.fingerprint_ambiguous && <span className="d-after">ambiguous</span>}
            </span>
          </div>
        </div>
      </div>
    </Section>
  )
}

// `opens` is false on the row of the finding on screen. The click of the
// rule's button is handled by the row, which opens the finding from anywhere.
function TableCells({ row, file, code, masked, opens }) {
  const elsewhere = row.file && row.file !== file
  const seen = !elsewhere && linesLoaded(code, row.start_line, row.end_line)
  const secret = quotesMasked(row.tool, row.start_line, row.end_line, masked, row.rule_id, seen)
  const lines = range(row.start_line, row.end_line)
  const id = ruleParts(row.rule_id).id
  return (
    <>
      <span className="tb-cur d-cur" />
      <span className="tb-2 d-gtool" role="cell">
        <ToolMark tool={row.tool} />
        <span className="tb-s d-glevel">
          <span className="vh">tool level </span>
          {row.tool_severity}
        </span>
      </span>
      <span className="tb-2 d-grule" role="cell">
        {opens ? (
          <button
            type="button"
            className="d-open tb-m tb-k"
            aria-label={`Open ${toolName(row.tool)} ${row.rule_id}, lines ${lines}`}
          >
            {id}
          </button>
        ) : (
          <span className="tb-m tb-k">{id}</span>
        )}
        <span className="tb-s d-gsay">
          {elsewhere && <span className="mono">{shortPath(row.file)} </span>}
          {!secret && row.message}
        </span>
      </span>
      <span className="tb-n" role="cell">
        {lines}
      </span>
      <span className="tb-m tb-q" role="cell">
        {row.cwe.length > 1 ? (
          <>
            <span aria-hidden="true">
              {row.cwe[0]} +{row.cwe.length - 1}
            </span>
            <span className="vh">{row.cwe.join(', ')}</span>
          </>
        ) : (
          row.cwe[0]
        )}
      </span>
      <span role="cell">
        <StateMark state={row.state} text={row.state === 'reported' ? 'reported' : undefined} />
      </span>
      <span className="tb-fill" />
    </>
  )
}

// The members of the duplicate group, or the other findings on the flagged
// lines. Every row but the finding on screen opens its finding. A message
// about a masked line is left out.
export function FindingTable({
  id,
  label,
  summary,
  note,
  rows,
  current,
  file,
  code,
  masked,
  onOpen,
}) {
  return (
    <Section id={id} label={label} count={rows.length} summary={summary}>
      {note && <p className="d-gt-note">{note}</p>}
      <div className="d-gt">
        <div className="d-gt-scroll tb" role="table" aria-label={label}>
          <div className="d-grow d-ghead tb-r tb-h" role="row">
            <span className="tb-cur d-cur" />
            <span role="columnheader">
              Tool<span className="vh"> and tool level</span>
            </span>
            <span role="columnheader">Finding</span>
            <span className="d-h-n" role="columnheader">
              Lines
            </span>
            <span role="columnheader">CWE</span>
            <span className="tb-h-st" role="columnheader">
              Status
            </span>
            <span className="tb-fill" />
          </div>
          {rows.map((row) => {
            const here = row.id === current
            return (
              <div
                key={row.id}
                className={classes('d-grow tb-r', here ? 'on tb-on' : 'd-opens tb-open')}
                role="row"
                aria-current={here ? 'true' : undefined}
                onClick={here ? undefined : () => onOpen(row.id)}
              >
                <TableCells row={row} file={file} code={code} masked={masked} opens={!here} />
              </div>
            )
          })}
        </div>
      </div>
    </Section>
  )
}

// Lines of reasoning shown before "Show all".
const CLAMP = 5

// The model's reasoning. With `clamp` a long text shows its first lines and a
// button for the rest. The choice is kept with the sections (open.js), so the
// d key opens it too.
function Reasoning({ text, clamp }) {
  const [open, setOpen] = useOpen('reason')
  const [long, setLong] = useState(false)
  const first = useRef(null)
  const body = useId()
  const paragraphs = text.split(/\n\s*\n/)

  useEffect(() => {
    const paragraph = first.current
    if (!clamp || !paragraph) return undefined
    const observer = new ResizeObserver(() => {
      const line = parseFloat(window.getComputedStyle(paragraph).lineHeight)
      setLong(Math.round(paragraph.scrollHeight / line) > CLAMP)
    })
    observer.observe(paragraph)
    return () => observer.disconnect()
  }, [clamp, text])

  const more = Boolean(clamp && (long || paragraphs.length > 1))
  useShown('reason', more)
  const cut = more && !open
  return (
    <>
      <div className={classes('read d-reason', cut && 'cut')} id={body}>
        {(cut ? paragraphs.slice(0, 1) : paragraphs).map((paragraph, index) => (
          <p key={index} ref={index === 0 ? first : undefined}>
            {paragraph}
          </p>
        ))}
      </div>
      {more && (
        <button
          type="button"
          className="d-more"
          aria-expanded={open}
          aria-controls={body}
          onClick={() => setOpen(!open)}
        >
          {open ? 'Show less' : 'Show all'}
        </button>
      )}
    </>
  )
}

// The one tile that is always open next to the code: the model's verdict,
// the score, the reasoning and the lines it cites.
export function Assessment({ finding, onJump }) {
  const verdict = finding.verdict
  const edit = finding.latest_edit
  if (!verdict) {
    return (
      <Panel label="AI verdict" ai className="d-assess">
        <p className="d-none">
          <span className="t1">Not triaged yet.</span> The verdict, its reasoning, the lines the AI
          cited and the CVSS score appear here once triage checks this finding.
        </p>
      </Panel>
    )
  }
  const key = VERDICT_KEY[verdict.verdict]
  const scoreEdit = edit?.cvss_v4_vector ? edit : null
  const shown = scoreEdit ?? verdict
  return (
    <Panel label="AI verdict" ai className="d-assess">
      <div className={`d-stmt ${key}`}>
        <i className={`sq big ${key}`} />
        {verdictName(verdict.verdict)}
      </div>
      {verdict.verdict === 'unsure' && (
        <p className="d-stmt-sub">The model could not decide. Read the code.</p>
      )}
      <div className="d-scorerow">
        <span className="d-big">{shown.cvss_v4_score.toFixed(1)}</span>
        <Meter level={shown.cvss_v4_level} big />
        <span className={`d-lvl ${shown.cvss_v4_level}`}>
          {levelLabel(shown.cvss_v4_level)}
          {scoreEdit && <span className="d-lvl-note">from the edited vector</span>}
        </span>
      </div>
      <Reasoning text={verdict.reasoning} clamp={verdict.verdict !== 'unsure'} />
      <div className="d-cites">
        <span>{verdict.cited_lines.length > 0 ? 'Cites' : 'No lines cited'}</span>
        {verdict.cited_lines.map((cite, index) => (
          <Place key={index} place={cite} file={finding.location.file} onJump={onJump} />
        ))}
      </div>
      {edit && (
        <div className="d-edited">
          <div className="d-edited-h">
            Edited by {edit.editor}
            <Dot />
            {when(edit.created_at)}
          </div>
          {edit.verdict && edit.verdict !== verdict.verdict && <VerdictMark verdict={edit.verdict} />}
          {edit.reasoning && edit.reasoning !== verdict.reasoning && <Reasoning text={edit.reasoning} />}
          {edit.note && <p className="t3">Note: {edit.note}</p>}
        </div>
      )}
    </Panel>
  )
}

function Vector({ vector }) {
  return (
    <span className="d-vec">
      {vector.split('/').map((part, index) => (
        <Fragment key={index}>
          {index > 0 && (
            <>
              /<wbr />
            </>
          )}
          {part}
        </Fragment>
      ))}
    </span>
  )
}

// The CVSS vector and the model's reason for each metric, in the three
// groups of the specification. A value that adds little to the score is
// faint, one that drives it is bright.
export function Score({ finding }) {
  const verdict = finding.verdict
  if (!verdict) return null
  const edit = finding.latest_edit?.cvss_v4_vector ? finding.latest_edit : null
  const shown = edit ?? verdict
  const values = metrics(shown.cvss_v4_vector)
  const aiValues = metrics(verdict.cvss_v4_vector)
  const changed = (metric) => Boolean(edit) && values[metric] !== aiValues[metric]
  const changes = V4_METRICS.filter(changed).length
  return (
    <Section
      id="score"
      label="Score details"
      summary={
        edit
          ? `edited, ${changes} ${plural(changes, 'metric', 'metrics')} changed from the AI`
          : `CVSS 4.0 vector and ${V4_METRICS.length} metric reasons`
      }
    >
      <div className="d-score d-in">
        <div className="d-vhead">
          <Vector vector={shown.cvss_v4_vector} />
          <CopyButton text={shown.cvss_v4_vector}>Copy vector</CopyButton>
        </div>
        {edit && (
          <p className="d-ai-line ai">
            AI: <Vector vector={verdict.cvss_v4_vector} />
            <span className="mono">, {verdict.cvss_v4_score.toFixed(1)}</span>
          </p>
        )}
        <p className="d-vnote">
          The score {shown.cvss_v4_score.toFixed(1)} is computed from{' '}
          {edit ? 'the edited vector' : 'the vector'}.
        </p>
      </div>
      <div className={classes('d-reasons', edit && 'edited')}>
        {V4_GROUPS.map(([group, names]) => (
          <Fragment key={group}>
            <h3 className="d-rg tb-g">{group}</h3>
            <dl>
              {names.map((metric) => (
                <div
                  key={metric}
                  className={classes(
                    'd-rr',
                    metricWeight(metric, values[metric]),
                    changed(metric) && 'changed',
                  )}
                >
                  <dt>
                    <span>{metric}</span>
                    <b>{values[metric] ?? '-'}</b>
                    {edit && (
                      <span className="ai">{changed(metric) ? `AI ${aiValues[metric]}` : ''}</span>
                    )}
                  </dt>
                  <dd>{verdict.cvss_v4_justifications[metric]}</dd>
                </div>
              ))}
            </dl>
          </Fragment>
        ))}
      </div>
    </Section>
  )
}

function historyOf(finding) {
  const edits = finding.edits ?? (finding.latest_edit ? [finding.latest_edit] : [])
  const verdict = finding.verdict
  return [
    ...finding.reviews.map((review) => ({
      key: `review-${review.id}`,
      at: review.created_at,
      mark: <Icon name={review.decision === 'approve' ? 'check' : 'cross'} size={12} />,
      text: `${review.decision === 'approve' ? 'approved' : 'rejected'} by ${review.reviewer}`,
      strong: true,
      under: review.comment,
    })),
    ...edits.map((edit) => ({
      key: `edit-${edit.id}`,
      at: edit.created_at,
      mark: <i className="st edited" />,
      text: `edited by ${edit.editor}`,
      strong: true,
      under: edit.note,
    })),
    ...(verdict
      ? [
          {
            key: 'triaged',
            at: verdict.created_at,
            mark: <i className="st triaged" />,
            text: 'triaged by the triage agent',
            // The model, its calls and their cost.
            under: (
              <span className="mono">
                {verdict.model_version}
                <Dot />
                {verdict.call_count} {plural(verdict.call_count, 'call', 'calls')}
                <Dot />${Number(verdict.cost_usd).toFixed(3)}
              </span>
            ),
            quiet: true,
          },
        ]
      : []),
    {
      key: 'found',
      at: finding.created_at,
      mark: null,
      text: `found by the ${toolName(finding.tool)} run of the scan`,
      node: (
        <>
          found by the <ToolMark tool={finding.tool} /> run of the scan
        </>
      ),
    },
  ].sort((a, b) => new Date(b.at) - new Date(a.at))
}

// What happened to the finding, newest first. A person's decision is the
// strong row, the machine's steps are plain.
export function History({ finding }) {
  const entries = historyOf(finding)
  const newest = entries[0]
  return (
    <Section
      id="history"
      label="History"
      count={entries.length}
      summary={
        <>
          {newest.text}
          <Dot />
          {when(newest.at)}
        </>
      }
    >
      <div className="d-hist">
        {entries.map((entry) => (
          <div key={entry.key}>
            <span className="mk">{entry.mark}</span>
            <span className={entry.strong ? 'tb-k' : undefined}>{entry.node ?? entry.text}</span>
            <span className="mono d-hist-at">{when(entry.at)}</span>
            {entry.under && (
              <span className={classes('d-hist-under', entry.quiet && 'quiet')}>{entry.under}</span>
            )}
          </div>
        ))}
      </div>
    </Section>
  )
}
