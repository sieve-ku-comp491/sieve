import { useEffect, useMemo, useRef, useState } from 'react'
import { postJson, useApi } from './api.js'
import CodeView from './CodeView.jsx'
import { EditForm, RejectForm } from './DetailForms.jsx'
import { Analyzer, Assessment, FindingTable, History, Score } from './DetailPanels.jsx'
import {
  QUEUE_CURSOR_KEY,
  QUEUE_IDS_KEY,
  UNDECIDED,
  fileParts,
  findingTitle,
  levelLabel,
  linesLoaded,
  maskedLines,
  queueHref,
  quotesMasked,
  range,
  reportFindings,
  shortPath,
  toolName,
  when,
} from './format.js'
import { useKeys } from './keys.js'
import { toggleAll, useAllOpen, useOpen, useShownOf } from './open.js'
import {
  Banner,
  Button,
  Dock,
  Dot,
  Empty,
  KeyList,
  PageHead,
  PocMark,
  Problem,
  ToolButton,
} from './ui.jsx'
import './detail.css'

// The finding detail (docs/ui-mockups.md): everything a reviewer needs to
// decide on one screen (requirement N7), and the approve, reject and edit
// actions, saved through the endpoints of backend/app/api/reviews.py.

// Before triage there is nothing to decide on, and a reported finding is final
// (docs/finding-states.md). The API refuses both too.
const LOCKED = {
  new: 'Approve, reject and edit open once triage gives this finding a verdict.',
  grouped: 'Approve, reject and edit open once triage gives this finding a verdict.',
  reported: 'This finding is reported: its report has left Sieve, so it is final.',
}

// What the d key and the Details button open and close: every section of the
// screen and the rest of the reasoning, as far as this finding has them.
const DETAILS = ['outside', 'analyzer', 'group', 'lines', 'score', 'history', 'reason']

const KEYS = [
  ['a', 'approve'],
  ['r', 'reject'],
  ['e', 'edit'],
  [['[', ']'], 'previous and next finding'],
  ['w', 'wrap long lines'],
  ['m', 'show what the marks mean'],
  ['d', 'open or close all details'],
  ['?', 'show these keys'],
]

const NO_NAME = 'Enter your name as the researcher at the top right first.'

// The ids of the queue page the reviewer came from, in its order.
function queueIds() {
  try {
    const ids = JSON.parse(window.sessionStorage.getItem(QUEUE_IDS_KEY) ?? '[]')
    return Array.isArray(ids) ? ids : []
  } catch {
    return []
  }
}

function open(id) {
  window.location.hash = `#/findings/${id}`
}

// Opens another finding of the queue page and moves the queue's cursor with it.
function step(id) {
  try {
    window.sessionStorage.setItem(QUEUE_CURSOR_KEY, id)
  } catch {
    // Without storage the queue starts at its first row.
  }
  open(id)
}

// How many members of a group have a decision, for its closed section.
function decidedOf(members) {
  const decided = members.filter((member) => !UNDECIDED.includes(member.state)).length
  return `${decided} of ${members.length} decided`
}

function sameFile(entry, file) {
  return !entry.file || entry.file === file
}

export default function FindingDetail({ findingId, reviewer, onScan, onSaved }) {
  const finding = useApi(`/findings/${findingId}`)
  const scanId = finding.data?.scan_id

  useEffect(() => {
    if (scanId) onScan?.(scanId)
  }, [scanId, onScan])

  if (finding.error) return <Problem error={finding.error} />
  if (!finding.data) return <Empty loading>Loading the finding</Empty>
  return <Detail f={finding.data} reviewer={reviewer} reload={finding.reload} onSaved={onSaved} />
}

function Detail({ f, reviewer, reload, onSaved }) {
  const [mode, setMode] = useState(null)
  // What is being saved: 'approve', 'reject' or 'edit'.
  const [busy, setBusy] = useState(null)
  const [problem, setProblem] = useState(null)
  const [wrap, setWrap] = useState(false)
  const [ids] = useState(queueIds)
  const [marks, setMarks] = useOpen('marks')
  const details = useShownOf(DETAILS)
  const detailsOpen = useAllOpen(details)
  const code = useRef(null)
  const rejectButton = useRef(null)
  const editButton = useRef(null)
  const lastMode = useRef(null)
  const focusFrom = useRef(null)

  // When a form closes, the focus goes back to the button that opened it.
  useEffect(() => {
    if (!mode && lastMode.current) {
      const opener = lastMode.current === 'edit' ? editButton : rejectButton
      opener.current?.focus()
    }
    lastMode.current = mode
  }, [mode])

  // A button is disabled while it saves, which drops the focus. Once the save
  // ends the focus returns to that button, or to the title if it stays disabled.
  useEffect(() => {
    if (busy) return
    const from = focusFrom.current
    focusFrom.current = null
    if (!from || document.activeElement !== document.body) return
    if (from.isConnected && !from.disabled) from.focus()
    else document.querySelector('.hd h1')?.focus()
  }, [busy])

  const file = f.location.file
  const { start_line: start, end_line: end } = f.location
  const members = f.group?.members
  // The other findings of the file, for the lanes of the code view. The
  // search also matches rule ids, so the file is compared again here.
  const inFile = useApi(
    file.length <= 500
      ? `/scans/${f.scan_id}/findings?q=${encodeURIComponent(file)}&limit=200`
      : null,
  )
  const rows = inFile.data?.items
  const others = useMemo(() => {
    const grouped = (members ?? []).filter((member) => member.id !== f.id)
    const known = new Set([f.id, ...grouped.map((member) => member.id)])
    return [
      ...grouped
        .filter((member) => member.file === file)
        .map((member) => ({ ...member, inGroup: true })),
      ...(rows ?? [])
        .filter((row) => row.file === file && !known.has(row.id))
        .map((row) => ({ ...row, inGroup: false })),
    ]
  }, [f.id, members, rows, file])
  const onTheseLines = others.filter(
    (other) => !other.inGroup && other.start_line <= end && other.end_line >= start,
  )

  const masked = useMemo(() => maskedLines(f.code), [f.code])
  const secret = quotesMasked(f.tool, start, end, masked, f.rule_id, linesLoaded(f.code, start, end))

  const locked = LOCKED[f.state] ?? (f.verdict ? null : 'This finding has no verdict to decide on.')
  const edit = f.latest_edit
  // While the edit form is open, Approve and Reject would decide on the values
  // before the edit and drop the unsaved changes, so they wait for Save or Cancel.
  const editing = mode === 'edit'
  const canDecide = !busy && !locked && !editing
  // Approve and Edit also wait while the reject form is open, so a key
  // pressed there can't decide or drop the typed comment.
  const canStart = !busy && !locked && !mode

  const index = ids.indexOf(f.id)
  const previous = index > 0 ? ids[index - 1] : null
  const next = index >= 0 && index < ids.length - 1 ? ids[index + 1] : null

  async function save(kind, path, body) {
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
      await postJson(path, body)
      setMode(null)
      reload()
      inFile.reload()
      // The counts of the scan, which the queue shows, changed too.
      onSaved?.()
    } catch (error) {
      setProblem({ text: error.message, invalid: error.status === 422 })
      if (error.status === 409) reload()
    } finally {
      setBusy(null)
    }
  }

  // Every save names the verdict and the latest edit on screen, so the API
  // refuses it with 409 if either changed since the page loaded.
  const seen = { finding_edit_id: edit?.id ?? null, verdict_id: f.verdict?.id ?? null }

  function decide(decision, comment) {
    return save(decision, `/findings/${f.id}/reviews`, {
      decision,
      reviewer,
      comment: comment || null,
      ...seen,
    })
  }

  function cancel() {
    setMode(null)
    setProblem(null)
  }

  const jump = (from, to, path) => code.current?.jump(from, to, path)

  // The message about the name goes away once there is one.
  const shownProblem = problem?.noName && reviewer ? null : problem
  const waits = f.state === 'triaged' || f.state === 'edited'

  // A key never repeats a decision: that takes the button.
  useKeys({
    a: () => canStart && f.state !== 'approved' && decide('approve'),
    r: () => canDecide && f.state !== 'rejected' && setMode('reject'),
    e: () => canStart && setMode('edit'),
    Escape: () => mode && cancel(),
    '[': () => previous && !mode && step(previous),
    ']': () => next && !mode && step(next),
    w: () => setWrap((on) => !on),
    m: () => setMarks(!marks),
    d: () => toggleAll(details),
  })

  const verdict = edit?.verdict ?? f.verdict?.verdict
  const position = index >= 0 && (
    <span className="mono d-pos">
      {index + 1} of {ids.length}
      <span className="vh"> on this page</span>
    </span>
  )
  // The model also reads other files, so the lines can be in one of those only.
  const injections = f.verdict?.injection_lines ?? []
  const injected = injections.find((entry) => sameFile(entry, file)) ?? injections[0]
  const injectedLine = injected ? (injected.start_line ?? injected.line) : null
  const injectedFile = injected?.file ?? file
  const moreFiles = new Set(injections.map((entry) => entry.file ?? file)).size - 1
  const alsoIn =
    moreFiles > 1
      ? `, and so do some in ${moreFiles} other files that the model read`
      : moreFiles === 1
        ? ', and so does one in another file that the model read'
        : ''
  const cited = (f.verdict?.cited_lines ?? []).find((entry) => sameFile(entry, file))

  function say() {
    if (locked) return locked
    if (busy) return 'Saving'
    if (editing) return 'Save or cancel the edit first.'
    if (mode === 'reject') return 'Reject or cancel first.'
    if (f.state === 'approved' || f.state === 'rejected') {
      const review = f.reviews[0]
      const done = review
        ? `${levelLabel(f.state)} by ${review.reviewer}, ${when(review.created_at)}.`
        : `${levelLabel(f.state)}.`
      return next ? `${done} Press ] for the next finding.` : done
    }
    if (f.state === 'edited') return 'Edited. Approve or reject it.'
    if (verdict === 'unsure' && cited) {
      const lines = range(cited.start_line, cited.end_line ?? cited.start_line)
      return `The model is unsure. Read ${lines.includes('-') ? 'lines' : 'line'} ${lines}.`
    }
    return 'Waiting for your decision.'
  }

  return (
    <>
      <PageHead
        state={f.state}
        crumbs={[{ href: queueHref(), text: 'Review queue' }]}
        title={
          <>
            {findingTitle(f, secret)}
            <span className="hd-loc">
              <span className="vh">, </span>
              <span className="loc">
                {shortPath(file)}:{range(start, end)}
              </span>
            </span>
          </>
        }
        meta={
          <>
            <span className="fact">{f.state}</span>
            <span className="fact">
              <Dot />
              {toolName(f.tool)}
            </span>
            {f.cwe.length > 0 && (
              <span className="fact">
                <Dot />
                {f.cwe.join(', ')}
              </span>
            )}
            {f.group && (
              <span className="fact">
                <Dot />
                group of {f.group.members.length}
              </span>
            )}
            {(f.poc_status || f.state === 'approved' || f.state === 'reported') && (
              <span className="fact">
                <Dot />
                <PocMark status={f.poc_status} />
              </span>
            )}
          </>
        }
        right={
          <ToolButton keycap="d" pressed={detailsOpen} onClick={() => toggleAll(details)}>
            Details
          </ToolButton>
        }
      />

      {shownProblem && !editing && (
        <Banner kind="err" role="alert">
          {shownProblem.text}
        </Banner>
      )}
      {mode === 'reject' && (
        <RejectForm
          busy={busy === 'reject'}
          onCancel={cancel}
          onReject={(comment) => decide('reject', comment)}
        />
      )}
      {f.verdict?.injection_suspected && (
        <Banner
          kind="warn"
          title="Possible instruction to the model"
          action={
            injectedLine != null && (
              <button
                type="button"
                className="loc-b"
                onClick={() => jump(injectedLine, injected.end_line, injectedFile)}
              >
                {fileParts(injectedFile).name}:{injectedLine}
              </button>
            )
          }
        >
          {injectedFile === file
            ? `A comment or string in this code reads like an instruction to an AI${alsoIn}. Read the code before you trust the verdict.`
            : `A comment or string in ${shortPath(injectedFile)}, which the model read for this finding, reads like an instruction to an AI${alsoIn}. Read it before you trust the verdict.`}
        </Banner>
      )}
      {f.carried_review && !f.hidden && (
        <Banner kind="info" title="Earlier review">
          An earlier scan&apos;s review of this finding:{' '}
          {f.carried_review.decision === 'approve' ? 'approved' : 'rejected'} by{' '}
          {f.carried_review.reviewer}, {when(f.carried_review.created_at)}
          {f.carried_review.comment && ` (${f.carried_review.comment})`}. It is a suggestion only,
          because the code around the finding changed.
        </Banner>
      )}

      <div className="d-cols">
        <div className="d-col">
          <CodeView
            ref={code}
            finding={f}
            others={others}
            wrap={wrap}
            onWrap={() => setWrap((on) => !on)}
            marks={marks}
            onMarks={() => setMarks(!marks)}
            onOpen={open}
            secret={secret}
          />
          {editing && (
            <EditForm
              key={edit?.id ?? 'ai'}
              finding={f}
              busy={busy === 'edit'}
              error={shownProblem?.text}
              invalid={shownProblem?.invalid}
              onCancel={cancel}
              onDirty={() => setProblem(null)}
              onSave={(changes) =>
                save('edit', `/findings/${f.id}/edits`, { editor: reviewer, ...seen, ...changes })
              }
            />
          )}
          <div className="sections">
            <Analyzer finding={f} secret={secret} masked={masked} onJump={jump} />
            {f.group && (
              <FindingTable
                id="group"
                label="Findings in this group"
                summary={decidedOf(f.group.members)}
                note={
                  <>
                    Grouped by {f.group.method === 'llm' ? 'the model' : f.group.method}
                    {f.group.rule && ` (${f.group.rule})`}
                    {f.group.similarity != null && `, similarity ${f.group.similarity}`}:{' '}
                    {f.group.reason}. Each member is reviewed on its own.
                  </>
                }
                rows={f.group.members.map((member) => ({ ...member, inGroup: true }))}
                current={f.id}
                file={file}
                code={f.code}
                masked={masked}
                onOpen={open}
              />
            )}
            {onTheseLines.length > 0 && (
              <FindingTable
                id="lines"
                label="Other findings on these lines"
                summary="not grouped"
                rows={onTheseLines}
                file={file}
                code={f.code}
                masked={masked}
                onOpen={open}
              />
            )}
          </div>
        </div>
        <div className="d-col d-side">
          <Assessment finding={f} onJump={jump} />
          <div className="sections">
            <Score finding={f} />
            <History finding={f} />
          </div>
        </div>
      </div>

      <Dock
        left={
          <>
            <KeyList keys={KEYS} />
            {index >= 0 && (
              <>
                {position}
                <ToolButton keycap="[" disabled={!previous || Boolean(mode)} onClick={() => step(previous)}>
                  Previous
                </ToolButton>
                <ToolButton keycap="]" disabled={!next || Boolean(mode)} onClick={() => step(next)}>
                  Next
                </ToolButton>
              </>
            )}
          </>
        }
        say={say()}
      >
        <ToolButton
          href={`#/findings/${f.id}/report`}
          className="d-report"
          aria-describedby="d-report-say"
        >
          Report
        </ToolButton>
        <span id="d-report-say" hidden>
          {reportFindings(f).ready
            ? 'Open the report preview'
            : 'Export opens once the finding is approved'}
        </span>
        <Button
          ref={rejectButton}
          keycap={f.state === 'rejected' ? undefined : 'r'}
          disabled={!canDecide}
          busy={busy === 'reject'}
          onClick={() => setMode('reject')}
        >
          Reject
        </Button>
        <Button
          ref={editButton}
          keycap="e"
          disabled={!canStart}
          busy={busy === 'edit'}
          onClick={() => setMode('edit')}
        >
          Edit
        </Button>
        <Button
          variant={waits ? 'primary' : undefined}
          keycap={f.state === 'approved' ? undefined : 'a'}
          disabled={!canStart}
          busy={busy === 'approve'}
          onClick={() => decide('approve')}
        >
          Approve
        </Button>
      </Dock>
    </>
  )
}
