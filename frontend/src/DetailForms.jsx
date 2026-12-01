import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { VERDICTS, verdictName } from './format.js'
import { cancelOnEscape } from './keys.js'
import { Button, Field, Panel } from './ui.jsx'

// The two forms of the finding detail. Escape cancels either one, from inside
// a field too.

export function RejectForm({ busy, onCancel, onReject }) {
  const [comment, setComment] = useState('')
  return (
    <form
      className="d-reject"
      onKeyDown={cancelOnEscape(onCancel)}
      onSubmit={(event) => {
        event.preventDefault()
        onReject(comment.trim())
      }}
    >
      <label className="d-reject-main">
        <span className="label">Why reject it? (optional)</span>
        <input
          className="input"
          value={comment}
          onChange={(event) => setComment(event.target.value)}
          maxLength={20000}
          autoFocus
        />
      </label>
      <Button type="submit" disabled={busy} busy={busy}>
        Reject
      </Button>
      <Button onClick={onCancel}>Cancel</Button>
    </form>
  )
}

// The textarea opens as tall as its text, between these numbers of lines, so
// its last line is whole.
const MIN_ROWS = 4
const MAX_ROWS = 12

export function EditForm({ finding, busy, error, invalid, onCancel, onDirty, onSave }) {
  const ai = finding.verdict
  const edit = finding.latest_edit
  const [verdict, setVerdict] = useState(edit?.verdict ?? ai.verdict)
  const [reasoning, setReasoning] = useState(edit?.reasoning ?? ai.reasoning)
  const [vector, setVector] = useState(edit?.cvss_v4_vector ?? ai.cvss_v4_vector)
  const [note, setNote] = useState('')
  const form = useRef(null)
  const firstField = useRef(null)
  const reasoningField = useRef(null)

  useLayoutEffect(() => {
    const field = reasoningField.current
    const style = window.getComputedStyle(field)
    const line = parseFloat(style.lineHeight)
    const pad = parseFloat(style.paddingTop) + parseFloat(style.paddingBottom)
    const rows = Math.ceil((field.scrollHeight - pad) / line)
    field.rows = Math.max(MIN_ROWS, Math.min(MAX_ROWS, rows || MIN_ROWS))
  }, [])

  // The form opens under the code, which can be below the fold.
  useEffect(() => {
    firstField.current?.focus({ preventScroll: true })
    form.current?.scrollIntoView({ block: 'nearest' })
  }, [])

  const before = {
    verdict: edit?.verdict ?? ai.verdict,
    reasoning: edit?.reasoning ?? ai.reasoning,
    vector: edit?.cvss_v4_vector ?? ai.cvss_v4_vector,
  }
  // Only what changed is sent: a field left out keeps its value.
  const changes = {}
  if (verdict !== before.verdict) changes.verdict = verdict
  if (reasoning.trim() && reasoning.trim() !== before.reasoning) changes.reasoning = reasoning.trim()
  if (vector.trim() !== before.vector) changes.cvss_v4_vector = vector.trim()

  return (
    <Panel label="Edit" className="d-edit">
      <form
        ref={form}
        onKeyDown={cancelOnEscape(onCancel)}
        onSubmit={(event) => {
          event.preventDefault()
          onSave({ ...changes, note: note.trim() || null })
        }}
      >
        <p className="d-hint">
          Your edit is saved next to the AI&apos;s values. Approve or reject it afterwards.
        </p>
        <Field label="Verdict" ai={`AI: ${verdictName(ai.verdict).toLowerCase()}`}>
          <select
            ref={firstField}
            className="select"
            value={verdict}
            onChange={(event) => setVerdict(event.target.value)}
          >
            {VERDICTS.map((value) => (
              <option key={value} value={value}>
                {verdictName(value)}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Reasoning">
          <textarea
            ref={reasoningField}
            className="textarea"
            rows={MIN_ROWS}
            value={reasoning}
            onChange={(event) => setReasoning(event.target.value)}
          />
        </Field>
        <Field
          label="CVSS 4.0 vector"
          ai={
            <>
              AI:{' '}
              <span className="mono">
                {ai.cvss_v4_vector}, {ai.cvss_v4_score.toFixed(1)}
              </span>
              . The score is computed again when you save.
            </>
          }
        >
          <input
            className="input mono"
            value={vector}
            onChange={(event) => {
              setVector(event.target.value)
              if (invalid) onDirty()
            }}
            spellCheck={false}
            aria-invalid={invalid ? true : undefined}
            aria-describedby={invalid ? 'd-form-err' : undefined}
          />
        </Field>
        <Field label="Note (optional)">
          <input className="input" value={note} onChange={(event) => setNote(event.target.value)} />
        </Field>
        {error && (
          <div className="d-form-err" id="d-form-err" role="alert">
            {error}
          </div>
        )}
        <div className="d-form-btns">
          <Button
            type="submit"
            variant="primary"
            disabled={busy || Object.keys(changes).length === 0}
            busy={busy}
          >
            Save edit
          </Button>
          <Button onClick={onCancel}>Cancel</Button>
        </div>
      </form>
    </Panel>
  )
}
