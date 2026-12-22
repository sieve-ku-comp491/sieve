import { cloneElement, useEffect, useId, useRef, useState } from 'react'
import {
  LEVEL_RANK,
  VERDICT_KEY,
  classes,
  knownTool,
  levelLabel,
  toolCode,
  toolName,
  verdictName,
} from './format.js'
import { useKeys } from './keys.js'
import { useOpen, useOpenCalls, useShown } from './open.js'

// The parts every screen is built from. Their looks are in shell.css.

const ICONS = {
  down: 'M3.5 6l4.5 4.5L12.5 6',
  right: 'M6 3.5L10.5 8 6 12.5',
  left: 'M10 3.5L5.5 8 10 12.5',
  arrow: 'M2.5 8h11M9 3.5L13.5 8 9 12.5',
  check: 'M2.5 8.5L6 12l7.5-8',
  cross: 'M3.5 3.5l9 9M12.5 3.5l-9 9',
  search: 'M7 2.5a4.5 4.5 0 100 9 4.5 4.5 0 000-9zM10.5 10.5l3.5 3.5',
}

export function Icon({ name, size = 16 }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="square"
      strokeLinejoin="miter"
      aria-hidden="true"
    >
      <path d={ICONS[name]} />
    </svg>
  )
}

export function Keycap({ children }) {
  return <kbd className="kc">{children}</kbd>
}

export function Dot() {
  return (
    <span className="dot" aria-hidden="true">
      ·
    </span>
  )
}

export function Eyebrow({ children, ai, as: Tag = 'span' }) {
  return <Tag className={classes('eyebrow', ai && 'ai')}>{children}</Tag>
}

export function Meter({ level, big }) {
  const filled = LEVEL_RANK[level] ?? 0
  return (
    <span className={classes('meter', big && 'big', level && `sev-${level}`)} aria-hidden="true">
      {[0, 1, 2, 3].map((n) => (
        <i key={n} className={n < filled ? 'on' : undefined} />
      ))}
    </span>
  )
}

export function Severity({ level, score }) {
  return (
    <span className={`sevc sev-${level}`}>
      <Meter level={level} />
      {score != null && <span className="score">{Number(score).toFixed(1)}</span>}
      <span className="vh">{levelLabel(level)}</span>
    </span>
  )
}

// A verdict as a shape in one neutral ink: filled for a true positive, half
// for unsure, hollow for a false positive. `big` is the one square of the
// assessment tile, which takes the verdict's color.
export function VerdictMark({ verdict, label = true, big }) {
  const name = verdict ? verdictName(verdict) : 'not triaged'
  return (
    <span className="mark">
      <i className={classes('sq', big && 'big', VERDICT_KEY[verdict])} />
      <span className={classes(verdict && verdict !== 'false_positive' ? 't2' : 't4', !label && 'vh')}>
        {name}
      </span>
    </span>
  )
}

// The two-letter code of an analyzer on its color, then its name. With
// `name={false}` the name stays for a screen reader.
export function ToolMark({ tool, name = true }) {
  return (
    <span className="tool">
      <i className={classes('tm', knownTool(tool) && `tm-${tool}`)} aria-hidden="true">
        {toolCode(tool)}
      </i>
      <span className={name ? undefined : 'vh'}>{toolName(tool)}</span>
    </span>
  )
}

const STATE_MARKS = {
  edited: { tone: 't2', mark: <i className="st edited" /> },
  approved: { tone: 't1', mark: <Icon name="check" size={12} /> },
  rejected: { tone: 't4', mark: <Icon name="cross" size={12} /> },
  reported: { tone: 't4', mark: <Icon name="check" size={12} />, word: 'reported · final' },
  mixed: { tone: 't2', mark: <Icon name="check" size={12} />, word: 'decided' },
}

// The mark and word of a finding's state. `mixed` is a group whose members
// all have a decision, though not the same one. A finding that waits (new,
// grouped, triaged) has no mark and a quiet word.
export function StateMark({ state, text }) {
  const { tone = 't4', mark = null, word = state } = STATE_MARKS[state] ?? {}
  return (
    <span className={`mark ${tone}`}>
      <span className="mk">{mark}</span>
      <span>{text ?? word}</span>
    </span>
  )
}

const POC_MARKS = {
  verified: { tone: 't1', mark: <Icon name="check" size={12} />, word: 'verified' },
  not_verified: { tone: 't2', mark: <Icon name="cross" size={12} />, word: 'not verified' },
  error: { tone: 't4', mark: <i className="st edited" />, word: 'could not run' },
}

// Whether the PoC of a finding's report was verified in the sandbox
// (docs/poc.md): the latest check of its latest guide, or "not checked".
// `short` drops the words for a mark that a cell explains.
export function PocMark({ status, short }) {
  const { tone = 't4', mark = null, word = 'not checked' } = POC_MARKS[status] ?? {}
  return (
    <span className={`mark ${tone}`}>
      <span className="mk">{mark}</span>
      <span className={short ? 'vh' : undefined}>PoC {word}</span>
      {short && <span aria-hidden="true">PoC</span>}
    </span>
  )
}

export function Button({ variant, size, keycap, busy, href, className, children, ...rest }) {
  const cls = classes('btn', variant === 'primary' && 'pri', size === 'xl' && 'xl', className)
  const body = (
    <>
      <span>{busy ? 'Saving' : children}</span>
      {keycap && !busy && !rest.disabled && <Keycap>{keycap}</Keycap>}
    </>
  )
  if (href) {
    return (
      <a className={cls} href={href} {...rest}>
        {body}
      </a>
    )
  }
  return (
    <button type="button" className={cls} {...rest}>
      {body}
    </button>
  )
}

// With `href` it is a link that looks like the button.
export function ToolButton({ pressed, keycap, href, className, children, ...rest }) {
  const body = (
    <>
      {children}
      {keycap && !rest.disabled && <Keycap>{keycap}</Keycap>}
    </>
  )
  if (href) {
    return (
      <a className={classes('tbtn', className)} href={href} {...rest}>
        {body}
      </a>
    )
  }
  return (
    <button
      type="button"
      className={classes('tbtn', className)}
      aria-pressed={typeof pressed === 'boolean' ? pressed : undefined}
      {...rest}
    >
      {body}
    </button>
  )
}

// Copies `text`, or what `text()` returns, and says so on the button for a moment.
export function CopyButton({ text, children, ...rest }) {
  const [said, setSaid] = useState(null)
  const timer = useRef(null)

  useEffect(() => () => window.clearTimeout(timer.current), [])

  async function copy() {
    let done = true
    try {
      await navigator.clipboard.writeText(typeof text === 'function' ? text() : text)
    } catch {
      done = false
    }
    setSaid(done ? 'Copied' : 'Copy failed')
    window.clearTimeout(timer.current)
    timer.current = window.setTimeout(() => setSaid(null), 1200)
  }

  return (
    <>
      <ToolButton onClick={copy} {...rest}>
        {said ?? children}
      </ToolButton>
      <span className="vh" role="status">
        {said}
      </span>
    </>
  )
}

export function Banner({ kind = 'info', title, action, role, children }) {
  return (
    <div className={`banner ${kind}`} role={role}>
      {title && <b>{title}</b>}
      <span className="banner-text">{children}</span>
      {action && <span className="banner-act">{action}</span>}
    </div>
  )
}

export function Panel({ label, ai, right, flush, className, children }) {
  return (
    <section className={classes('panel', className)}>
      {label && (
        <div className="ph">
          <Eyebrow as="h2" ai={ai}>
            {label}
          </Eyebrow>
          {right && <span className="r">{right}</span>}
        </div>
      )}
      <div className={classes('pb', flush && 'flush')}>{children}</div>
    </section>
  )
}

// A part of a screen that opens and closes. The choice is kept per `id`
// (open.js). `summary` is one line shown while it is closed, `count` a number
// after the label, `right` a control at the far end of the header. `forced`
// opens it whatever was saved. A click then closes it for this page, and saves
// it as closed for when nothing forces it.
// The body has no padding of its own: `.sec-pad` gives the tile's.
export function Section({ id, label, count, summary, forced = false, right, className, children }) {
  const [saved, setSaved] = useOpen(id)
  const calls = useOpenCalls(id)
  // The openSection count at which a forced section was closed by hand.
  const [shut, setShut] = useState(null)
  const open = forced ? shut !== calls : saved
  const head = useId()
  const body = useId()
  useShown(id)

  function toggle() {
    if (forced) setShut(open ? calls : null)
    setSaved(!open)
  }

  return (
    <section className={classes('sec', open && 'is-open', className)} data-section={id}>
      <div className="sec-hd">
        <h2 className="sec-h">
          <button
            type="button"
            className="sec-btn"
            aria-expanded={open}
            aria-controls={open ? body : undefined}
            onClick={toggle}
          >
            <Icon name={open ? 'down' : 'right'} size={12} />
            <span className="sec-l" id={head}>
              {label}
            </span>
            {count != null && <span className="sec-n">{count}</span>}
            {!open && summary && <span className="sec-s">{summary}</span>}
          </button>
        </h2>
        {right && <div className="sec-r">{right}</div>}
      </div>
      {open && (
        <div className="sec-b" id={body} role="region" aria-labelledby={head}>
          {children}
        </div>
      )}
    </section>
  )
}

const STEP_MARKS = { done: 'check', bad: 'cross' }
const STEP_WORDS = {
  wait: 'waiting',
  now: 'running',
  done: 'done',
  warn: 'partly',
  bad: 'failed',
  skip: 'skipped',
}

// One step of a job in a list of class s-steps, as a row of the report
// preview's export check: a mark in its well, what the step does, and the word
// for its state. The step that is going or went wrong is the strong row, and
// the others step back. Its looks are in scan.css.
export function Step({ state, word, title, note, children }) {
  const quiet = ['done', 'wait', 'skip'].includes(state)
  return (
    <li className={classes(`is-${state}`, quiet && 's-quiet', state === 'bad' && 's-bad')}>
      <span className={`s-well is-${state}`} aria-hidden="true">
        {STEP_MARKS[state] ? <Icon name={STEP_MARKS[state]} size={12} /> : <i />}
      </span>
      <div className="s-what">
        {title}
        {note && <span className="s-note">{note}</span>}
        {children}
      </div>
      <span className="s-state">{word ?? STEP_WORDS[state]}</span>
    </li>
  )
}

// The keys of a screen behind one button. `keys` is a list of [caps, words],
// where caps is one key or a list of keys: [['j', 'k'], 'move']. The ? key
// opens and closes it, Escape closes it. `align="right"` opens the list from
// the button's right edge.
export function KeyList({ keys, align }) {
  const [open, setOpen] = useState(false)
  const root = useRef(null)
  const button = useRef(null)
  const list = useId()

  function close() {
    setOpen(false)
    button.current?.focus()
  }

  // The ? key opens the list from anywhere. The focus goes to the button, so
  // the list closes when the focus leaves it.
  function openByKey() {
    setOpen(true)
    button.current?.focus()
  }

  useKeys({ '?': () => (open ? close() : openByKey()) })

  useEffect(() => {
    if (!open) return undefined
    function outside(event) {
      if (!root.current?.contains(event.target)) setOpen(false)
    }
    document.addEventListener('pointerdown', outside)
    return () => document.removeEventListener('pointerdown', outside)
  }, [open])

  return (
    <span
      className={classes('keys', align === 'right' && 'keys-right')}
      ref={root}
      // Escape closes the list only, not a form that is open behind it. The
      // focus is inside this element while the list is open.
      onKeyDown={(event) => {
        if (event.key !== 'Escape' || !open) return
        event.stopPropagation()
        close()
      }}
      onBlur={(event) => {
        // Tab out of the list closes it. A click away has no relatedTarget
        // and is handled by the pointerdown listener.
        if (event.relatedTarget && !root.current?.contains(event.relatedTarget)) setOpen(false)
      }}
    >
      <button
        type="button"
        className="tbtn"
        ref={button}
        aria-expanded={open}
        aria-controls={open ? list : undefined}
        onClick={() => setOpen(!open)}
      >
        Keys
        <Keycap>?</Keycap>
      </button>
      {open && (
        <dl className="keys-pop" id={list}>
          {keys.map(([caps, words]) => (
            <div key={words}>
              <dt>
                {[caps].flat().map((cap) => (
                  <Keycap key={cap}>{cap}</Keycap>
                ))}
              </dt>
              <dd>{words}</dd>
            </div>
          ))}
        </dl>
      )}
    </span>
  )
}

const HEAD_BARS = { triaged: 'is-wait', edited: 'is-wait', approved: 'is-done', reported: 'is-done' }

// The head of a finding's pages. Its top bar takes the accent while the
// finding waits for a decision and turns light once it is approved. `right`
// is a control at the far end.
export function PageHead({ state, crumbs = [], eyebrow, title, meta, right }) {
  const heading = useRef(null)

  // A new page starts at its title, unless something already has the focus.
  useEffect(() => {
    if (document.activeElement === document.body) heading.current?.focus({ preventScroll: true })
  }, [])

  return (
    <header className={`hd ${HEAD_BARS[state] ?? 'is-idle'}`}>
      <div className="hd-main">
        <nav className="crumb" aria-label="Breadcrumb">
          {crumbs.map((crumb, index) => (
            <a key={crumb.href} href={crumb.href}>
              {index === 0 ? <Icon name="left" size={12} /> : <span aria-hidden="true">/</span>}
              {crumb.text}
            </a>
          ))}
          {eyebrow && <span className="mono">{eyebrow}</span>}
        </nav>
        <h1 ref={heading} tabIndex={-1}>
          {title}
        </h1>
        {meta && <div className="meta">{meta}</div>}
      </div>
      {right && <div className="hd-right">{right}</div>}
    </header>
  )
}

export function Dock({ left, say, children }) {
  return (
    <div className="dock" role="toolbar" aria-label="Decision">
      {left && <div className="dock-cell">{left}</div>}
      <div className="dock-say" aria-live="polite">
        {say}
      </div>
      <div className="dock-acts">{children}</div>
    </div>
  )
}

// `children` is the one control of the field. The hint and the AI's value are
// read with it.
export function Field({ label, hint, ai, error, children }) {
  const id = useId()
  const described = [
    children.props['aria-describedby'],
    hint && `${id}-hint`,
    ai && `${id}-ai`,
  ].filter(Boolean)
  return (
    <div className="field">
      <label className="field-main">
        <span className="field-label">{label}</span>
        {cloneElement(children, { 'aria-describedby': described.join(' ') || undefined })}
      </label>
      {hint && (
        <span className="field-hint" id={`${id}-hint`}>
          {hint}
        </span>
      )}
      {ai && (
        <span className="field-ai" id={`${id}-ai`}>
          {ai}
        </span>
      )}
      {error && (
        <span className="field-err" role="alert">
          {error}
        </span>
      )}
    </div>
  )
}

export function Empty({ loading, children }) {
  return (
    <div className="empty" role={loading ? 'status' : undefined}>
      {children}
    </div>
  )
}

export function Problem({ error }) {
  return (
    <Banner kind="err" role="alert">
      {error.message}
    </Banner>
  )
}
