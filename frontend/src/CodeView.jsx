import { useEffect, useImperativeHandle, useMemo, useRef, useState } from 'react'
import { getJson } from './api.js'
import { classes, fileParts, isMasked, lineSet, plural, range, ruleParts, toolName } from './format.js'
import { codeLanguage, highlightLines, languageName, languageOf } from './highlight.js'
import { reopenSection } from './open.js'
import { CopyButton, Dot, Section, ToolButton } from './ui.jsx'
import './code.css'

// The source around a finding. One line can carry several marks at once: the
// amber band of the flagged lines, a blue seam on lines the model cited, a
// rose band on lines that read like an instruction to the model, and in the
// gutter one lane for each other finding that covers the line.

const STEP = 20
// The code endpoint answers with at most this many lines.
const MAX_LINES = 200
const CONTEXT = 3
// Lanes the gutter has room for, at a 6px pitch.
const LANES = 5
// The padding of the tooltip. Its line height is --lh-small, read when it opens.
const TIP_PAD = 8

function codePath(scanId, file, start, end) {
  return `/scans/${scanId}/code?file=${encodeURIComponent(file)}&start=${start}&end=${end}`
}

function entryKey(entry) {
  return `${entry.file}:${entry.start}-${entry.end}`
}

// The indent of a line in columns, for the hanging indent of wrapped lines.
function indentOf(text) {
  return text.match(/^[ \t]*/)[0].replace(/\t/g, '    ').length
}

// A masked line has no text, so its bar starts at the indent of the nearest
// line that can be read.
function maskIndents(lines) {
  const readable = (text) => text.trim() !== '' && !isMasked(text)
  return lines.map((text, index) => {
    if (!isMasked(text)) return ''
    const near =
      lines.slice(0, index).reverse().find(readable) ?? lines.slice(index + 1).find(readable) ?? ''
    return near.match(/^\s*/)[0]
  })
}

// Each other finding gets the first lane where it overlaps nothing, the
// longest ranges first, so a long finding keeps one straight line.
function withLanes(others, first, last) {
  const lanes = []
  return others
    .filter((other) => other.end_line >= first && other.start_line <= last)
    .sort(
      (a, b) =>
        b.end_line - b.start_line - (a.end_line - a.start_line) || a.start_line - b.start_line,
    )
    .map((other) => {
      const free = (lane) =>
        lane.every((placed) => placed.end_line < other.start_line || placed.start_line > other.end_line)
      let lane = lanes.findIndex(free)
      if (lane < 0) lane = lanes.push([]) - 1
      lanes[lane].push(other)
      return { ...other, lane }
    })
}

function covers(finding, n) {
  return n >= finding.start_line && n <= finding.end_line
}

// The lanes of the findings in `here`. A lane starts and ends inside line n.
function Lanes({ here, n, hot }) {
  return (
    <span className="lanes">
      {here
        ?.filter((other) => other.lane < LANES)
        .map((other) => (
          <i
            key={other.id}
            className={classes(
              'lane',
              !other.inGroup && 'out',
              other.start_line === n && 's',
              other.end_line === n && 'e',
              hot?.has(other.id) && 'lit',
            )}
            style={{ left: 2 + other.lane * 6 }}
          />
        ))}
    </span>
  )
}

// The line number, the note of a rose line and the mask's label are drawn by
// the style sheet from data attributes, so a copied selection holds code only.
function Line({ n, text, tokens, indent, flag, cite, inj, lit, jump, here, hot }) {
  const count = here?.length ?? 0
  const starts = count > 0 && here.some((other) => other.start_line === n)
  const names = here?.map((other) => `${toolName(other.tool)} ${ruleParts(other.rule_id).id}`)
  const gutter = starts
    ? {
        tabIndex: 0,
        role: 'button',
        'aria-label': `Line ${n}, ${count} other ${plural(count, 'finding', 'findings')}: ${names.join(', ')}. Enter opens the narrowest finding.`,
      }
    : null
  return (
    <>
      <div
        className={classes(
          'ln',
          flag && 'flag',
          !inj && cite && 'cite',
          inj && 'inj',
          lit && 'hl',
          jump && 'jump',
        )}
        data-n={n}
      >
        <span className="gut" data-has={count > 0 ? '' : undefined} {...gutter}>
          <span className="bar" />
          <Lanes here={here} n={n} hot={hot} />
          <span className="num" data-n={n} />
          <span className="seam" />
        </span>
        {cite && !inj && <span className="vh cv-say">cited by the model</span>}
        <span className="tx" style={{ '--ind': indentOf(text) }}>
          {isMasked(text) ? (
            <>
              {indent}
              <span className="mask" role="img" aria-label="Masked line" />
              <span className="mask-l" data-t="masked by Sieve" />
            </>
          ) : inj || !tokens ? (
            text || ' '
          ) : tokens.length === 0 ? (
            ' '
          ) : (
            tokens.map(([kind, part], index) =>
              kind ? (
                <span key={index} className={`tk-${kind}`}>
                  {part}
                </span>
              ) : (
                part
              ),
            )
          )}
        </span>
      </div>
      {inj && (
        <div className={classes('ln', 'inj', 'note', lit && 'hl')}>
          <span className="gut">
            <span className="bar" />
            <Lanes here={here?.filter((other) => other.end_line > n)} hot={hot} />
            <span className="num" />
            <span className="seam" />
          </span>
          <span className="tx" data-t="Reads like an instruction to the model" />
        </div>
      )}
    </>
  )
}

// Lines with no lanes: the analyzer's snippet, and code loaded from outside
// the main window.
function Well({ label, start, lines, language, flagged, cited, injected }) {
  const tokens = useMemo(() => highlightLines(lines, language, isMasked), [lines, language])
  const indents = useMemo(() => maskIndents(lines), [lines])
  return (
    <div className="cv-scroll" tabIndex={0} role="region" aria-label={label}>
      <div className="cv-lines">
        {lines.map((text, index) => {
          const n = start + index
          return (
            <Line
              key={n}
              n={n}
              text={text}
              tokens={tokens[index]}
              indent={indents[index]}
              flag={flagged?.has(n)}
              cite={cited?.has(n)}
              inj={injected?.has(n)}
            />
          )
        })}
      </div>
    </div>
  )
}

function Legend({ flagged, inGroup, inFile, cited, injected, masked }) {
  return (
    <div className="cv-leg" id="cv-marks">
      {flagged && (
        <span>
          <i className="lg-flag" />
          flagged by this finding
        </span>
      )}
      {inGroup > 0 && (
        <span>
          <i className="lg-lane" />
          <span className="lg-long">
            {inGroup} other {plural(inGroup, 'finding', 'findings')} in this group
          </span>
          <span className="lg-short">
            {inGroup} {plural(inGroup, 'other', 'others')} in this group
          </span>
        </span>
      )}
      {inFile > 0 && (
        <span>
          <i className="lg-lane out" />
          <span className="lg-long">
            {inFile} other {plural(inFile, 'finding', 'findings')} in this file
          </span>
          <span className="lg-short">
            {inFile} {plural(inFile, 'other', 'others')} in this file
          </span>
        </span>
      )}
      {cited && (
        <span>
          <i className="lg-cite" />
          cited by the model
        </span>
      )}
      {injected && (
        <span>
          <i className="lg-rose" />
          reads like an instruction
        </span>
      )}
      {masked && (
        <span>
          <i className="lg-mask" />
          masked secret
        </span>
      )}
    </div>
  )
}

function Tip({ tip }) {
  return (
    <div className="tip cv-tip" style={{ top: tip.top }} role="tooltip">
      {tip.here.map((other) => (
        <div key={other.id}>
          <b>{toolName(other.tool)}</b>
          <span className="mono">{ruleParts(other.rule_id).id}</span>
          <span className="mono">{range(other.start_line, other.end_line)}</span>
          <span>{other.state}</span>
        </div>
      ))}
      <div className="cv-tip-h">{tip.byKey ? 'Enter' : 'Click'} opens the narrowest finding</div>
    </div>
  )
}

// Cited lines and lines that read like an instruction can be outside the code
// shown, or in another file: triage reads the whole enclosing function and the
// data-flow steps. They are listed under the code so each one stays checkable.
function outsideEntries(verdict, file, shown) {
  const entry = (kind) => (raw) => {
    const start = raw.start_line ?? raw.line
    return { kind, file: raw.file ?? file, start, end: raw.end_line ?? start }
  }
  const seen = new Set()
  return [
    ...(verdict?.injection_lines ?? []).map(entry('inj')),
    ...(verdict?.cited_lines ?? []).map(entry('cite')),
  ].filter((item) => {
    // The model can cite the same lines twice.
    const key = `${item.kind}:${entryKey(item)}`
    if (seen.has(key) || shown(item)) return false
    seen.add(key)
    return true
  })
}

const WHY = {
  inj: 'reads like an instruction to the model',
  cite: 'cited by the model',
  link: 'opened from a link',
}

function Outside({ entries, wells, onShow }) {
  if (entries.length === 0) return null
  const place = (entry) => `${entry.file}:${range(entry.start, entry.end)}`
  // What the reviewer has to see, or has asked for, is never folded away.
  const forced =
    entries.some((entry) => entry.kind === 'inj') ||
    Object.values(wells).some((well) => well.code || well.error)
  return (
    <Section
      id="outside"
      label="Outside the code shown"
      count={entries.length}
      summary={<span className="mono">{place(entries[0])}</span>}
      forced={forced}
      className="cv-out"
    >
      {entries.map((entry) => {
        const key = entryKey(entry)
        const well = wells[key]
        const lines = lineSet([{ start_line: entry.start, end_line: entry.end }])
        return (
          <div key={`${entry.kind}:${key}`} className={classes('cv-out-row', entry.kind)} data-out={key}>
            <div className="cv-out-line">
              <span className="mono">{place(entry)}</span>
              <span className="cv-out-why">{WHY[entry.kind]}</span>
              <ToolButton
                aria-expanded={Boolean(well?.code)}
                aria-label={`${well?.code ? 'Hide' : 'Show'} ${place(entry)}`}
                onClick={() => onShow(entry)}
              >
                {well?.code ? 'Hide' : 'Show'}
              </ToolButton>
            </div>
            {well?.error && (
              <div className="cv-out-err" role="alert">
                {well.error}
              </div>
            )}
            {well?.code && (
              <Well
                label={`Source, ${entry.file}, lines ${range(well.code.start_line, well.code.end_line)}`}
                start={well.code.start_line}
                lines={well.code.lines}
                language={languageOf(entry.file)}
                cited={entry.kind === 'inj' ? null : lines}
                injected={entry.kind === 'inj' ? lines : null}
              />
            )}
          </div>
        )
      })}
    </Section>
  )
}

export default function CodeView({
  ref,
  finding,
  others = [],
  wrap,
  onWrap,
  marks,
  onMarks,
  onOpen,
  secret = false,
}) {
  const { code, location, verdict } = finding
  const file = location.file
  const root = useRef(null)
  const loading = useRef(false)
  const [more, setMore] = useState({ above: [], below: [], noAbove: false, noBelow: false })
  const [problem, setProblem] = useState(null)
  const [tip, setTip] = useState(null)
  const [flash, setFlash] = useState(null)
  const [wells, setWells] = useState({})

  const lines = useMemo(
    () => (code ? [...more.above, ...code.lines, ...more.below] : []),
    [code, more.above, more.below],
  )
  const first = code ? code.start_line - more.above.length : 0
  const last = first + lines.length - 1
  const language = codeLanguage(finding.language, file)
  const tokens = useMemo(() => highlightLines(lines, language, isMasked), [lines, language])
  const indents = useMemo(() => maskIndents(lines), [lines])
  const laned = useMemo(() => withLanes(others, first, last), [others, first, last])

  const flagged = lineSet([location], file)
  const cited = lineSet(verdict?.cited_lines, file)
  const injected = lineSet(verdict?.injection_lines, file)
  const inView = (set) => [...set].some((n) => n >= first && n <= last)
  const hot = tip ? new Set(tip.here.map((other) => other.id)) : null

  const snippet = !code && location.snippet ? location.snippet.replace(/\n$/, '').split('\n') : null
  const shown = (entry) =>
    Boolean(code) && entry.file === file && entry.start >= first && entry.end <= last
  const listed = outsideEntries(verdict, file, shown)
  const listedKeys = new Set(listed.map(entryKey))
  const entries = [
    ...listed,
    ...Object.entries(wells)
      .filter(([key, well]) => !listedKeys.has(key) && well.entry && !shown(well.entry))
      .map(([, well]) => well.entry),
  ]

  useEffect(() => {
    if (!flash) return undefined
    root.current
      ?.querySelector(`.cv-main > [data-n="${flash.line}"]`)
      ?.scrollIntoView({ block: 'center' })
    const timer = window.setTimeout(() => setFlash(null), 800)
    return () => window.clearTimeout(timer)
  }, [flash])

  // The pressed button goes away with the last lines it could load, so the
  // focus moves to the source.
  function focusSource(button) {
    if (document.activeElement === button) root.current?.querySelector('.cv-scroll')?.focus()
  }

  async function extend(side, button) {
    if (loading.current) return
    loading.current = true
    const from = side === 'above' ? Math.max(1, first - STEP) : last + 1
    const to = side === 'above' ? first - 1 : last + STEP
    try {
      const got = await getJson(codePath(finding.scan_id, file, from, to))
      setProblem(null)
      setMore((now) =>
        side === 'above'
          ? { ...now, above: [...got.lines, ...now.above] }
          : { ...now, below: [...now.below, ...got.lines], noBelow: got.end_line < to },
      )
      if (side === 'above' ? from === 1 : got.end_line < to) focusSource(button)
    } catch (error) {
      // 404: the checkout can't serve the file. 422: the range is past the
      // end of the file, so there is nothing below.
      const ended = error.status === 404 || (error.status === 422 && side === 'below')
      if (error.status === 404) setMore((now) => ({ ...now, noAbove: true, noBelow: true }))
      else if (ended) setMore((now) => ({ ...now, noBelow: true }))
      else setProblem(error.message)
      if (ended) focusSource(button)
    } finally {
      loading.current = false
    }
  }

  // Brings lines start to end of this file into the window, when they are
  // near enough to load in one call, and marks the first of them.
  async function reveal(start, end) {
    if (!code) return false
    if (start >= first && end <= last) {
      setFlash({ line: start })
      return true
    }
    const above = start < first
    const from = above ? Math.max(1, start - CONTEXT) : last + 1
    const to = above ? first - 1 : end + CONTEXT
    if (loading.current || to - from + 1 > MAX_LINES) return false
    if (above ? more.noAbove : more.noBelow) return false
    loading.current = true
    try {
      const got = await getJson(codePath(finding.scan_id, file, from, to))
      if (!above && got.end_line < start) return false
      setMore((now) =>
        above
          ? { ...now, above: [...got.lines, ...now.above] }
          : { ...now, below: [...now.below, ...got.lines], noBelow: got.end_line < to },
      )
      setFlash({ line: start })
      return true
    } catch {
      return false
    } finally {
      loading.current = false
    }
  }

  async function openWell(entry) {
    const key = entryKey(entry)
    let well
    try {
      const from = Math.max(1, entry.start - CONTEXT)
      const got = await getJson(codePath(finding.scan_id, entry.file, from, entry.end + CONTEXT))
      well = { entry, code: got }
    } catch (error) {
      well = { entry, error: error.message }
    }
    setWells((now) => ({ ...now, [key]: well }))
    // An open well keeps the list open. This opens it again if it was folded
    // away by hand: its rows exist only while it is open.
    reopenSection('outside')
    window.requestAnimationFrame(() => scrollToWell(key))
  }

  function scrollToWell(key) {
    const row = [...(root.current?.querySelectorAll('[data-out]') ?? [])].find(
      (element) => element.dataset.out === key,
    )
    row?.scrollIntoView({ block: 'nearest' })
  }

  async function show(entry) {
    if (entry.file === file && (await reveal(entry.start, entry.end))) {
      // The row and its button go away with the lines now in the window.
      window.requestAnimationFrame(() => {
        if (document.activeElement === document.body) {
          root.current?.querySelector('.cv-scroll')?.focus({ preventScroll: true })
        }
      })
      return
    }
    await openWell(entry)
  }

  // The Show and Hide button of a row under the code.
  function toggle(entry) {
    const key = entryKey(entry)
    if (wells[key]?.code) setWells((now) => ({ ...now, [key]: { entry: now[key].entry } }))
    else show(entry)
  }

  // A link to lines never hides them: when they are open it scrolls to them.
  useImperativeHandle(ref, () => ({
    jump: (start, end = start, path = file) => {
      const entry = { kind: 'link', file: path, start, end }
      if (wells[entryKey(entry)]?.code) {
        reopenSection('outside')
        window.requestAnimationFrame(() => scrollToWell(entryKey(entry)))
      } else show(entry)
    },
  }))

  function point(gutter, byKey) {
    const line = gutter.parentElement
    const n = Number(line.dataset.n)
    if (tip?.n === n && tip.byKey === byKey) return
    const here = laned.filter((other) => covers(other, n))
    if (here.length === 0) return
    // Above the line, or below it when that would cover a flagged line or
    // leave the source area.
    const lineHeight = parseFloat(
      window.getComputedStyle(root.current).getPropertyValue('--lh-small'),
    )
    const height = TIP_PAD + (lineHeight || 20) * (here.length + 1)
    const box = root.current.getBoundingClientRect()
    const row = line.getBoundingClientRect()
    const roof = line.closest('.cv-scroll').getBoundingClientRect().top
    const bands = root.current.querySelectorAll('.cv-main > .ln.flag')
    const bandTop = bands.length ? bands[0].getBoundingClientRect().top : 0
    const bandEnd = bands.length ? bands[bands.length - 1].getBoundingClientRect().bottom : 0
    const hits = (top) => bands.length > 0 && top < bandEnd && top + height > bandTop
    const up = row.top - height
    const down = row.bottom
    const top = up >= roof && !hits(up) ? up : !hits(down) ? down : up >= roof ? up : down
    setTip({ n, here, top: top - box.top, byKey })
  }

  function gutterOf(event) {
    return event.target instanceof Element ? event.target.closest('.gut[data-has]') : null
  }

  function openNarrowest(gutter) {
    const n = Number(gutter.parentElement.dataset.n)
    const here = laned
      .filter((other) => covers(other, n))
      .sort((a, b) => a.end_line - a.start_line - (b.end_line - b.start_line))
    if (here[0]) onOpen?.(here[0].id)
  }

  const gutterEvents = {
    onMouseOver: (event) => {
      const gutter = gutterOf(event)
      if (gutter) point(gutter, false)
      else if (!event.target.closest?.('.gut')) setTip(null)
    },
    onMouseLeave: () => setTip(null),
    onFocus: (event) => {
      const gutter = gutterOf(event)
      if (gutter) point(gutter, gutter.matches(':focus-visible'))
      else setTip(null)
    },
    onBlur: () => setTip(null),
    onClick: (event) => {
      const gutter = gutterOf(event)
      if (gutter) openNarrowest(gutter)
    },
    onKeyDown: (event) => {
      if (event.key === 'Escape' && tip) {
        setTip(null)
        event.stopPropagation()
        return
      }
      if (event.key !== 'Enter' && event.key !== ' ') return
      if (!(event.target instanceof Element) || !event.target.matches('.gut[data-has]')) return
      event.preventDefault()
      openNarrowest(event.target)
    },
  }

  const { dir, name } = fileParts(file)
  const flaggedRange = range(location.start_line, location.end_line)
  const above = code && !more.noAbove ? Math.min(STEP, first - 1) : 0
  const lanedInView = (inGroup) => laned.filter((other) => Boolean(other.inGroup) === inGroup).length

  return (
    <section className="panel" aria-label="Code">
      <div className={classes('cv', wrap && 'wrap')} ref={root}>
        <div className="cv-hd">
          <span className="cv-path">
            <bdi>
              {dir}
              <b>{name}</b>
              <em>:{flaggedRange}</em>
            </bdi>
          </span>
          <span className="cv-meta">
            {code && `lines ${range(first, last)}`}
            {code && languageName(language) && <Dot />}
            {languageName(language)}
          </span>
          <span className="cv-btns">
            <CopyButton text={`${file}:${flaggedRange}`}>Copy path</CopyButton>
            {code && (
              <CopyButton
                text={() =>
                  lines
                    .slice(Math.max(0, location.start_line - first), location.end_line - first + 1)
                    .join('\n')
                }
              >
                Copy lines
              </CopyButton>
            )}
            <ToolButton pressed={Boolean(wrap)} keycap="w" onClick={onWrap}>
              Wrap
            </ToolButton>
            {code && (
              <ToolButton
                keycap="m"
                aria-expanded={Boolean(marks)}
                aria-controls={marks ? 'cv-marks' : undefined}
                onClick={onMarks}
              >
                Marks
              </ToolButton>
            )}
          </span>
        </div>

        {code ? (
          <>
            {marks && (
              <Legend
                flagged={inView(flagged)}
                inGroup={lanedInView(true)}
                inFile={lanedInView(false)}
                cited={inView(cited)}
                injected={inView(injected)}
                masked={lines.some(isMasked)}
              />
            )}
            {problem && (
              <div className="cv-err" role="alert">
                {problem}
              </div>
            )}
            {above > 0 && (
              <button
                type="button"
                className="cv-more"
                onClick={(event) => extend('above', event.currentTarget)}
              >
                Show {above} {plural(above, 'line', 'lines')} above
              </button>
            )}
            <div className="cv-scroll" tabIndex={0} role="region" aria-label={`Source, ${file}`}>
              <div className="cv-lines cv-main" {...gutterEvents}>
                {lines.map((text, index) => {
                  const n = first + index
                  const here = laned.filter((other) => covers(other, n))
                  return (
                    <Line
                      key={n}
                      n={n}
                      text={text}
                      tokens={tokens[index]}
                      indent={indents[index]}
                      flag={flagged.has(n)}
                      cite={cited.has(n)}
                      inj={injected.has(n)}
                      lit={tip?.here.some((other) => covers(other, n))}
                      jump={flash?.line === n}
                      here={here}
                      hot={hot}
                    />
                  )
                })}
              </div>
            </div>
            {!more.noBelow && (
              <button
                type="button"
                className="cv-more"
                onClick={(event) => extend('below', event.currentTarget)}
              >
                Show {STEP} lines below
              </button>
            )}
            {tip && <Tip tip={tip} />}
          </>
        ) : (
          <>
            <p className="cv-none">
              The code can&apos;t be shown: the scan&apos;s checkout isn&apos;t in the data folder.
            </p>
            {snippet && secret && (
              <p className="cv-none">
                The analyzer&apos;s snippet is not shown: it can quote a masked line.
              </p>
            )}
            {snippet && !secret && (
              <>
                <div className="cv-leg">
                  <span>Snippet from the analyzer</span>
                </div>
                <Well
                  label={`Snippet from the analyzer, ${file}`}
                  start={location.start_line}
                  lines={snippet}
                  language={language}
                  flagged={flagged}
                />
              </>
            )}
          </>
        )}

        <Outside entries={entries} wells={wells} onShow={toggle} />
      </div>
    </section>
  )
}
