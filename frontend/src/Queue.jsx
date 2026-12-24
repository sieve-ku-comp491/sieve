import { useEffect, useRef, useState, useSyncExternalStore } from 'react'
import { useApi } from './api.js'
import {
  LEVELS,
  QUEUE_CURSOR_KEY,
  QUEUE_IDS_KEY,
  QUEUE_KEY,
  SECRET_RULES,
  STATES,
  UNDECIDED,
  VERDICTS,
  VERDICT_KEY,
  classes,
  decidedCount,
  fileParts,
  levelLabel,
  money,
  plural,
  range,
  repoName,
  ruleParts,
  tailDir,
  toolName,
  verdictLabel,
  verdictName,
  when,
} from './format.js'
import { useKeys } from './keys.js'
import { openSection } from './open.js'
import {
  Dot,
  Empty,
  Icon,
  KeyList,
  Keycap,
  Meter,
  PocMark,
  Problem,
  Section,
  Severity,
  StateMark,
  ToolButton,
  ToolMark,
  VerdictMark,
} from './ui.jsx'
import './queue.css'

// The review queue: the scan and the filters in a rail, and one row per
// triage item, highest severity first. The rail shows the scan, what went
// wrong in it and the states. The rest opens on request.

const PAGE_SIZE = 50
const REFRESH_MS = 5000
const FILTERS = ['status', 'tool', 'severity', 'verdict']
const NO_FILTERS = { status: [], tool: [], severity: [], verdict: [], q: '' }
// Characters of mono the File column holds. queue.css sets --q-file from
// the same two numbers: 38 from 1680px, 34 under it.
const FILE_ROOM = { roomy: 38, tight: 34 }
const KEYS = [
  [['j', 'k'], 'move'],
  ['Enter', 'open'],
  ['x', 'open group'],
  ['/', 'search'],
  ['?', 'keys'],
]

// A media query as a store for useSyncExternalStore.
function media(query) {
  return {
    watch(callback) {
      const list = window.matchMedia(query)
      list.addEventListener('change', callback)
      return () => list.removeEventListener('change', callback)
    },
    matches: () => window.matchMedia(query).matches,
  }
}

const WIDE = media('(min-width: 1400px)')
const ROOMY = media('(min-width: 1680px)')

function store(key, value) {
  try {
    window.sessionStorage.setItem(key, value)
  } catch {
    // Without storage the finding page has no way back to this page of the queue.
  }
}

function savedCursor() {
  try {
    return window.sessionStorage.getItem(QUEUE_CURSOR_KEY)
  } catch {
    return null
  }
}

function visit(hash) {
  window.location.hash = hash
}

function capital(text) {
  return text ? text[0].toUpperCase() + text.slice(1) : ''
}

function words(status) {
  return status.replaceAll('_', ' ')
}

function focusCurrentRow() {
  const row = document.querySelector('.q-row[tabindex="0"]')
  if (row) row.focus()
  else document.activeElement?.blur()
}

export default function Queue({ scans, scan, scanId, query }) {
  const searchInput = useRef(null)
  const filters = Object.fromEntries(FILTERS.map((name) => [name, query.getAll(name)]))
  const search = query.get('q') ?? ''
  const page = Math.max(0, Number(query.get('page') ?? 0) || 0)

  const params = new URLSearchParams()
  for (const name of FILTERS) for (const value of filters[name]) params.append(name, value)
  if (search) params.set('q', search)
  // With the same filters the API gives one file with every finding, not a page of them.
  const file = `/api/scans/${scanId}/findings.md?${params}`
  params.set('limit', PAGE_SIZE)
  params.set('offset', page * PAGE_SIZE)
  const findings = useApi(scanId ? `/scans/${scanId}/findings?${params}` : null)

  // The page last loaded stays on screen, dimmed, while the next one loads.
  const [kept, setKept] = useState({ scanId: null, page: null })
  if (findings.data && kept.page !== findings.data) setKept({ scanId, page: findings.data })
  const shown =
    findings.data ?? (findings.loading && kept.scanId === scanId ? kept.page : null)

  // While the scan or its triage run is still going, the counts, the run's cost and the
  // verdicts change, so the scan and the page are read again every few seconds.
  const live = isLive(scan.data)
  const reloadScan = scan.reload
  const reloadFindings = findings.reload
  useEffect(() => {
    if (!live) return undefined
    const timer = window.setInterval(() => {
      reloadScan()
      reloadFindings()
    }, REFRESH_MS)
    return () => window.clearInterval(timer)
  }, [live, reloadScan, reloadFindings])

  useEffect(() => {
    store(QUEUE_KEY, window.location.hash || '#/')
  })

  const loaded = findings.data
  useEffect(() => {
    if (loaded) store(QUEUE_IDS_KEY, JSON.stringify(loaded.items.map((item) => item.id)))
  }, [loaded])

  useKeys({ '/': () => searchInput.current?.focus() })

  function go(changes, scan = scanId) {
    const next = new URLSearchParams()
    const merged = { ...filters, q: search, ...changes }
    for (const name of FILTERS) for (const value of merged[name] ?? []) next.append(name, value)
    if (merged.q) next.set('q', merged.q)
    if (merged.page) next.set('page', merged.page)
    const text = next.toString()
    visit(`#/scans/${scan}${text ? `?${text}` : ''}`)
  }

  const change = (changes) => go({ ...changes, page: 0 })
  // A filter's section is open while a value is pressed. Saving it as open
  // first keeps it open, and the button in place, when the last one is unpressed.
  const toggle = (name, value) => {
    if (FILTER_SECTION[name]) openSection(FILTER_SECTION[name])
    change({
      [name]: filters[name].includes(value)
        ? filters[name].filter((chosen) => chosen !== value)
        : [...filters[name], value],
    })
  }

  if (scans.error) {
    return (
      <div className="q-one">
        <Problem error={scans.error} />
      </div>
    )
  }
  if (scans.data && scans.data.length === 0) {
    return (
      <div className="q-one">
        <Empty>
          No scans yet. <a href="#/scan">Start one</a> with the link of a repository on GitHub.
        </Empty>
      </div>
    )
  }

  const tools = [...new Set([...(scan.data?.runs ?? []).map((run) => run.plugin), ...filters.tool])]

  return (
    <div className="q">
      <h1 className="vh">Review queue</h1>
      <aside className="q-rail" aria-label="Scan and filters">
        <ScanBlock
          scan={scan.data}
          error={scan.error}
          scans={scans.data}
          current={scanId}
          onPick={(id) => go({ page: 0 }, id)}
        />
        {!scan.error && (
          <StateBlock
            scan={scan.data}
            active={filters.status}
            onAll={() => change({ status: [] })}
            onToggle={(state) => toggle('status', state)}
          />
        )}
        <div className="sections q-filters">
          {tools.length > 0 && (
            <FilterSection id="q-tool" label="Tool" pressed={filters.tool.length}>
              {tools.map((tool) => (
                <RailRow
                  key={tool}
                  pressed={filters.tool.includes(tool)}
                  onClick={() => toggle('tool', tool)}
                  label={<ToolMark tool={tool} />}
                />
              ))}
            </FilterSection>
          )}
          <FilterSection id="q-sev" label="Severity" pressed={filters.severity.length}>
            {LEVELS.map((level) => (
              <RailRow
                key={level}
                pressed={filters.severity.includes(level)}
                onClick={() => toggle('severity', level)}
                mark={<Meter level={level} />}
                label={levelLabel(level)}
              />
            ))}
          </FilterSection>
          <FilterSection id="q-verdict" label="Verdict" pressed={filters.verdict.length}>
            {VERDICTS.map((verdict) => (
              <RailRow
                key={verdict}
                pressed={filters.verdict.includes(verdict)}
                onClick={() => toggle('verdict', verdict)}
                mark={<i className={`sq ${VERDICT_KEY[verdict]}`} />}
                label={verdictName(verdict)}
              />
            ))}
          </FilterSection>
        </div>
      </aside>

      <div className="q-main">
        <SearchBar
          filters={filters}
          search={search}
          inputRef={searchInput}
          onChange={change}
        />
        {findings.error && (
          <div className="q-one">
            <Problem error={findings.error} />
          </div>
        )}
        {findings.error && !shown ? null : !shown ? (
          <Empty loading>{scans.loading || findings.loading ? 'Loading findings' : ''}</Empty>
        ) : shown.items.length === 0 ? (
          <Empty>No finding matches these filters.</Empty>
        ) : (
          <FindingTable page={shown} stale={findings.loading} />
        )}
        {shown && (
          <Foot page={shown} file={file} onPage={(next) => go({ page: next })} />
        )}
      </div>
    </div>
  )
}

// The rail's select holds a date and no more, and the scan's commit and
// name are printed above it. Under 1400 the select has room for all of it.
function scanLabel(item, wide, severalRepos) {
  const count = `${item.finding_count} ${plural(item.finding_count, 'finding', 'findings')}`
  const repo = repoName(item.repo_url)
  const parts = wide
    ? [when(item.created_at), severalRepos && repo]
    : [(item.commit_sha ?? item.requested_ref ?? '').slice(0, 7), when(item.created_at), repo, count]
  return parts.filter(Boolean).join(' · ')
}

// The scan: its name, what went other than planned and how far the review
// is. The runs and the triage budget are reference, so they open on request.
function ScanBlock({ scan, error, scans, current, onPick }) {
  const wide = useSyncExternalStore(WIDE.watch, WIDE.matches)
  const severalRepos = new Set((scans ?? []).map((item) => item.repo_url)).size > 1
  const commit = scan ? (scan.commit_sha ?? scan.requested_ref ?? '').slice(0, 7) : ''
  const odd = scan ? exceptions(scan) : []
  const { decided, total } = decidedCount(scan?.state_counts)
  return (
    <div className="q-scan">
      <div className="q-blk q-scan-top">
        <h2 className="vh">Scan</h2>
        {scan && (
          <>
            <p className="q-scan-t">{repoName(scan.repo_url)}</p>
            <p className="q-scan-m">
              {commit && <span className="mono">{commit}</span>}
              <span>{when(scan.created_at)}</span>
            </p>
          </>
        )}
        {scans && scans.length > 1 && (
          <label className="q-pick">
            <span className="vh">Scan to review</span>
            <select
              className="select"
              value={current ?? ''}
              onChange={(event) => onPick(event.target.value)}
            >
              {scans.map((item) => (
                <option key={item.id} value={item.id}>
                  {scanLabel(item, wide, severalRepos)}
                </option>
              ))}
            </select>
          </label>
        )}
        {error && <Problem error={error} />}
        {odd.length > 0 && (
          <ul className="q-exc">
            {odd.map((line) => (
              <li key={line.key} className={line.failed ? 'q-bad' : undefined}>
                {line.text}
              </li>
            ))}
          </ul>
        )}
        {scan && (
          <p className="q-dec">
            <span>Decided</span>
            <span className="q-ct">
              {decided} of {total}
            </span>
          </p>
        )}
      </div>
      {scan && (scan.runs.length > 0 || scan.triage_run) && (
        <Section id="q-scan" label="Scan details">
          <ScanWork scan={scan} />
        </Section>
      )}
    </div>
  )
}

// What went other than planned in a scan, one line each.
function exceptions(scan) {
  const lines = []
  const add = (key, subject, status) =>
    lines.push({ key, text: `${subject} ${words(status)}`, failed: status === 'failed' })
  if (scan.status !== 'completed') add('scan', 'Scan', scan.status)
  for (const run of scan.runs) {
    if (run.status !== 'succeeded') add(run.id, toolName(run.plugin), run.status)
  }
  const triage = scan.triage_run
  if (!triage) {
    lines.push({
      key: 'triage',
      text: ['queued', 'running'].includes(scan.status)
        ? 'Triage starts when the scan ends.'
        : "Triage hasn't run yet, so verdicts and severities are empty.",
    })
  } else if (triage.error) {
    lines.push({ key: 'triage', text: `Triage stopped: ${triage.error}`, failed: true })
  } else if (triage.status === 'stopped_at_budget') {
    lines.push({
      key: 'triage',
      text: "Triage ran out of budget: the findings it didn't reach stay untriaged.",
    })
  } else if (triage.status !== 'finished') {
    add('triage', 'Triage', triage.status)
  }
  if (isLive(scan)) lines.push({ key: 'live', text: 'Updates every few seconds.' })
  return lines
}

function isLive(scan) {
  if (!scan) return false
  return ['queued', 'running'].includes(scan.status) || scan.triage_run?.status === 'running'
}

// The analyzer runs, and the triage run with its models and its cost against
// its budget and per finding (requirement N1).
function ScanWork({ scan }) {
  const triage = scan.triage_run
  const findings = decidedCount(scan.state_counts).total
  const models = triage ? [triage.model, triage.second_model].filter(Boolean).join(', then ') : ''
  const used =
    triage && triage.budget_usd > 0
      ? Math.min(100, Math.max(0, (triage.cost_usd / triage.budget_usd) * 100))
      : 0
  return (
    <div className="q-det">
      {scan.runs.length > 0 && (
        <ul className="q-runs">
          {scan.runs.map((run) => (
            <li key={run.id} className="q-kv">
              <span>
                {toolName(run.plugin)} {run.tool_version}
              </span>
              <span className="q-v">
                {run.files_scanned != null &&
                  `${run.files_scanned} ${plural(run.files_scanned, 'file', 'files')}`}
                {run.files_scanned != null && run.status !== 'succeeded' && ', '}
                {run.status !== 'succeeded' && (
                  <span className={run.status === 'failed' ? 'q-bad' : 't1'}>
                    {words(run.status)}
                  </span>
                )}
              </span>
            </li>
          ))}
        </ul>
      )}
      {triage && (
        <div className="q-triage">
          <p className="q-kv">
            <span>Triage</span>
            <span className={classes('q-v', triage.status === 'failed' && 'q-bad')}>
              {words(triage.status)}
            </span>
          </p>
          {models && (
            <p className="q-kv">
              <span>Models</span>
              <span className="q-v">{models}</span>
            </p>
          )}
          <p className="q-kv">
            <span>Spent</span>
            <span className="q-v">
              {money(triage.cost_usd)} of {money(triage.budget_usd)}
            </span>
          </p>
          {findings > 0 && triage.status !== 'running' && (
            <p className="q-kv">
              <span>Per finding</span>
              <span className="q-v">{money(triage.cost_usd / findings)}</span>
            </p>
          )}
          <div
            className="q-bar"
            role="img"
            aria-label={`${Math.round(used)} percent of the triage budget used`}
          >
            <i style={{ width: `${used}%` }} />
          </div>
        </div>
      )}
    </div>
  )
}

function StateBlock({ scan, active, onAll, onToggle }) {
  const counts = scan?.state_counts
  const total = counts ? decidedCount(counts).total : null
  return (
    <div className="q-blk q-state">
      <h2 className="q-h">State</h2>
      <RailRow pressed={active.length === 0} onClick={onAll} label="All" count={total} />
      {STATES.map((state) => (
        <RailRow
          key={state}
          pressed={active.includes(state)}
          onClick={() => onToggle(state)}
          label={capital(state)}
          count={counts?.[state]}
        />
      ))}
      {scan?.hidden_count > 0 && (
        <div className="q-rr q-rr-note">
          <span>Hidden: an earlier review applies</span>
          <span className="q-ct">{scan.hidden_count}</span>
        </div>
      )}
    </div>
  )
}

// The section of each filter that has one.
const FILTER_SECTION = { tool: 'q-tool', severity: 'q-sev', verdict: 'q-verdict' }

// A filter that stays closed until it is asked for, and open while one of
// its values is pressed.
function FilterSection({ id, label, pressed, children }) {
  return (
    <Section id={id} label={label} count={pressed > 0 ? pressed : undefined} forced={pressed > 0}>
      <div className="q-opts">{children}</div>
    </Section>
  )
}

// A row with a count of 0 is quiet until it is pressed.
function RailRow({ pressed, onClick, mark, label, count }) {
  return (
    <button
      type="button"
      className={classes('q-rr', count === 0 && !pressed && 'q-zero')}
      aria-pressed={pressed}
      onClick={onClick}
    >
      {mark}
      <span>{label}</span>
      {count != null && <span className="q-ct">{count}</span>}
    </button>
  )
}

function show(name, value) {
  if (name === 'tool') return toolName(value)
  if (name === 'severity') return levelLabel(value)
  if (name === 'verdict') return verdictLabel(value)
  return value
}

function SearchBar({ filters, search, inputRef, onChange }) {
  const [text, setText] = useState(search)
  // The field follows the address: a removed chip or Back changes the search.
  const [applied, setApplied] = useState(search)
  if (applied !== search) {
    setApplied(search)
    setText(search)
  }
  // A pressed chip or Clear filters goes away, so a keyboard's focus moves to
  // the search field.
  function keepFocus(event) {
    if (event.currentTarget.matches(':focus-visible')) inputRef.current?.focus()
  }

  const chips = [
    ...FILTERS.filter((name) => filters[name].length > 0).map((name) => ({
      name,
      text: `${capital(name)}: ${filters[name].map((value) => show(name, value)).join(', ')}`,
      clear: { [name]: [] },
    })),
    ...(search ? [{ name: 'q', text: `File or rule: ${search}`, clear: { q: '' } }] : []),
  ]

  return (
    <div className="q-search">
      <form
        className="q-find"
        role="search"
        onSubmit={(event) => {
          event.preventDefault()
          onChange({ q: text.trim() })
        }}
      >
        <label>
          <Icon name="search" />
          <input
            ref={inputRef}
            aria-label="Search by path or rule"
            value={text}
            onChange={(event) => setText(event.target.value)}
            onKeyDown={(event) => event.key === 'Escape' && focusCurrentRow()}
            placeholder="Path or rule, then Enter"
            maxLength={500}
            autoComplete="off"
            spellCheck={false}
          />
          <Keycap>/</Keycap>
        </label>
      </form>
      {chips.length > 0 && (
        <div className="q-chips">
          {chips.map((chip) => (
            <button
              type="button"
              key={chip.name}
              className="chip"
              aria-label={`Remove the filter ${chip.text}`}
              onClick={(event) => {
                keepFocus(event)
                onChange(chip.clear)
              }}
            >
              <span>{chip.text}</span>
              <Icon name="cross" size={12} />
            </button>
          ))}
          <ToolButton
            onClick={(event) => {
              keepFocus(event)
              onChange(NO_FILTERS)
            }}
          >
            Clear filters
          </ToolButton>
        </div>
      )}
    </div>
  )
}

// One row per triage item: a finding on its own, or the members of a
// duplicate group on this page under the first of them. Members on other
// pages are counted from group_size, which covers the whole group.
function triageItems(items) {
  const rows = []
  const groups = new Map()
  for (const item of items) {
    if (item.group_id && groups.has(item.group_id)) {
      groups.get(item.group_id).members.push(item)
    } else {
      const row = { item, members: [item] }
      rows.push(row)
      if (item.group_id) groups.set(item.group_id, row)
    }
  }
  return rows
}

// The rows on screen, top to bottom: a band row where the severity level
// changes, each item, then its members when the group is open.
function visibleRows(items, open) {
  const rows = []
  let band = null
  for (const { item, members } of triageItems(items)) {
    const level = item.severity ?? 'untriaged'
    if (level !== band) {
      band = level
      rows.push({ key: `b-${level}-${item.id}`, band: level })
    }
    if (!item.group_id) {
      rows.push({ key: item.id, item })
      continue
    }
    const expanded = open.has(item.id)
    rows.push({ key: item.id, item, members, expanded })
    if (!expanded) continue
    for (const member of members) rows.push({ key: `m-${member.id}`, item: member, member: true })
    rows.push({ key: `n-${item.id}`, note: true, item, members })
  }
  return rows
}

function FindingTable({ page, stale }) {
  const [open, setOpen] = useState(() => new Set())
  const [cursor, setCursor] = useState(savedCursor)
  const table = useRef(null)
  const roomy = useSyncExternalStore(ROOMY.watch, ROOMY.matches)

  const rows = visibleRows(page.items, open)
  // The band and note rows are not stops: j, k, Enter and x pass them.
  const stops = rows.filter((row) => !row.note && !row.band)
  const cursorId = cursor?.replace(/^m-/, '')
  const found =
    stops.find((row) => row.key === cursor) ??
    stops.find((row) => row.members?.some((member) => member.id === cursorId))
  const current = found ?? stops[0]

  // Back from a finding, its row takes the focus, unless something else has it.
  const [restore] = useState(Boolean(found))
  useEffect(() => {
    if (restore && document.activeElement === document.body) {
      table.current?.querySelector('.q-on')?.focus()
    }
  }, [restore])

  function toggle(id) {
    setOpen((before) => {
      const next = new Set(before)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  function move(step) {
    const index = stops.indexOf(current) + step
    const next = stops[Math.max(0, Math.min(stops.length - 1, index))]
    setCursor(next.key)
    table.current?.querySelector(`[data-row="${next.key}"]`)?.focus()
  }

  function openFinding(row) {
    store(QUEUE_CURSOR_KEY, row.item.id)
    visit(`#/findings/${row.item.id}`)
  }

  useKeys({
    j: () => move(1),
    ArrowDown: () => move(1),
    k: () => move(-1),
    ArrowUp: () => move(-1),
    x: () => current.members && toggle(current.item.id),
    Enter: () => openFinding(current),
  })

  return (
    <div className="q-tbl tb" role="table" aria-label="Findings" ref={table}>
      <div className="q-row q-head tb-r tb-h" role="row">
        <span className="tb-cur" />
        <span role="columnheader">Severity</span>
        <span className="q-h-ver" role="columnheader">Verdict</span>
        <span role="columnheader">Tool</span>
        <span className="q-h-rule" role="columnheader">Finding</span>
        <span role="columnheader">File</span>
        <span className="q-h-cwe" role="columnheader">CWE</span>
        <span className="tb-h-st" role="columnheader">
          Status
        </span>
        <span className="tb-fill" />
      </div>
      <div className={stale ? 'q-rows q-stale' : 'q-rows'} role="rowgroup">
        {rows.map((row) =>
          row.band ? (
            <div className="q-row q-band tb-r tb-g" role="row" key={row.key}>
              <span role="cell">
                {row.band === 'untriaged' ? 'Not triaged' : levelLabel(row.band)}
              </span>
            </div>
          ) : row.note ? (
            <GroupNote key={row.key} item={row.item} members={row.members} />
          ) : (
            <FindingRow
              key={row.key}
              row={row}
              current={row === current}
              room={roomy ? FILE_ROOM.roomy : FILE_ROOM.tight}
              onFocus={() => setCursor(row.key)}
              onOpen={() => openFinding(row)}
              onToggle={() => toggle(row.item.id)}
            />
          ),
        )}
      </div>
    </div>
  )
}

// The queue has no code, so it can't tell whether a message quotes a masked
// line. The rules that report secrets get no message here.
function clause(item) {
  if (item.tool === 'gitleaks' || SECRET_RULES.test(item.rule_id)) return ''
  return capital((item.message ?? '').split(/[.:,]/)[0].trim())
}

function isDecided(row) {
  const counts = row.members && row.item.group_states
  if (counts) return !UNDECIDED.some((state) => (counts[state] ?? 0) > 0)
  return row.item.state === 'approved' || row.item.state === 'rejected'
}

// A click that opens the link in a new tab or window leaves this page alone.
function newTab(event) {
  if (event.ctrlKey || event.metaKey || event.shiftKey) event.stopPropagation()
}

function FindingRow({ row, current, room, onFocus, onOpen, onToggle }) {
  const { item, member, members, expanded } = row
  const { ns, id } = ruleParts(item.rule_id)
  const { dir, name } = fileParts(item.file)
  const tools = members ? [...new Set(members.map((one) => one.tool))] : [item.tool]
  const say = ns ? '' : clause(item)
  const place = member ? range(item.start_line, item.end_line) : `${name}:${item.start_line}`
  const shortDir = tailDir(dir, room - place.length - (item.injection_suspected ? 2 : 0))

  return (
    <div
      className={classes(
        'q-row',
        'q-item',
        'tb-r',
        'tb-open',
        member && 'q-mem',
        current && 'q-on tb-on',
        isDecided(row) && 'q-done',
      )}
      role="row"
      tabIndex={current ? 0 : -1}
      data-row={row.key}
      onClick={onOpen}
      onFocus={onFocus}
    >
      <span className="q-cur tb-cur" />
      <span className="q-sev" role="cell">
        {item.severity && !member ? (
          <Severity level={item.severity} score={item.score} />
        ) : (
          item.tool_severity && (
            <span className="q-tsev">
              <span>
                tool<span className="vh"> severity</span>
              </span>{' '}
              {item.tool_severity}
            </span>
          )
        )}
      </span>
      <span className="q-ver" role="cell">
        <VerdictMark verdict={item.verdict} />
      </span>
      <span className="q-tool" role="cell">
        <ToolMark tool={tools[0]} name={false} />
        {tools.length > 1 && (
          <>
            <span className="q-more" aria-hidden="true">
              +{tools.length - 1}
            </span>
            <span className="vh">, {tools.slice(1).map(toolName).join(', ')}</span>
          </>
        )}
      </span>
      <span className="q-rule" role="cell">
        <span className="q-slot">
          {members && (
            <GroupButton
              size={item.group_size ?? members.length}
              here={members.length}
              expanded={expanded}
              reachable={current}
              onToggle={onToggle}
            />
          )}
          {member && <i />}
        </span>
        <span className="q-what">
          {ns && <span className="vh">{ns}</span>}
          <a
            className={classes('q-id', 'tb-k', !ns && 'q-short')}
            href={`#/findings/${item.id}`}
            tabIndex={-1}
            onClick={newTab}
          >
            {id}
          </a>
          {say && <span className="q-say">{say}</span>}
        </span>
        {item.poc_status && (
          <span className="q-poc">
            <PocMark status={item.poc_status} short />
          </span>
        )}
      </span>
      <span className="q-file" role="cell">
        {member ? (
          <span className="q-dir">{name}:</span>
        ) : (
          <>
            <span className="q-dir" aria-hidden={shortDir === dir ? undefined : true}>
              {shortDir}
            </span>
            {shortDir !== dir && <span className="vh">{dir}</span>}
          </>
        )}
        <b>{place}</b>
        {item.injection_suspected && (
          <i className="q-inj">
            <span className="vh">reads like an instruction to the model</span>
          </i>
        )}
      </span>
      <span className="q-cwe" role="cell">
        {item.cwe.length > 1 ? (
          <>
            <span aria-hidden="true">
              {item.cwe[0]} +{item.cwe.length - 1}
            </span>
            <span className="vh">{item.cwe.join(', ')}</span>
          </>
        ) : (
          item.cwe[0]
        )}
      </span>
      <span className="q-st" role="cell">
        {members && item.group_states ? (
          <GroupStatus counts={item.group_states} />
        ) : (
          <StateMark state={item.state} />
        )}
      </span>
      <span className="tb-fill" />
    </div>
  )
}

// Opens and closes a duplicate group, and says how many findings it holds.
function GroupButton({ size, here, expanded, reachable, onToggle }) {
  const partly = size > here ? `, ${here} shown here` : ''
  return (
    <button
      type="button"
      className="q-gbtn"
      tabIndex={reachable ? 0 : -1}
      aria-expanded={expanded}
      aria-label={`Group of ${size}${partly}, ${expanded ? 'close' : 'open'}`}
      onClick={(event) => {
        event.stopPropagation()
        onToggle()
      }}
    >
      <Icon name={expanded ? 'down' : 'right'} size={12} />
      {size}
    </button>
  )
}

// The status of a group as a whole: undecided until every member has a
// decision, since its report can't be exported before that.
function GroupStatus({ counts }) {
  const count = (state) => counts[state] ?? 0
  const size = Object.values(counts).reduce((sum, n) => sum + n, 0)
  const decided = ['approved', 'rejected', 'reported'].filter((state) => count(state) > 0)
  const waiting = UNDECIDED.find((state) => count(state) > 0)
  const only = STATES.find((state) => count(state) === size)
  if (!waiting && only) return <StateMark state={only} />

  const done = decided.reduce((sum, state) => sum + count(state), 0)
  const short = `${done} of ${size} ${decided.length === 1 ? decided[0] : 'decided'}`
  const full =
    decided.length > 0
      ? decided.map((state) => `${count(state)} of ${size} ${state}`).join(', ')
      : short
  return (
    <StateMark
      state={waiting ?? 'mixed'}
      text={
        <>
          <span aria-hidden="true">{short}</span>
          <span className="vh">
            {full}
            {waiting ? ', the rest wait for a decision' : ''}
          </span>
        </>
      }
    />
  )
}

function GroupNote({ item, members }) {
  const size = item.group_size ?? members.length
  const elsewhere = Math.max(0, size - members.length)
  return (
    <div className="q-row q-note tb-r" role="row">
      <span role="cell">
        {elsewhere > 0
          ? `${elsewhere} more ${plural(elsewhere, 'member is', 'members are')} on other pages or outside the filters. Open the finding to see the whole group.`
          : `All ${size} members are on this page.`}
      </span>
    </div>
  )
}

function Foot({ page, file, onPage }) {
  const pages = Math.max(1, Math.ceil(page.total / PAGE_SIZE))
  const index = Math.floor(page.offset / PAGE_SIZE)
  const shown = page.items.length
  const injected = page.items.some((item) => item.injection_suspected)
  // An address past the last page shows nothing, and Previous leads to the last page.
  const before = shown === 0 && page.total > 0 ? pages - 1 : index - 1
  return (
    <div className="q-foot">
      <span className="q-sort">
        Sorted by severity
        <Dot />
        duplicates grouped
      </span>
      {injected && (
        <span className="q-legend">
          <i className="q-inj" />
          A comment reads like an instruction to the model
        </span>
      )}
      <span className="q-foot-r">
        <span className="mono">
          {shown > 0 ? `${page.offset + 1}-${page.offset + shown}` : '0'} of {page.total}
          <Dot />
          page {Math.min(index + 1, pages)} of {pages}
        </span>
        <span className="q-pager">
          <ToolButton disabled={index === 0} onClick={() => onPage(before)}>
            Previous
          </ToolButton>
          <ToolButton disabled={index + 1 >= pages} onClick={() => onPage(index + 1)}>
            Next
          </ToolButton>
        </span>
        {page.total > 0 && (
          <ToolButton
            href={file}
            download
            title="One Markdown file with every finding that matches the filters, and all that Sieve knows about each"
          >
            {page.total > 1 ? `Download all ${page.total}` : 'Download'}
          </ToolButton>
        )}
        <KeyList keys={KEYS} align="right" />
      </span>
    </div>
  )
}
