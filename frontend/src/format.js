// Labels and small helpers shared by the screens. The states are those of
// docs/finding-states.md, and the levels those of CVSS v4.0.

export const STATES = ['new', 'grouped', 'triaged', 'edited', 'approved', 'rejected', 'reported']
export const LEVELS = ['critical', 'high', 'medium', 'low', 'none']
export const VERDICTS = ['true_positive', 'false_positive', 'unsure']
// Where the queue keeps its address, so the finding detail can link back to it.
export const QUEUE_KEY = 'sieve.queue'
// The ids of the queue page last shown, in order, and the row the cursor was
// on, so the finding detail can step through that page.
export const QUEUE_IDS_KEY = 'sieve.queue.ids'
export const QUEUE_CURSOR_KEY = 'sieve.queue.cursor'

export const VERDICT_KEY = { true_positive: 'tp', false_positive: 'fp', unsure: 'unsure' }
export const LEVEL_RANK = { critical: 4, high: 3, medium: 2, low: 1, none: 0 }

export const V4_METRICS = ['AV', 'AC', 'AT', 'PR', 'UI', 'VC', 'VI', 'VA', 'SC', 'SI', 'SA']
// The metric groups of the CVSS v4.0 specification, in the order of V4_METRICS.
export const V4_GROUPS = [
  ['Exploitability', ['AV', 'AC', 'AT', 'PR', 'UI']],
  ['Vulnerable system', ['VC', 'VI', 'VA']],
  ['Subsequent system', ['SC', 'SI', 'SA']],
]

const TOOLS = {
  semgrep: 'Semgrep',
  bandit: 'Bandit',
  eslint: 'ESLint',
  gitleaks: 'Gitleaks',
  spotbugs: 'SpotBugs',
}

export function toolName(tool) {
  return TOOLS[tool] ?? tool
}

const LANGUAGES = {
  python: 'Python',
  java: 'Java',
  javascript: 'JavaScript',
  typescript: 'TypeScript',
  '*': 'every file',
}

// The languages an analyzer reads, as one line.
export function languageNames(languages) {
  return languages.map((name) => LANGUAGES[name] ?? name).join(', ')
}

// The page of a folder at a commit on GitHub or GitLab, in short:
// owner/repo/folder at 2aa4cc1.
export function folderName(url) {
  const page = /^https:\/\/[^/]+\/(.+?)\/(?:-\/)?tree\/([0-9a-f]{7})[0-9a-f]*(\/.+)?$/.exec(url)
  return page ? `${page[1]}${page[3] ?? ''} at ${page[2]}` : url
}

const TOOL_CODES = { semgrep: 'SG', bandit: 'BN', eslint: 'ES', gitleaks: 'GL', spotbugs: 'SB' }

// A tool with a code and a color of its own.
export function knownTool(tool) {
  return Object.hasOwn(TOOL_CODES, tool ?? '')
}

// The two letters of a tool's mark. A tool the screen has no code for gets
// the first two letters of its id.
export function toolCode(tool) {
  if (knownTool(tool)) return TOOL_CODES[tool]
  return String(tool ?? '')
    .replace(/[^a-z0-9]/gi, '')
    .slice(0, 2)
    .toUpperCase()
}

export function verdictLabel(verdict) {
  return verdict ? verdict.replace('_', ' ') : ''
}

export function levelLabel(level) {
  return level ? level[0].toUpperCase() + level.slice(1) : ''
}

const VERDICT_NAMES = {
  true_positive: 'True positive',
  false_positive: 'False positive',
  unsure: 'Unsure',
}

export function verdictName(verdict) {
  return VERDICT_NAMES[verdict] ?? ''
}

// The class names that are set, joined for a className.
export function classes(...names) {
  return names.filter(Boolean).join(' ')
}

export function plural(n, one, many) {
  return n === 1 ? one : many
}

// The address of the queue as it was last shown, filters included.
export function queueHref() {
  try {
    return window.sessionStorage.getItem(QUEUE_KEY) ?? '#/'
  } catch {
    return '#/'
  }
}

export function range(start, end) {
  return end == null || start === end ? `${start}` : `${start}-${end}`
}

// A rule id split before its last segment: ns + id is the whole id. Ids with
// fewer than three segments, such as B602, have no namespace.
export function ruleParts(ruleId) {
  const parts = ruleId.split('.')
  if (parts.length < 3) return { ns: '', id: ruleId }
  const id = parts.pop()
  return { ns: `${parts.join('.')}.`, id }
}

export function fileParts(file) {
  const cut = file.lastIndexOf('/') + 1
  return { dir: file.slice(0, cut), name: file.slice(cut) }
}

export function shortPath(file) {
  return file.split('/').slice(-2).join('/')
}

// A directory cut to `room` characters by dropping whole leading segments.
export function tailDir(dir, room) {
  if (dir.length <= room) return dir
  const parts = dir.split('/').filter(Boolean)
  while (parts.length > 0 && parts.join('/').length + 3 > room) parts.shift()
  return parts.length > 0 ? `…/${parts.join('/')}/` : '…/'
}

function firstSentence(text, max) {
  const sentence = (text ?? '').trim().split(/\.\s|\.$|\n/)[0].trim()
  if (sentence.length <= max) return sentence
  const cut = sentence.slice(0, max - 1).replace(/\s+\S*$/, '')
  return `${cut.replace(/[\s:;,.-]+$/, '')}…`
}

// The heading of a finding. `secret` leaves the analyzer's message out.
export function findingTitle(finding, secret = false) {
  const title =
    firstSentence(finding.rule_description, 120) ||
    (!secret && firstSentence(finding.message, 120)) ||
    finding.rule_id
  return title[0].toUpperCase() + title.slice(1)
}

const IMPACT_WEIGHT = { H: 'hi', L: 'mid', N: 'lo' }
const EXPLOIT_WEIGHT = {
  AV: { N: 'hi', A: 'mid' },
  AC: { L: 'hi' },
  AT: { N: 'hi' },
  PR: { N: 'hi', L: 'mid' },
  UI: { N: 'hi', P: 'mid' },
}

// How much a metric's value adds to the score: 'hi', 'mid' or 'lo'.
export function metricWeight(metric, value) {
  if (metric in EXPLOIT_WEIGHT) return EXPLOIT_WEIGHT[metric][value] ?? 'lo'
  return IMPACT_WEIGHT[value] ?? 'lo'
}

// The API sends a line that held a secret as this word.
export function isMasked(text) {
  return text === 'REDACTED'
}

// The numbers of the masked lines in a code window of the API.
export function maskedLines(code) {
  const numbers = new Set()
  code?.lines.forEach((text, index) => {
    if (isMasked(text)) numbers.add(code.start_line + index)
  })
  return numbers
}

// The rules whose message quotes the secret they found.
export const SECRET_RULES = /^B10[567]$/

// Whether `code`, a code window of the API, holds every line from start to end.
export function linesLoaded(code, start, end) {
  if (!code) return false
  return start >= code.start_line && (end ?? start) < code.start_line + code.lines.length
}

// Gitleaks redacts its own output. Another analyzer's message about a masked
// line can quote the secret, so the screens leave that message out. `seen`
// is false when the lines are not in the loaded code and can't be checked:
// then a message of one of the SECRET_RULES is left out too.
export function quotesMasked(tool, start, end, masked, rule, seen = true) {
  if (tool === 'gitleaks') return false
  if (!seen) return SECRET_RULES.test(rule ?? '')
  for (let n = start; n <= (end ?? start); n += 1) if (masked.has(n)) return true
  return false
}

export function decidedCount(counts) {
  const of = (state) => counts?.[state] ?? 0
  const total = Object.values(counts ?? {}).reduce((sum, n) => sum + n, 0)
  return { decided: of('approved') + of('rejected') + of('reported'), total }
}

// The address itself when it is an http or https URL, or else null.
export function webUrl(value) {
  if (!value) return null
  try {
    const url = new URL(value)
    return url.protocol === 'http:' || url.protocol === 'https:' ? value : null
  } catch {
    return null
  }
}

export function repoName(url) {
  return url.replace(/\/+$/, '').split('/').pop().replace(/\.git$/, '')
}

const DATE = new Intl.DateTimeFormat('en-GB', {
  day: 'numeric',
  month: 'short',
  year: 'numeric',
  hour: '2-digit',
  minute: '2-digit',
})

export function when(value) {
  return value ? DATE.format(new Date(value)) : ''
}

// Two decimals, or four for an amount under a cent, so a cheap triage run's
// cost doesn't read as $0.00.
export function money(value) {
  const amount = Number(value)
  return `$${amount.toFixed(amount > 0 && amount < 0.01 ? 4 : 2)}`
}

// The metric values of a vector, such as { AV: 'N', AC: 'L', ... }.
export function metrics(vector) {
  const values = {}
  for (const part of (vector ?? '').split('/').slice(1)) {
    const [name, value] = part.split(':')
    values[name] = value
  }
  return values
}

// Line numbers listed in cited_lines or injection_lines for one file.
export function lineSet(entries, file) {
  const numbers = new Set()
  for (const entry of entries ?? []) {
    if (entry.file && entry.file !== file) continue
    const start = entry.start_line ?? entry.line
    const end = entry.end_line ?? start
    for (let n = start; n <= end; n += 1) numbers.add(n)
  }
  return numbers
}

export const UNDECIDED = ['new', 'grouped', 'triaged', 'edited']

// What the report covers and whether its findings allow an export. A group's
// report covers its approved members, and a rejected member is left out, so
// the findings are ready once no member waits for a decision and at least one
// is approved.
export function reportFindings(finding) {
  const members = finding.group ? finding.group.members : [finding]
  const count = (states) => members.filter((member) => states.includes(member.state)).length
  const approved = count(['approved', 'reported'])
  const rejected = count(['rejected'])
  const waiting = count(UNDECIDED)
  return {
    size: members.length,
    approved,
    rejected,
    waiting,
    reported: count(['reported']) === members.length - rejected && approved > 0,
    ready: waiting === 0 && approved > 0,
  }
}
