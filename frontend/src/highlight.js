// A small tokenizer for the code view. It tells keywords, strings, comments,
// constants and decorators apart, line by line, and is not a parser: anything
// it does not know stays plain text.
//
// highlight(text, language, carry) returns { tokens, carry }. tokens is a list
// of [kind, text] with kind one of k (keyword), fn (a name being defined),
// c (comment), s (string), n (constant), d (decorator) or null (plain). carry
// is what is still open at the end of the line, a block comment, a string or
// a tag over several lines, and goes into the call for the next line.

const NAMES = {
  python: 'Python',
  java: 'Java',
  javascript: 'JavaScript',
  typescript: 'TypeScript',
  html: 'HTML',
}

export function languageName(language) {
  return NAMES[language] ?? null
}

const EXTENSIONS = {
  py: 'python',
  java: 'java',
  js: 'javascript',
  jsx: 'javascript',
  mjs: 'javascript',
  cjs: 'javascript',
  ts: 'typescript',
  tsx: 'typescript',
  html: 'html',
  htm: 'html',
}

// The language of a file the API gave no language for, such as cited lines
// in another file.
export function languageOf(file) {
  return EXTENSIONS[file.split('.').pop().toLowerCase()] ?? null
}

// The language to read a finding's code as. The API calls a file "other" when
// no analyzer covers its language, and the extension may still say more.
export function codeLanguage(language, file) {
  return language in NAMES ? language : languageOf(file)
}

function words(list) {
  return new Set(list.split(' '))
}

const PY_KEYWORDS = words(
  'and as assert async await break class continue def del elif else except finally for from ' +
    'global if import in is lambda nonlocal not or pass raise return try while with yield',
)
const PY_CONSTANTS = words('True False None')
const PY_DEFINES = words('def class')

const PY =
  /(#.*$)|([fFrRbBuU]{0,2})("""|''')|([fFrRbBuU]{0,2})("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|(@[\w.]+)|(\b\d[\w.]*)|([A-Za-z_]\w*)/g

// The parts of an f-string between braces are code, so they stay plain.
function fstring(tokens, text) {
  let at = 0
  for (const match of text.matchAll(/\{[^{}]*\}/g)) {
    if (match.index > at) tokens.push(['s', text.slice(at, match.index)])
    tokens.push([null, match[0]])
    at = match.index + match[0].length
  }
  if (at < text.length) tokens.push(['s', text.slice(at)])
}

function python(text, carry) {
  const tokens = []
  let at = 0
  if (carry) {
    const end = text.indexOf(carry.end)
    if (end < 0) return { tokens: text ? [[carry.kind, text]] : [], carry }
    at = end + carry.end.length
    tokens.push([carry.kind, text.slice(0, at)])
  }
  PY.lastIndex = at
  let previous = ''
  let match
  while ((match = PY.exec(text))) {
    if (match.index > at) tokens.push([null, text.slice(at, match.index)])
    at = PY.lastIndex
    const [whole, comment, , triple, prefix, string, decorator, number, word] = match
    if (comment) {
      tokens.push(['c', comment])
    } else if (triple) {
      // A triple-quoted string that starts its line is a docstring.
      const kind = text.slice(0, match.index).trim() === '' ? 'c' : 's'
      const end = text.indexOf(triple, at)
      if (end < 0) {
        tokens.push([kind, text.slice(match.index)])
        return { tokens, carry: { end: triple, kind } }
      }
      at = end + triple.length
      PY.lastIndex = at
      tokens.push([kind, text.slice(match.index, at)])
    } else if (string) {
      if (/f/i.test(prefix)) fstring(tokens, whole)
      else tokens.push(['s', whole])
    } else if (decorator) {
      tokens.push([text.slice(0, match.index).trim() === '' ? 'd' : null, decorator])
    } else if (number) {
      tokens.push(['n', number])
    } else {
      if (PY_KEYWORDS.has(word)) tokens.push(['k', word])
      else if (PY_CONSTANTS.has(word)) tokens.push(['n', word])
      else if (PY_DEFINES.has(previous)) tokens.push(['fn', word])
      else tokens.push([null, word])
      previous = word
    }
  }
  if (at < text.length) tokens.push([null, text.slice(at)])
  return { tokens, carry: null }
}

const JS_KEYWORDS = words(
  'as async await break case catch class const continue debugger default delete do else enum ' +
    'export extends finally for from function get if implements import in instanceof interface ' +
    'let new of private protected public readonly return set static super switch this throw ' +
    'try type typeof var void while with yield',
)
const JAVA_KEYWORDS = words(
  'abstract assert boolean break byte case catch char class const continue default do double ' +
    'else enum extends final finally float for goto if implements import instanceof int ' +
    'interface long native new package private protected public record return short static ' +
    'strictfp super switch synchronized this throw throws transient try var void volatile while',
)
const C_CONSTANTS = words('true false null undefined NaN Infinity')
const C_DEFINES = words('function class interface enum record')

const C_LIKE = {
  javascript: { keywords: JS_KEYWORDS, long: '`' },
  typescript: { keywords: JS_KEYWORDS, long: '`' },
  java: { keywords: JAVA_KEYWORDS, long: '"""' },
}

const C_RULES = {
  '`': /(\/\/.*$)|(\/\*)|(`)|("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|(@[A-Za-z_][\w.]*)|(\b\d[\w.]*)|([A-Za-z_$][\w$]*)/g,
  '"""':
    /(\/\/.*$)|(\/\*)|(""")|("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|(@[A-Za-z_][\w.]*)|(\b\d[\w.]*)|([A-Za-z_$][\w$]*)/g,
}

// Where `end` closes what is open, from `from` on, or -1. A backslash hides
// the next character of a string, not of a comment.
function closing(text, from, end) {
  if (end === '*/') return text.indexOf(end, from)
  for (let i = from; i < text.length; i += 1) {
    if (text[i] === '\\') i += 1
    else if (text.startsWith(end, i)) return i
  }
  return -1
}

function clike(text, carry, { keywords, long }) {
  const rule = C_RULES[long]
  const tokens = []
  let at = 0
  if (carry) {
    const end = closing(text, 0, carry.end)
    if (end < 0) return { tokens: text ? [[carry.kind, text]] : [], carry }
    at = end + carry.end.length
    tokens.push([carry.kind, text.slice(0, at)])
  }
  rule.lastIndex = at
  let previous = ''
  let match
  while ((match = rule.exec(text))) {
    if (match.index > at) tokens.push([null, text.slice(at, match.index)])
    at = rule.lastIndex
    const [whole, comment, block, open, string, decorator, number, word] = match
    if (comment) {
      tokens.push(['c', comment])
    } else if (block || open) {
      const end = block ? '*/' : long
      const kind = block ? 'c' : 's'
      const stop = closing(text, at, end)
      if (stop < 0) {
        tokens.push([kind, text.slice(match.index)])
        return { tokens, carry: { end, kind } }
      }
      at = stop + end.length
      rule.lastIndex = at
      tokens.push([kind, text.slice(match.index, at)])
    } else if (string) {
      tokens.push(['s', whole])
    } else if (decorator) {
      tokens.push(['d', decorator])
    } else if (number) {
      tokens.push(['n', number])
    } else {
      if (keywords.has(word)) tokens.push(['k', word])
      else if (C_CONSTANTS.has(word)) tokens.push(['n', word])
      else if (C_DEFINES.has(previous)) tokens.push(['fn', word])
      else tokens.push([null, word])
      previous = word
    }
  }
  if (at < text.length) tokens.push([null, text.slice(at)])
  return { tokens, carry: null }
}

const TAG_OPEN = /^<\/?[A-Za-z][\w:-]*/
const TAG_PART = /("[^"]*"|'[^']*')|(\/?>)/g

// HTML and templates: tag names, quoted attribute values and comments. The
// text between tags stays plain, template tags included.
function markup(text, carry) {
  const tokens = []
  let at = 0
  let inTag = Boolean(carry?.tag)
  if (carry?.end) {
    const end = text.indexOf(carry.end)
    if (end < 0) return { tokens: text ? [[carry.kind, text]] : [], carry }
    at = end + carry.end.length
    tokens.push([carry.kind, text.slice(0, at)])
  }
  while (at < text.length) {
    if (inTag) {
      TAG_PART.lastIndex = at
      const match = TAG_PART.exec(text)
      if (!match) break
      if (match.index > at) tokens.push([null, text.slice(at, match.index)])
      tokens.push([match[1] ? 's' : 'k', match[0]])
      at = TAG_PART.lastIndex
      if (match[2]) inTag = false
      continue
    }
    const open = text.indexOf('<', at)
    if (open < 0) break
    if (open > at) tokens.push([null, text.slice(at, open)])
    if (text.startsWith('<!--', open)) {
      const end = text.indexOf('-->', open + 4)
      if (end < 0) {
        tokens.push(['c', text.slice(open)])
        return { tokens, carry: { end: '-->', kind: 'c' } }
      }
      at = end + 3
      tokens.push(['c', text.slice(open, at)])
      continue
    }
    const tag = TAG_OPEN.exec(text.slice(open))
    if (tag) {
      tokens.push(['k', tag[0]])
      at = open + tag[0].length
      inTag = true
    } else {
      tokens.push([null, '<'])
      at = open + 1
    }
  }
  if (at < text.length) tokens.push([null, text.slice(at)])
  return { tokens, carry: inTag ? { tag: true } : null }
}

export function highlight(text, language, carry = null) {
  if (language === 'python') return python(text, carry)
  if (language in C_LIKE) return clike(text, carry, C_LIKE[language])
  if (language === 'html') return markup(text, carry)
  return { tokens: text ? [[null, text]] : [], carry: null }
}

// The tokens of each line, with what is open carried from line to line.
export function highlightLines(lines, language, skip) {
  let carry = null
  return lines.map((text) => {
    if (skip?.(text)) return null
    const out = highlight(text, language, carry)
    carry = out.carry
    return out.tokens
  })
}
