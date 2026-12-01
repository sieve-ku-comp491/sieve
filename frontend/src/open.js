import { useCallback, useEffect, useMemo, useSyncExternalStore } from 'react'

// Which sections of the screens are open. The choice is kept per section id,
// not per finding, in this browser: a researcher who wants the metric reasons
// opens them once.

const KEY = 'sieve.open'

function read() {
  try {
    const saved = JSON.parse(window.localStorage.getItem(KEY) ?? '{}')
    return saved && typeof saved === 'object' && !Array.isArray(saved) ? saved : {}
  } catch {
    return {}
  }
}

let state = read()
// How often openSection was called per id, so a section that was closed for
// one page only opens again when a link jumps into it.
let calls = {}
const listeners = new Set()

function subscribe(listener) {
  listeners.add(listener)
  return () => listeners.delete(listener)
}

function write(next) {
  state = next
  try {
    window.localStorage.setItem(KEY, JSON.stringify(next))
  } catch {
    // Without storage the choice lasts until the page is reloaded.
  }
  listeners.forEach((listener) => listener())
}

function isOpen(id, fallback = false) {
  return typeof state[id] === 'boolean' ? state[id] : fallback
}

// [open, setOpen] of one section. `fallback` holds until the reviewer chooses.
export function useOpen(id, fallback = false) {
  const open = useSyncExternalStore(subscribe, () => isOpen(id, fallback))
  const setOpen = useCallback((value) => write({ ...state, [id]: Boolean(value) }), [id])
  return [open, setOpen]
}

// Counts the openSection calls for `id`. Section reads it.
export function useOpenCalls(id) {
  return useSyncExternalStore(subscribe, () => calls[id] ?? 0)
}

// Opens a section, also one that was closed for this page only.
export function openSection(id) {
  calls = { ...calls, [id]: (calls[id] ?? 0) + 1 }
  write({ ...state, [id]: true })
}

// Opens a section that was closed for this page only, without saving a
// choice the reviewer did not make.
export function reopenSection(id) {
  calls = { ...calls, [id]: (calls[id] ?? 0) + 1 }
  listeners.forEach((listener) => listener())
}

// How many parts with each id are on the screen now.
let shown = {}

function count(id, by) {
  shown = { ...shown, [id]: (shown[id] ?? 0) + by }
  listeners.forEach((listener) => listener())
}

// Tells the store that the part `id` is on the screen while `on` holds.
export function useShown(id, on = true) {
  useEffect(() => {
    if (!on) return undefined
    count(id, 1)
    return () => count(id, -1)
  }, [id, on])
}

// Those of `ids` that are on the screen. `ids` is a constant list.
export function useShownOf(ids) {
  const now = useSyncExternalStore(subscribe, () => shown)
  return useMemo(() => ids.filter((id) => now[id] > 0), [ids, now])
}

export function allOpen(ids) {
  return ids.every((id) => isOpen(id))
}

// allOpen for a render, such as aria-pressed of a button.
export function useAllOpen(ids) {
  return useSyncExternalStore(subscribe, () => allOpen(ids))
}

// Opens every section if one is closed, and closes them all otherwise.
// Opening counts as an openSection call for each id, so a forced section
// that was closed by hand opens too.
export function toggleAll(ids) {
  const value = !allOpen(ids)
  if (value) {
    calls = { ...calls, ...Object.fromEntries(ids.map((id) => [id, (calls[id] ?? 0) + 1])) }
  }
  write({ ...state, ...Object.fromEntries(ids.map((id) => [id, value])) })
}
