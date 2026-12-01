import { useEffect, useRef } from 'react'

const TYPING = ['INPUT', 'TEXTAREA', 'SELECT']
// Enter on one of these belongs to the control itself.
const PRESSABLE = 'a, button, [role="button"], summary'

// Single-key shortcuts for a screen. handlers maps event.key to a function,
// such as { a: approve, '[': previous, Escape: cancel }. Nothing runs while
// the reviewer types in a field, holds a modifier key or holds the key down.
export function useKeys(handlers, enabled = true) {
  const latest = useRef(handlers)
  useEffect(() => {
    latest.current = handlers
  })

  useEffect(() => {
    if (!enabled) return undefined
    function onKeyDown(event) {
      // AltGr, which types [ and ] on many layouts, reports Ctrl and Alt on
      // Windows. Option on a Mac types them too, and reports Alt alone.
      const altGraph = Boolean(event.getModifierState?.('AltGraph'))
      const symbol = event.key.length === 1 && !/[\p{L}\s]/u.test(event.key)
      if (event.repeat || event.metaKey || (event.ctrlKey && !altGraph)) return
      if (event.altKey && !altGraph && !symbol) return
      const target = event.target
      if (target instanceof Element) {
        if (TYPING.includes(target.tagName) || target.isContentEditable) return
        if (event.key === 'Enter' && target.closest(PRESSABLE)) return
      }
      // Caps Lock sends capitals for the letter keys.
      const key = event.key.length === 1 && !event.shiftKey ? event.key.toLowerCase() : event.key
      const handler = latest.current?.[key]
      if (!handler) return
      event.preventDefault()
      handler(event)
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [enabled])
}

// The onKeyDown of a form that Escape cancels, from inside a field too.
export function cancelOnEscape(onCancel) {
  return (event) => {
    if (event.key !== 'Escape') return
    event.preventDefault()
    onCancel()
  }
}
