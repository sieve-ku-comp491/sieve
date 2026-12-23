import { useEffect, useState } from 'react'
import './scan.css'
import { patchJson, postJson, postZip, useApi } from './api.js'
import { folderName, languageNames, toolName, webUrl, when } from './format.js'
import {
  Button,
  Empty,
  Field,
  PageHead,
  Panel,
  Problem,
  Step,
  ToolButton,
  ToolMark,
} from './ui.jsx'

// The analyzers page (issue #166): every plug-in, turned on or off with its
// tick, and a form that adds one from GitHub, GitLab or a zip file. The worker
// checks an upload and builds its image, so the uploads are read again every
// two seconds while one is waiting or being built.

const REFRESH_MS = 2000
const MAX_ZIP_BYTES = 5 * 1024 * 1024

export default function Plugins() {
  const plugins = useApi('/plugins')
  const uploads = useApi('/plugins/uploads')
  const [problem, setProblem] = useState(null)

  const going = (uploads.data ?? []).filter((upload) =>
    ['queued', 'running'].includes(upload.status),
  ).length
  const reloadUploads = uploads.reload
  const reloadPlugins = plugins.reload
  useEffect(() => {
    if (!going) return undefined
    const poll = window.setInterval(reloadUploads, REFRESH_MS)
    return () => window.clearInterval(poll)
  }, [going, reloadUploads])
  // An upload that has just ended can be a new analyzer.
  useEffect(() => reloadPlugins(), [going, reloadPlugins])

  // Runs a request that changes the plug-ins, then reads both lists again.
  // Returns whether it worked.
  async function change(request) {
    setProblem(null)
    try {
      await request()
    } catch (error) {
      setProblem(error)
      return false
    }
    reloadPlugins()
    reloadUploads()
    return true
  }

  const tools = plugins.data ?? []
  const on = tools.filter((tool) => tool.enabled).length
  return (
    <div className="s-page">
      <PageHead
        crumbs={[{ href: '#/scan', text: 'Start a scan' }]}
        title="Analyzers"
        meta="Every scan runs the ticked analyzers that read the repository's languages."
      />
      {problem && <Problem error={problem} />}
      <div className="s-cols">
        <div className="s-main">
          <Panel label="Analyzers" flush right={tools.length > 0 && `${on} of ${tools.length} on`}>
            {plugins.error && <Problem error={plugins.error} />}
            {!plugins.data && !plugins.error && <Empty loading>Reading the plug-ins.</Empty>}
            {plugins.data && tools.length === 0 && <Empty>There is no analyzer yet.</Empty>}
            <ul className="s-plugins">
              {tools.map((tool) => (
                <Analyzer
                  key={tool.name}
                  tool={tool}
                  change={change}
                  reading={plugins.loading}
                />
              ))}
            </ul>
          </Panel>
          <Uploads uploads={uploads} />
        </div>
        <div className="s-rail">
          <Panel label="Add an analyzer" flush>
            <AddFromUrl change={change} />
            <AddFromZip change={change} />
          </Panel>
        </div>
      </div>
    </div>
  )
}

function Analyzer({ tool, change, reading }) {
  const [asking, setAsking] = useState(false)
  const [sending, setSending] = useState(false)
  // Until the list is read again after a change, a second click would repeat it.
  const busy = sending || reading
  const path = `/plugins/${tool.name}`

  async function send(request) {
    if (busy) return
    setSending(true)
    await change(request)
    setSending(false)
  }

  return (
    <li>
      <label className="s-opt s-tool">
        <input
          type="checkbox"
          checked={tool.enabled}
          onChange={() => send(() => patchJson(path, { enabled: !tool.enabled }))}
        />
        <span>
          <span className="s-opt-t">
            <ToolMark tool={tool.name} />
            <span className="mono s-ver">{tool.tool_version}</span>
            {!tool.enabled && <span className="s-ver">off</span>}
          </span>
          <span className="s-opt-why">
            {languageNames(tool.languages)}
            {tool.uploaded && <Source url={tool.url} />}
          </span>
        </span>
      </label>
      {tool.uploaded && (
        <div className={asking ? 's-ends s-asks' : 's-ends'}>
          {asking ? (
            <>
              Remove it? Earlier scans keep its findings.
              <ToolButton
                disabled={busy}
                onClick={() => send(() => postJson(`${path}/remove`, {}))}
              >
                Remove
              </ToolButton>
              <ToolButton autoFocus onClick={() => setAsking(false)}>
                Keep
              </ToolButton>
            </>
          ) : (
            <ToolButton onClick={() => setAsking(true)} aria-label={`Remove ${toolName(tool.name)}`}>
              Remove
            </ToolButton>
          )}
        </div>
      )}
    </li>
  )
}

function Source({ url }) {
  if (!webUrl(url)) return ', from a zip file'
  return (
    <>
      , from <a href={url}>{folderName(url)}</a>
    </>
  )
}

function AddFromUrl({ change }) {
  const [url, setUrl] = useState('')
  const [sending, setSending] = useState(false)

  async function add(event) {
    event.preventDefault()
    setSending(true)
    if (await change(() => postJson('/plugins', { url: url.trim() }))) setUrl('')
    setSending(false)
  }

  return (
    <form className="s-start" onSubmit={add}>
      <Field
        label="Folder on GitHub or GitLab"
        hint="The page of the plug-in's folder at a commit. On GitHub, the y key turns the page of a branch into it."
      >
        <input
          className="input mono"
          value={url}
          onChange={(event) => setUrl(event.target.value)}
          placeholder="https://github.com/owner/repository/tree/commit/folder"
          maxLength={2000}
          autoComplete="off"
          spellCheck={false}
        />
      </Field>
      <Button
        type="submit"
        variant="primary"
        className="s-wide"
        disabled={!url.trim() || sending}
      >
        {sending ? 'Adding' : 'Add from the URL'}
      </Button>
    </form>
  )
}

function AddFromZip({ change }) {
  const [file, setFile] = useState(null)
  const [sending, setSending] = useState(false)
  const tooLarge = file !== null && file.size > MAX_ZIP_BYTES

  async function add(event) {
    event.preventDefault()
    // The field can't be emptied through its state, so the form is.
    const form = event.currentTarget
    setSending(true)
    if (await change(() => postZip('/plugins/zip', file))) {
      form.reset()
      setFile(null)
    }
    setSending(false)
  }

  return (
    <form className="s-start" onSubmit={add}>
      <Field
        label="Zip file"
        hint="The plug-in's folder, with its plugin.toml and Dockerfile, at most 5 MB."
        error={tooLarge && 'The file is larger than 5 MB.'}
      >
        <input
          className="input s-file"
          type="file"
          accept=".zip,application/zip"
          onChange={(event) => setFile(event.target.files[0] ?? null)}
        />
      </Field>
      <Button
        type="submit"
        variant="primary"
        className="s-wide"
        disabled={!file || tooLarge || sending}
      >
        {sending ? 'Adding' : 'Add the zip file'}
      </Button>
      <p className="s-hint">
        Sieve runs the plug-in&apos;s Dockerfile on this machine, with internet access. Add a plug-in
        only when you trust its Dockerfile.
      </p>
    </form>
  )
}

const UPLOAD_STEPS = {
  queued: { state: 'now', word: 'waiting' },
  running: { state: 'now', word: 'building' },
  added: { state: 'done', word: 'added' },
  removed: { state: 'skip', word: 'removed' },
  failed: { state: 'bad', word: 'not added' },
}

// The latest uploads, each with why it was refused, if it was.
function Uploads({ uploads }) {
  const items = uploads.data ?? []
  if (!uploads.error && items.length === 0) return null
  return (
    <Panel label="Latest uploads" flush>
      {uploads.error && <Problem error={uploads.error} />}
      <ol className="s-steps" aria-live="polite">
        {items.map((upload) => {
          const from = upload.url ? folderName(upload.url) : 'a zip file'
          return (
            <Step
              key={upload.id}
              {...UPLOAD_STEPS[upload.status]}
              title={upload.name ? `${toolName(upload.name)}, from ${from}` : `From ${from}`}
              note={upload.error ?? when(upload.created_at)}
            >
              {upload.status === 'failed' && upload.log && (
                <details className="s-log">
                  <summary>Output of the build</summary>
                  <pre>{upload.log}</pre>
                </details>
              )}
            </Step>
          )
        })}
      </ol>
    </Panel>
  )
}
