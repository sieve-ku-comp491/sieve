import { useState } from 'react'
import './scan.css'
import { postJson, useApi } from './api.js'
import { classes, languageNames, plural, repoName, when } from './format.js'
import {
  Button,
  Empty,
  Field,
  PageHead,
  Panel,
  Problem,
  ToolButton,
  ToolMark,
} from './ui.jsx'

// The scan page (issues #123 and #125): paste the link of a repository on
// GitHub or pick one that is listed, the analyzers to run, and a branch, tag
// or commit if not the default branch, and start its scan through POST /scans.
// The API checks the repository and the analyzers again, so these lists are
// only what it offers. The recent scans open their progress pages.

const RECENT = 8

// Why a repository may be scanned (docs/requirements.md, F2).
const REASONS = [
  'My own code',
  'A deliberately vulnerable application',
  'Source code that a bug bounty program lists in its scope',
  'Public code with a published CVE, for our evaluation',
]

function words(status) {
  return status.replaceAll('_', ' ')
}

function openProgress(scanId) {
  window.location.hash = `#/scans/${scanId}/progress`
}

export default function NewScan({ account }) {
  const scope = useApi('/scope')
  const plugins = useApi('/plugins')
  const recent = useApi(`/scans?limit=${RECENT}`)
  const [picked, setPicked] = useState(null)
  // A link counts instead of the list as long as there is one.
  const [link, setLink] = useState('')
  const [reason, setReason] = useState('')
  // The analyzers unticked, so a new one is ticked from the start.
  const [unticked, setUnticked] = useState(() => new Set())
  const [ref, setRef] = useState('')
  const [starting, setStarting] = useState(false)
  const [problem, setProblem] = useState(null)

  const repos = scope.data ?? []
  // With one repository there is nothing to pick.
  const listed =
    repos.length === 1 ? repos[0].url : (repos.find((repo) => repo.url === picked)?.url ?? null)
  const pasted = link.trim()
  const chosen = pasted || listed
  const tools = (plugins.data ?? []).filter((tool) => tool.enabled)
  const ticked = tools.filter((tool) => !unticked.has(tool.name))
  // Every analyzer ticked asks for none in particular, as a scan from the CLI.
  const choice = ticked.length < tools.length ? ticked.map((tool) => tool.name) : null
  const noTool = Boolean(plugins.data) && ticked.length === 0
  // What a scan still needs before it can start, if anything.
  let missing = null
  if (!chosen) missing = 'Paste a link or pick a repository.'
  else if (pasted && !reason) missing = 'Say why you may scan it.'
  else if (noTool) {
    missing = tools.length > 0 ? 'Tick at least one analyzer.' : 'Turn an analyzer on first.'
  }

  function toggle(name) {
    setUnticked((old) => {
      const next = new Set(old)
      if (next.has(name)) next.delete(name)
      else next.add(name)
      return next
    })
  }

  async function start(event) {
    event.preventDefault()
    if (missing || starting) return
    setStarting(true)
    setProblem(null)
    try {
      const added = pasted ? await postJson('/scope', { link: pasted, reason }) : null
      const started = await postJson('/scans', {
        repo_url: added ? added.url : listed,
        commit: ref.trim() || added?.ref || null,
        plugins: choice,
      })
      openProgress(started.scan_id)
    } catch (error) {
      setProblem(error)
      setStarting(false)
      // The link can be on the list by now although its scan was refused.
      if (pasted) scope.reload()
    }
  }

  async function remove(url) {
    setProblem(null)
    try {
      await postJson('/scope/remove', { url })
      scope.reload()
    } catch (error) {
      setProblem(error)
    }
  }

  return (
    <div className="s-page">
      <PageHead
        crumbs={[{ href: '#/', text: 'Review queue' }]}
        title="Start a scan"
        meta="Paste the link of a repository on GitHub, or pick one from the list."
      />
      <form className="s-cols" onSubmit={start}>
        <div className="s-main">
          <Panel label="Repository" flush right={scope.data && `${repos.length} listed`}>
            <div className="s-start">
              <Field
                label="GitHub link"
                hint="Any public repository that you may scan. The link can be to a branch or a commit. The analyzers read Python, Java, JavaScript and TypeScript, and Gitleaks looks for secrets in any file."
              >
                <input
                  className="input mono"
                  value={link}
                  onChange={(event) => setLink(event.target.value)}
                  placeholder="https://github.com/owner/repository"
                  maxLength={2000}
                  autoComplete="off"
                  spellCheck={false}
                />
              </Field>
              {pasted && (
                <Field label="Why you may scan it">
                  <select
                    className="select"
                    value={reason}
                    onChange={(event) => setReason(event.target.value)}
                  >
                    <option value="">Choose a reason</option>
                    {REASONS.map((text) => (
                      <option key={text}>{text}</option>
                    ))}
                  </select>
                </Field>
              )}
            </div>
            {scope.error && <Problem error={scope.error} />}
            {!scope.data && !scope.error && <Empty loading>Reading the list.</Empty>}
            {repos.length > 0 && (
              <fieldset className="s-opts">
                <legend className="vh">Repository to scan</legend>
                {repos.map((repo) => (
                  <div key={repo.url} className="s-repo">
                    <label className="s-opt">
                      <input
                        type="radio"
                        name="repo"
                        value={repo.url}
                        checked={!pasted && repo.url === listed}
                        onChange={() => {
                          setPicked(repo.url)
                          setLink('')
                        }}
                      />
                      <span>
                        <span className="s-opt-t">{repoName(repo.url)}</span>
                        <span className="s-opt-url">{repo.url.replace(/^https:\/\//, '')}</span>
                        <span className="s-opt-why">{repo.reason}</span>
                      </span>
                    </label>
                    {repo.added && (
                      <div className="s-ends">
                        <ToolButton
                          aria-label={`Remove ${repoName(repo.url)} from the list`}
                          onClick={() => remove(repo.url)}
                        >
                          Remove
                        </ToolButton>
                      </div>
                    )}
                  </div>
                ))}
              </fieldset>
            )}
          </Panel>
          <Panel
            label="Analyzers"
            flush
            right={
              <>
                {tools.length > 0 && `${ticked.length} of ${tools.length} ticked`}
                <a className="s-link" href="#/plugins">
                  Add or remove
                </a>
              </>
            }
          >
            {plugins.error && <Problem error={plugins.error} />}
            {!plugins.data && !plugins.error && <Empty loading>Reading the plug-ins.</Empty>}
            {plugins.data && tools.length === 0 && (
              <Empty>No analyzer is turned on. Turn one on or add one first.</Empty>
            )}
            {tools.length > 0 && (
              <fieldset className="s-opts">
                <legend className="vh">Analyzers to run</legend>
                {tools.map((tool) => (
                  <label key={tool.name} className="s-opt s-tool">
                    <input
                      type="checkbox"
                      value={tool.name}
                      checked={!unticked.has(tool.name)}
                      onChange={() => toggle(tool.name)}
                    />
                    <span>
                      <span className="s-opt-t">
                        <ToolMark tool={tool.name} />
                        <span className="mono s-ver">{tool.tool_version}</span>
                      </span>
                      <span className="s-opt-why">{languageNames(tool.languages)}</span>
                    </span>
                  </label>
                ))}
              </fieldset>
            )}
          </Panel>
          <RecentScans recent={recent} />
        </div>

        <div className="s-rail">
          <Panel label="Scan" flush>
            <div className="s-start">
              <Field label="Branch, tag or commit" hint="Empty scans the default branch.">
                <input
                  className="input mono"
                  value={ref}
                  onChange={(event) => setRef(event.target.value)}
                  placeholder="default branch"
                  maxLength={200}
                  autoComplete="off"
                  spellCheck={false}
                />
              </Field>
              <div className="s-go">
                {missing && <p className="s-reason">{missing}</p>}
                {problem && <Problem error={problem} />}
                <Button
                  variant="primary"
                  size="xl"
                  type="submit"
                  disabled={Boolean(missing) || starting}
                >
                  {starting ? 'Starting' : 'Start scan'}
                </Button>
              </div>
              <p className="s-hint">
                The worker clones the repository, runs the ticked analyzers that read its languages,
                and then triages the findings. The progress page follows each step.
              </p>
              {account?.accounts && account.triage_models.length === 0 && (
                <p className="s-hint">
                  You have no AI key connected, so the findings will get no AI verdicts.{' '}
                  <a href="#/account">Connect a key</a>
                </p>
              )}
            </div>
          </Panel>
        </div>
      </form>
    </div>
  )
}

// The latest scans, each a link to its progress page.
function RecentScans({ recent }) {
  const items = recent.data ?? []
  if (!recent.error && items.length === 0) return null
  return (
    <Panel label="Recent scans" flush>
      {recent.error && <Problem error={recent.error} />}
      <ul className="s-list">
        {items.map((scan) => (
          <li key={scan.id}>
            <a className="s-row" href={`#/scans/${scan.id}/progress`}>
              <b>{repoName(scan.repo_url)}</b>
              <span className="mono">
                {(scan.commit_sha ?? scan.requested_ref ?? '').slice(0, 7)}
              </span>
              <span>{when(scan.created_at)}</span>
              <span className={classes('s-st', `is-${scan.status}`)}>{words(scan.status)}</span>
              <span className="s-num">
                {scan.finding_count} {plural(scan.finding_count, 'finding', 'findings')}
              </span>
            </a>
          </li>
        ))}
      </ul>
    </Panel>
  )
}
