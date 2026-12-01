import { useState } from 'react'
import './scan.css'
import { postJson, useApi } from './api.js'
import { classes, plural, repoName, when } from './format.js'
import { Button, Empty, Field, PageHead, Panel, Problem } from './ui.jsx'

// The scan page (issue #123): pick a repository of the scope file, and a
// branch, tag or commit if not the default branch, and start its scan through
// POST /scans. The API checks the scope file again, so this list is only what
// it offers. The recent scans open their progress pages.

const RECENT = 8

function words(status) {
  return status.replaceAll('_', ' ')
}

export default function NewScan() {
  const scope = useApi('/scope')
  const recent = useApi(`/scans?limit=${RECENT}`)
  const [picked, setPicked] = useState(null)
  const [ref, setRef] = useState('')
  const [starting, setStarting] = useState(false)
  const [problem, setProblem] = useState(null)

  const repos = scope.data ?? []
  // With one repository there is nothing to pick.
  const chosen =
    repos.length === 1 ? repos[0].url : (repos.find((repo) => repo.url === picked)?.url ?? null)

  async function start(event) {
    event.preventDefault()
    if (!chosen || starting) return
    setStarting(true)
    setProblem(null)
    try {
      const started = await postJson('/scans', { repo_url: chosen, commit: ref.trim() || null })
      window.location.hash = `#/scans/${started.scan_id}/progress`
    } catch (error) {
      setProblem(error)
      setStarting(false)
    }
  }

  return (
    <div className="s-page">
      <PageHead
        crumbs={[{ href: '#/', text: 'Review queue' }]}
        title="Start a scan"
        meta="Sieve scans only the repositories in its scope file (requirement F2)."
      />
      <form className="s-cols" onSubmit={start}>
        <div className="s-main">
          <Panel label="Repository" flush right={scope.data && `${repos.length} in scope`}>
            {scope.error && <Problem error={scope.error} />}
            {!scope.data && !scope.error && <Empty loading>Reading the scope file.</Empty>}
            {scope.data && repos.length === 0 && (
              <Empty>
                The scope file lists no repositories. Add one to <code>scope/scope.toml</code>{' '}
                first.
              </Empty>
            )}
            {repos.length > 0 && (
              <fieldset className="s-opts">
                <legend className="vh">Repository to scan</legend>
                {repos.map((repo) => (
                  <label key={repo.url} className="s-opt">
                    <input
                      type="radio"
                      name="repo"
                      value={repo.url}
                      checked={repo.url === chosen}
                      onChange={() => setPicked(repo.url)}
                    />
                    <span>
                      <span className="s-opt-t">{repoName(repo.url)}</span>
                      <span className="s-opt-url">{repo.url.replace(/^https:\/\//, '')}</span>
                      <span className="s-opt-why">{repo.reason}</span>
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
                {!chosen && <p className="s-reason">Pick a repository to scan.</p>}
                {problem && <Problem error={problem} />}
                <Button variant="primary" size="xl" type="submit" disabled={!chosen || starting}>
                  {starting ? 'Starting' : 'Start scan'}
                </Button>
              </div>
              <p className="s-hint">
                The worker clones the repository, runs the analyzers for its languages, and then
                triages the findings. The progress page follows each step.
              </p>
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
