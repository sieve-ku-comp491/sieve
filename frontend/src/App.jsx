import { useEffect, useState, useSyncExternalStore } from 'react'
import './shell.css'
import Account from './Account.jsx'
import { useApi } from './api.js'
import FindingDetail from './FindingDetail.jsx'
import NewScan from './NewScan.jsx'
import Plugins from './Plugins.jsx'
import Queue from './Queue.jsx'
import ReportPreview from './ReportPreview.jsx'
import ScanProgress from './ScanProgress.jsx'
import { plural, repoName, when } from './format.js'
import { Dot, Eyebrow } from './ui.jsx'

// The review web app of T5.1 (issue #22), built from the mockups in
// docs/ui-mockups.md. The address after # says what is shown:
//   #/                         the review queue of the latest scan
//   #/scans/<id>?status=...    the review queue of one scan, with its filters
//   #/scans/<id>/progress      the progress of one scan, from the queue to triage
//   #/scan                     the scan page, which starts a scan
//   #/plugins                  the analyzers: adding, turning off and removing
//   #/account                  who is signed in, and their AI keys
//   #/findings/<id>            one finding
//   #/findings/<id>/report     the report preview of a finding

function subscribe(callback) {
  window.addEventListener('hashchange', callback)
  return () => window.removeEventListener('hashchange', callback)
}

function useRoute() {
  const hash = useSyncExternalStore(subscribe, () => window.location.hash)
  const [path, query = ''] = hash.replace(/^#/, '').split('?')
  const parts = path.split('/').filter(Boolean)
  return { parts, query: new URLSearchParams(query) }
}

const REVIEWER_KEY = 'sieve.reviewer'

function readReviewer() {
  try {
    return window.localStorage.getItem(REVIEWER_KEY) ?? ''
  } catch {
    return ''
  }
}

export default function App() {
  const route = useRoute()
  const health = useApi('/health')
  const account = useApi('/account')
  const [typedName, setReviewer] = useState(readReviewer)
  // With accounts, the login says who reviews. Otherwise people type their name.
  const signedIn = account.data?.accounts ? account.data.email : null
  const reviewer = signedIn ?? typedName
  // The scan of the finding on screen, which the finding's page reports.
  const [seenScan, setSeenScan] = useState(null)

  function changeReviewer(value) {
    setReviewer(value)
    try {
      window.localStorage.setItem(REVIEWER_KEY, value)
    } catch {
      // Without storage the name lasts until the page is reloaded.
    }
  }

  const api = health.loading ? 'checking' : health.data?.status === 'ok' ? 'up' : 'down'
  const [page, id, sub] = route.parts
  const onFinding = page === 'findings' && Boolean(id)
  const onNewScan = page === 'scan'
  const onPlugins = page === 'plugins'
  const onAccount = page === 'account'
  const onProgress = page === 'scans' && Boolean(id) && sub === 'progress'
  const view = onNewScan
    ? 'Start a scan'
    : onPlugins
      ? 'Analyzers'
      : onAccount
        ? 'Your account'
        : onProgress
          ? 'Scan progress'
          : !onFinding
            ? 'Review queue'
            : sub === 'report'
              ? 'Report preview'
              : 'Finding'

  useEffect(() => {
    document.title = `${view} · Sieve`
  }, [view])

  const scans = useApi(onFinding ? null : '/scans?limit=50')
  const routeScan = page === 'scans' && id ? id : null
  const scanId = onFinding ? seenScan : (routeScan ?? scans.data?.[0]?.id ?? null)
  const scan = useApi(scanId ? `/scans/${scanId}` : null)

  // A scan started after the list was read, such as from the scan page, isn't
  // in it yet, so the queue's scan picker reads the list again.
  const unlisted =
    Boolean(routeScan) && Boolean(scans.data) && !scans.data.some((item) => item.id === routeScan)
  const reloadScans = scans.reload
  useEffect(() => {
    if (unlisted) reloadScans()
  }, [unlisted, routeScan, reloadScans])

  return (
    <div className="app">
      <header className="top">
        <a className="brand" href="#/">
          Sieve
        </a>
        <ScanCell scan={scan.data} />
        <a className="top-new" href="#/scan" aria-current={onNewScan ? 'page' : undefined}>
          New scan
        </a>
        <a className="top-new" href="#/plugins" aria-current={onPlugins ? 'page' : undefined}>
          Analyzers
        </a>
        {signedIn ? (
          <a
            className="top-new top-me"
            href="#/account"
            aria-current={onAccount ? 'page' : undefined}
            title="Your account and AI keys"
          >
            <span>{signedIn}</span>
          </a>
        ) : (
          <label className={`who ${reviewer.trim() ? '' : 'is-empty'}`}>
            <Eyebrow>Researcher</Eyebrow>
            <input
              id="reviewer"
              value={reviewer}
              onChange={(event) => changeReviewer(event.target.value)}
              placeholder="your name"
              maxLength={200}
              autoComplete="off"
              spellCheck={false}
            />
          </label>
        )}
        <div className={`api ${api}`}>
          <i />
          <span>
            API <span className={api === 'up' ? 'vh' : undefined}>{api}</span>
          </span>
        </div>
      </header>

      <main className="page">
        {onNewScan ? (
          <NewScan account={account.data} />
        ) : onPlugins ? (
          <Plugins />
        ) : onAccount ? (
          <Account account={account} />
        ) : onProgress ? (
          <ScanProgress key={id} scan={scan} scanId={id} account={account.data} />
        ) : onFinding && sub === 'report' ? (
          <ReportPreview key={id} findingId={id} reviewer={reviewer.trim()} onScan={setSeenScan} />
        ) : onFinding ? (
          <FindingDetail
            key={id}
            findingId={id}
            reviewer={reviewer.trim()}
            onScan={setSeenScan}
            onSaved={scan.reload}
          />
        ) : (
          <Queue scans={scans} scan={scan} scanId={scanId} query={route.query} />
        )}
      </main>
    </div>
  )
}

// The scan the screen is about: its repository and commit. The date and the
// number of findings are on the queue, and stay here for a screen reader.
// Empty until the scan is known.
function ScanCell({ scan }) {
  if (!scan) return <div className="top-scan" />
  const commit = (scan.commit_sha ?? scan.requested_ref ?? '').slice(0, 7)
  return (
    <a className="top-scan" href={`#/scans/${scan.id}`}>
      <b>{repoName(scan.repo_url)}</b>
      {commit && (
        <>
          <Dot />
          <span className="mono">{commit}</span>
        </>
      )}
      <span className="vh">
        , {when(scan.created_at)}, {scan.finding_count}{' '}
        {plural(scan.finding_count, 'finding', 'findings')}
      </span>
    </a>
  )
}
