import { useState } from 'react'
import './scan.css'
import { postJson } from './api.js'
import { when } from './format.js'
import { Button, Empty, Field, PageHead, Panel, Problem, ToolButton } from './ui.jsx'

// The account page: who is signed in, and the API keys of the LLM providers
// that triage this account's scans. A key is only ever sent: the API gives
// back its last characters. `account` is App's read of GET /account.

// What to say about a provider that has more than one kind of key.
const KEY_HINTS = {
  bedrock:
    'A long-term API key from the Amazon Bedrock console, not the access key of an AWS user. A short-term one stops working after 12 hours at most.',
}

export default function Account({ account }) {
  const data = account.data
  if (!data) {
    return account.error ? (
      <Problem error={account.error} />
    ) : (
      <Empty loading>Reading your account.</Empty>
    )
  }
  if (!data.accounts) {
    return (
      <div className="s-page">
        <PageHead crumbs={[{ href: '#/', text: 'Review queue' }]} title="Your account" />
        <Panel label="AI keys">
          This Sieve has no login and no accounts. Its API keys are in the <code>.env</code> file.
        </Panel>
      </div>
    )
  }
  return (
    <div className="s-page">
      <PageHead
        crumbs={[{ href: '#/', text: 'Review queue' }]}
        title="Your account"
        meta={`${data.email ? `${data.email}. ` : ''}Only you see your scans, findings, reports, repositories and analyzers.`}
        right={data.sign_out_url && <Button href={data.sign_out_url}>Sign out</Button>}
      />
      <div className="s-cols">
        <div className="s-main">
          <Panel label="AI keys" flush>
            <ul className="s-plugins">
              {data.providers.map((provider) => (
                <Provider key={provider.name} provider={provider} reload={account.reload} />
              ))}
            </ul>
          </Panel>
        </div>
        <div className="s-rail">
          <Panel label="Triage" flush>
            <div className="s-start">
              <p>{whoTriages(data.triage_models)}</p>
              <p className="s-hint">
                Triage sends the code around each finding to the provider whose key you connect, and
                the provider bills you for it. The two models of our evaluation cost less than
                US$0.005 for each finding, and a run stops before it spends more than US$0.20 for
                each.
              </p>
              <p className="s-hint">
                Your key is encrypted before it is stored. Only the worker, which calls the provider,
                can open it, and nobody can read it back here.
              </p>
            </div>
          </Panel>
        </div>
      </div>
    </div>
  )
}

function whoTriages(models) {
  if (models.length === 0) {
    return 'No key is connected. Your scans run, but their findings get no AI verdicts.'
  }
  if (models.length === 1) return `${models[0]} triages your scans.`
  return `${models[0]} triages your scans, and ${models[1]} decides what it is unsure about.`
}

function Provider({ provider, reload }) {
  const [open, setOpen] = useState(false)
  const [key, setKey] = useState('')
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState(null)

  async function send(path, body) {
    setBusy(true)
    setProblem(null)
    try {
      await postJson(path, body)
      setKey('')
      setOpen(false)
      reload()
    } catch (error) {
      setProblem(error)
    }
    setBusy(false)
  }

  function save(event) {
    event.preventDefault()
    if (key.trim() && !busy) send('/account/keys', { provider: provider.name, key: key.trim() })
  }

  return (
    <li>
      <div className="s-key">
        <span className="s-opt-t">{provider.label}</span>
        <span className="s-opt-why">
          {provider.model}
          {provider.evaluated ? ', measured in our evaluation' : ', not measured in our evaluation'}
        </span>
      </div>
      <div className="s-ends">
        {provider.key && (
          <>
            <span>
              connected, ends in <span className="mono">{provider.key.ending}</span>, saved{' '}
              {when(provider.key.saved_at)}
            </span>
            <ToolButton
              disabled={busy}
              aria-label={`Remove the ${provider.label} key`}
              onClick={() => send('/account/keys/remove', { provider: provider.name })}
            >
              Remove
            </ToolButton>
          </>
        )}
        {!open && (
          <ToolButton
            aria-label={`${provider.key ? 'Replace' : 'Connect'} the ${provider.label} key`}
            onClick={() => {
              setProblem(null)
              setOpen(true)
            }}
          >
            {provider.key ? 'Replace' : 'Connect'}
          </ToolButton>
        )}
      </div>
      {problem && !open && (
        <div className="s-keyform">
          <Problem error={problem} />
        </div>
      )}
      {open && (
        <form className="s-start s-keyform" onSubmit={save}>
          <Field label={`${provider.label} API key`} hint={KEY_HINTS[provider.name]}>
            {/* The browser must not offer to save it as this site's password. */}
            <input
              className="input mono"
              type="password"
              value={key}
              onChange={(event) => setKey(event.target.value)}
              autoComplete="off"
              data-1p-ignore
              data-lpignore="true"
              autoFocus
              maxLength={500}
              spellCheck={false}
            />
          </Field>
          {problem && <Problem error={problem} />}
          <div className="s-row">
            <Button type="submit" variant="primary" disabled={!key.trim() || busy} busy={busy}>
              Connect
            </Button>
            <Button
              type="button"
              onClick={() => {
                setKey('')
                setProblem(null)
                setOpen(false)
              }}
            >
              Cancel
            </Button>
          </div>
        </form>
      )}
    </li>
  )
}
