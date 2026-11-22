import { useState, type FormEvent } from 'react'
import type { ModelId, SearchRequest, TopK } from '../types/retrieval'
import { ModelSelector } from './ModelSelector'

export function SearchForm({ loading, onSearch }: { loading: boolean; onSearch: (request: SearchRequest) => void }) {
  const [query, setQuery] = useState('')
  const [model, setModel] = useState<ModelId>('tfidf')
  const [topK, setTopK] = useState<TopK>(5)
  const [error, setError] = useState('')
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!query.trim()) { setError('Enter a CVE ID or vulnerability description.'); return }
    setError('')
    onSearch({ query: query.trim(), model, top_k: topK })
  }
  return <form onSubmit={submit} className="search-panel" aria-busy={loading}>
    <fieldset disabled={loading}>
      <label htmlFor="query">CVE ID or vulnerability description</label>
      <textarea id="query" value={query} onChange={(event) => { setQuery(event.target.value); setError('') }}
        placeholder="CVE-2023-0015, or describe how the vulnerability works…" rows={5}
        aria-describedby={error ? 'query-hint query-error' : 'query-hint'} aria-invalid={!!error} />
      <p id="query-hint" className="hint">CVE IDs are resolved from the local NVD dataset. You can also paste a report in plain language.</p>
      {error && <p id="query-error" role="alert" className="error">{error}</p>}
      <div className="controls">
        <ModelSelector value={model} onChange={setModel} />
        <label htmlFor="top-k">Results
          <select id="top-k" value={topK} onChange={(event) => setTopK(Number(event.target.value) as TopK)}>
            {[1, 3, 5].map((k) => <option key={k} value={k}>Top {k}</option>)}
          </select>
        </label>
        <button type="submit">{loading ? 'Searching…' : 'Find CWE categories'}</button>
      </div>
    </fieldset>
  </form>
}
