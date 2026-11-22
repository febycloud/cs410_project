import { useState } from 'react'
import { SearchForm } from './components/SearchForm'
import { ResultsList } from './components/ResultsList'
import { searchCWE } from './services/api'
import type { SearchRequest, SearchResponse } from './types/retrieval'
import './App.css'

export default function App() {
  const [response, setResponse] = useState<SearchResponse | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  async function search(request: SearchRequest) {
    if (loading) return
    setLoading(true); setError(''); setResponse(null)
    try { setResponse(await searchCWE(request)) }
    catch (error) { setError(error instanceof Error ? error.message : 'Search failed. Please try again.') }
    finally { setLoading(false) }
  }
  return <>
    <header className="site-header"><div className="brand"><span className="brand-icon" aria-hidden="true">⌘</span> CVE <span className="muted">/</span> CWE</div><span className="course">UIUC CS410 · Fall 2026</span></header>
    <main>
      <section className="intro"><p className="eyebrow">Vulnerability research workspace</p><h1>From vulnerability report<br />to weakness category.</h1><p className="lead">Search a CVE or describe a software vulnerability to discover relevant CWE categories with lexical and semantic retrieval.</p><div className="tags"><span>50 CWE candidates</span><span>3 retrieval models</span><span>Local CVE lookup</span></div></section>
      <SearchForm loading={loading} onSearch={search} />
      <div aria-live="polite" role="status">{loading && <p className="loading">Searching the CWE corpus… First-time model loading may take a moment.</p>}</div>
      {error && <div className="error error-panel" role="alert"><strong>Search could not be completed</strong><p>{error}</p></div>}
      {response && <ResultsList response={response} />}
      {!loading && !error && !response && <section className="empty-state"><span aria-hidden="true">⌕</span><h2>Start with a report</h2><p>Your ranked results and the resolved vulnerability description will appear here.</p></section>}
    </main>
    <footer>Finding CWE Categories from CVE Reports <span>CS410 research prototype · Review retrieved categories before use.</span></footer>
  </>
}
