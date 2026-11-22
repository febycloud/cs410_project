import { MODEL_NAMES, type SearchResponse } from '../types/retrieval'
import { ResultCard } from './ResultCard'

export function ResultsList({ response }: { response: SearchResponse }) {
  return <section className="results" aria-labelledby="results-title">
    <div className="section-heading"><h2 id="results-title">Ranked CWE categories</h2><span className="badge">{MODEL_NAMES[response.model]} · Top {response.top_k}</span></div>
    <div className="resolved"><span className="eyebrow">{response.input_type === 'cve_id' ? `Resolved report · ${response.cve_id}` : 'Submitted description'}</span><p>{response.resolved_query}</p></div>
    <p className="hint">Scores indicate relevance within this model. They are not probabilities and cannot be compared directly across models.</p>
    {response.results.length ? <ol className="result-list">{response.results.map((result) => <ResultCard key={result.cwe_id} result={result} />)}</ol> : <p>No categories were returned. Try a more detailed vulnerability description.</p>}
  </section>
}
