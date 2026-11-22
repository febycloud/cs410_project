import type { CWEResult } from '../types/retrieval'

export function ResultCard({ result }: { result: CWEResult }) {
  return <li className="result-card">
    <span className="rank" aria-label={`Rank ${result.rank}`}>{String(result.rank).padStart(2, '0')}</span>
    <div className="result-title"><a href={`https://cwe.mitre.org/data/definitions/${result.cwe_id.slice(4)}.html`} target="_blank" rel="noreferrer">{result.cwe_id}<span className="sr-only"> (opens in a new tab)</span></a><h3>{result.name}</h3></div>
    <div className="score"><span>Relevance score</span><strong>{result.score.toFixed(4)}</strong></div>
  </li>
}
