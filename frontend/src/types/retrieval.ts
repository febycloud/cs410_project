export type ModelId = 'tfidf' | 'bm25' | 'minilm'
export type TopK = 1 | 3 | 5
export const MODEL_NAMES: Record<ModelId, string> = { tfidf: 'TF-IDF', bm25: 'BM25', minilm: 'MiniLM' }

export interface SearchRequest {
  query: string
  model: ModelId
  top_k: TopK
}

export interface CWEResult {
  rank: number
  cwe_id: string
  name: string
  score: number
}

export interface SearchResponse {
  input_type: 'cve_id' | 'natural_language'
  original_query: string
  resolved_query: string
  cve_id: string | null
  model: ModelId
  top_k: number
  results: CWEResult[]
}
