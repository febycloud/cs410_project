import type { CWEResult, SearchRequest, SearchResponse } from '../types/retrieval'

export class ApiError extends Error {
  constructor(message: string, public readonly status?: number) { super(message) }
}

const baseUrl = (import.meta.env.VITE_API_BASE_URL || '/api').replace(/\/$/, '')
const object = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null

function isResult(value: unknown): value is CWEResult {
  return object(value) && Number.isInteger(value.rank) && Number(value.rank) > 0
    && typeof value.cwe_id === 'string' && /^CWE-\d+$/.test(value.cwe_id)
    && typeof value.name === 'string' && value.name.trim().length > 0
    && typeof value.score === 'number' && Number.isFinite(value.score)
}

export function parseSearchResponse(value: unknown, request: SearchRequest): SearchResponse {
  // Check the server payload at runtime before rendering links and scores.
  if (!object(value) || !['cve_id', 'natural_language'].includes(String(value.input_type))
    || typeof value.original_query !== 'string' || typeof value.resolved_query !== 'string'
    || !value.resolved_query.trim() || value.model !== request.model || value.top_k !== request.top_k
    || !(value.cve_id === null || typeof value.cve_id === 'string')
    || (value.input_type === 'cve_id' && (typeof value.cve_id !== 'string' || !/^CVE-\d{4}-\d{4,}$/.test(value.cve_id)))
    || !Array.isArray(value.results) || value.results.length > request.top_k
    || !value.results.every(isResult)) {
    throw new ApiError('The server returned an invalid response. Please try again or contact the project team.')
  }
  const results = [...value.results].sort((a, b) => a.rank - b.rank)
  if (results.some((result, i) => result.rank !== i + 1)
    || new Set(results.map((result) => result.cwe_id)).size !== results.length) {
    throw new ApiError('The server returned an invalid ranking. Please try again.')
  }
  return { ...value, results } as SearchResponse
}

export async function searchCWE(request: SearchRequest): Promise<SearchResponse> {
  const controller = new AbortController()
  const timeout = setTimeout(() => controller.abort(), 120_000)
  try {
    const response = await fetch(`${baseUrl}/search`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(request),
      signal: controller.signal,
    })
    if (!response.ok) {
      // Map HTTP status to safe messages; never render internal exception details.
      const messages: Record<number, string> = {
        400: 'Check your query. Use a CVE ID such as CVE-2023-0015 or a vulnerability description with useful text.',
        404: 'This CVE ID was not found in the local dataset. Try its vulnerability description instead.',
        422: 'The request is invalid. Check your query, model, and result count.',
        503: 'The selected model or local dataset is temporarily unavailable. Please try again later.',
      }
      throw new ApiError(messages[response.status] || 'Retrieval failed on the server. Please try again later.', response.status)
    }
    let data: unknown
    try { data = await response.json() } catch { throw new ApiError('The server returned an invalid response. Please try again.') }
    return parseSearchResponse(data, request)
  } catch (error) {
    if (error instanceof ApiError) throw error
    if (controller.signal.aborted) throw new ApiError('The search timed out. The model may still be loading; please try again.')
    throw new ApiError('Cannot reach the backend. Check that the API is running and your connection is available.')
  } finally { clearTimeout(timeout) }
}
