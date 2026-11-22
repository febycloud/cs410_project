import assert from 'node:assert/strict'
import { createServer } from 'vite'

// Synthetic HTTP fixtures only: no production dataset or model is loaded.
const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false } })
const originalFetch = globalThis.fetch
try {
  const { searchCWE, parseSearchResponse, ApiError } = await server.ssrLoadModule('/src/services/api.ts')
  const request = { query: 'A test report', model: 'tfidf', top_k: 1 }
  const payload = {
    input_type: 'natural_language', original_query: request.query,
    resolved_query: request.query, cve_id: null, model: 'tfidf', top_k: 1,
    results: [{ rank: 1, cwe_id: 'CWE-22', name: 'Test definition', score: 0.5 }],
  }
  assert.equal(parseSearchResponse(payload, request).results[0].score, 0.5)
  for (const invalid of [null, {}, { ...payload, model: 'bm25' },
    { ...payload, results: [{ ...payload.results[0], score: '0.5' }] },
    { ...payload, results: [{ ...payload.results[0], rank: 2 }] }]) {
    assert.throws(() => parseSearchResponse(invalid, request), ApiError)
  }
  globalThis.fetch = async (url, options) => {
    assert.equal(url, '/api/search')
    assert.equal(options.method, 'POST')
    assert.deepEqual(JSON.parse(options.body), request)
    return Response.json(payload)
  }
  assert.equal((await searchCWE(request)).model, 'tfidf')
  for (const status of [400, 404, 422, 500, 503]) {
    globalThis.fetch = async () => Response.json({ detail: 'INTERNAL SECRET' }, { status })
    await assert.rejects(searchCWE(request), (error) => error.status === status && !error.message.includes('INTERNAL SECRET'))
  }
  globalThis.fetch = async () => { throw new TypeError('Failed to fetch') }
  await assert.rejects(searchCWE(request), /Cannot reach the backend/)
  globalThis.fetch = async () => new Response('<html>proxy error</html>')
  await assert.rejects(searchCWE(request), /invalid response/)
  console.log('API contract, request, HTTP error, network error, and invalid-response checks passed.')
} finally {
  globalThis.fetch = originalFetch
  await server.close()
}
