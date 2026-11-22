# CVE-to-CWE WebApp

React, TypeScript, Vite, and standard CSS. FastAPI resolves CVE IDs and performs retrieval; the browser sends `POST /search` requests only.

## Setup

Use Node.js 20.19+ or 22.12+ and npm. From this directory:

```bash
npm ci
cp .env.example .env.local
npm run dev
```

Open `http://127.0.0.1:5173`. Start FastAPI separately from the repository root:

```bash
uvicorn src.api.main:app --host 127.0.0.1 --port 8000
```

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `VITE_API_BASE_URL` | `/api` | Browser API prefix, compiled into the bundle. |
| `API_PROXY_TARGET` | `http://127.0.0.1:8000` | Vite development server's backend target; `/api` is stripped. |

Restart Vite after changing configuration. For remote VM access, use an SSH tunnel or point the development proxy at an accessible API. No public IP is hardcoded. Do not place secrets in Vite environment variables.

## Scripts

```bash
npm run typecheck  # TypeScript without emitting files
npm test           # Synthetic API contract and error checks
npm run build      # TypeScript check and Vite production build
npm run preview    # Inspect static build locally
```

Production output is `dist/`. Production hosting must route `/api/*` to FastAPI and strip `/api`; Vite's development proxy is not included in the build or preview. For separate origins, build with the correct HTTPS `VITE_API_BASE_URL` and configure an explicit allowed origin in FastAPI CORS before using that mode.

## Interface and contract

The form defaults to TF-IDF and Top 5. It also offers BM25, MiniLM, Top 1, and Top 3. Empty inputs are rejected locally; CVE format and lookup behavior belong to the backend. Results show the backend-resolved description, model, ordered CWE IDs/names, and raw scores. Scores are not probabilities or comparable across models.

`src/services/api.ts` owns fetch, a two-minute timeout, safe HTTP error messages, and runtime response validation. `src/types/retrieval.ts` matches FastAPI's `SearchRequest`, `SearchResponse`, and `CWERecord`. No retrieval results are hardcoded.

## VM acceptance checks

Test a locally available CVE ID, natural-language query, missing/malformed CVE, empty input, all three models, Top 1/3/5, backend outage, and first model load. Verify keyboard use and narrow screens. Actual production retrieval requires `/home/data` on the VM; a successful frontend build alone does not validate that data or deployment.
