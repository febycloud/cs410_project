# Finding CWE Categories from CVE Reports

UIUC CS410 · Fall 2026 · Target completion: **December 1, 2026**

A retrieval tool for students, developers, and security researchers exploring how vulnerability reports relate to Common Weakness Enumeration (CWE) categories. Enter a locally available CVE ID or a natural-language vulnerability description to receive ranked CWE IDs, names, positions, and relevance scores.

## Features and architecture

- CVE ID lookup from the processed local NVD dataset; no external NVD API calls.
- Natural-language search using TF-IDF with cosine similarity, BM25, or pretrained `sentence-transformers/all-MiniLM-L6-v2`.
- All models search the same Top 50 CWE definitions using their `search_text`. No MiniLM fine-tuning has been performed.
- React + TypeScript WebApp using Material UI for model selection, Top 1/3/5 results, resolved descriptions, loading states, and errors.
- Model scores are raw relevance scores, not probabilities, and are not directly comparable between models.

```text
React + TypeScript (Vite)
  → POST /search (via /api development proxy)
  → FastAPI: resolve local CVE ID or use submitted description
  → TF-IDF / BM25 / MiniLM
  → Top-50 CWE corpus → ranked JSON results
```

The frontend does not resolve CVEs or implement retrieval. FastAPI owns that behavior.

## Repository structure

```text
frontend/
  src/components/       SearchForm, ModelSelector, ResultsList, ResultCard
  src/services/api.ts   HTTP client and runtime response validation
  src/types/retrieval.ts
  src/App.tsx, main.tsx
  .env.example, index.html, package.json, tsconfig.json, vite.config.ts
  README.md
src/
  api/main.py           FastAPI entry point and local CVE resolution
  models/               Three retrievers and shared query preprocessing
  data/                 Cleaning, dataset construction, grouped split, validation
  evaluation/           Metrics and three-model evaluation
docs/                   Data cleaning, leakage analysis, model documentation
SETUP.md                Original Debian VM setup notes
```

## Dataset and leakage policy

Sources: NVD CVE records for 2023–2025 and the MITRE CWE Comprehensive View. Initial cleaning produced 92,935 CVEs, 632 unique CWE mappings, and 969 CWE definitions. After alignment, the full pair dataset contains 92,793 CVEs across 610 classes; Top 25 contains 66,369 records and Top 50 contains 77,711.

The official grouped split contains 62,168 training records and 15,543 test records across exactly 50 CWE classes, with no overlapping CVE IDs. Template groups stay on one side of the split. Explicit CWE identifiers are removed from retrieval queries; official CWE names are flagged rather than rewritten using labels. Compare models on **`leak_flag == 0`**, the 13,915-query clean test subset; full-test results provide a reference.

This checkout includes processed CSVs under `data/processed/`, including the three files needed for search. The Debian VM also keeps this fuller data layout:

```text
/home/data/
├── raw/
│   ├── cwe/CWE_comprehensive_view.csv
│   └── nvd/nvdcve-2.0-{2023,2024,2025}.json
├── processed/
│   ├── cve_clean.csv
│   ├── cwe_clean.csv
│   ├── cve_cwe_pairs.csv
│   ├── cve_cwe_top25.csv
│   ├── cve_cwe_top50.csv
│   ├── train.csv
│   └── test.csv
├── flagged_data/
│   ├── v1_train.csv
│   └── v1_test.csv
├── embeddings/minilm/
│   ├── cwe_embeddings.npy
│   └── cwe_metadata.csv
└── results/
    ├── {tfidf,bm25,minilm}_metrics.csv
    ├── {tfidf,bm25,minilm}_predictions.csv
    ├── model_comparison.csv
    ├── cwe_distribution.csv
    └── dataset_summary.txt
```

Both deployment scripts honor `DATA_ROOT` when set. Otherwise, they use the repository's `data/` if `data/processed/` exists and fall back to `/home/data`. Running the API or data scripts directly defaults to `/home/data`. Search uses `processed/cve_clean.csv`, `processed/cwe_clean.csv`, and `processed/cve_cwe_top50.csv`. The official train/test split is for evaluation, and the v1 files are historical references.

## Environment setup

Backend environment tested by the project team: Debian 13, Python 3.13, virtual environment. Run from the repository root:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

`requirements.txt` lists the backend libraries. Additional data-tool packages and the original VM configuration are documented in [SETUP.md](SETUP.md). For the combined deployment below, the script runs the Python setup for you.

Install Node.js 20.19+ or 22.12+ and npm on the machine that runs Vite. `npm ci` installs the versions in `frontend/package-lock.json`, including Material UI. A VM that runs only FastAPI needs the Python environment above.

```bash
cd frontend
npm ci
```

The defaults work when Vite and FastAPI can reach each other on loopback. Copy `.env.example` to `.env.local` if you need to customize the connection.

## Build and start both

From the repository root, with Python 3.13 and Node.js/npm available, choose one launcher:

- **CPU VM, Linux/WSL without CUDA, or macOS:** Run `bash deploy_cpu.sh`. On Linux and WSL, it installs PyTorch from the CPU wheel index if PyTorch is missing. On macOS, it uses the normal Python package index.
- **Linux/WSL with a CUDA-ready NVIDIA GPU:** Run `bash deploy_nvdia.sh` (the filename is spelled `nvdia`). It installs from `requirements.txt` using pip's normal package index. It leaves driver setup and CUDA compatibility to the host environment.

Both launchers reuse an existing PyTorch installation. If switching between CPU and CUDA builds, use a fresh virtual environment and point `BACKEND_PYTHON` to its Python executable. MiniLM selects CUDA when available, then Apple MPS when available, then CPU.

The launchers check the three required search CSVs before installing dependencies. On a CPU VM, run `DATA_ROOT=/home/data bash deploy_cpu.sh` to use the VM's data and existing MiniLM embeddings.

On the first MiniLM search, the backend loads the pretrained encoder from its existing model cache or downloads it, then saves a reusable bundle with weights, tokenizer, and configuration under `src/weights/all-MiniLM-L6-v2/`. Later starts load that directory directly without contacting the model hub. Copy the whole directory to the same place in another checkout to reuse it. If you saved a bundle using the previous path, you can copy it from `$DATA_ROOT/models/minilm/all-MiniLM-L6-v2/`. The backend stores generated CWE vectors separately under `$DATA_ROOT/embeddings/minilm/`.

TF-IDF and BM25 save their fitted search indexes to `src/weights/tfidf.json` and `src/weights/bm25.json` on first use. Later starts reuse those files when the ordered CWE corpus and index library version match. The processed CSVs are still required to load the candidate definitions and resolve CVE IDs.

Both scripts create `.venv` if needed, install the backend and locked frontend dependencies, build the React app, and start Uvicorn. The CPU launcher skips dependency installation and the frontend build when their inputs are unchanged. Use `DEPLOY_FORCE=1 bash deploy_cpu.sh` to rerun setup and rebuild. The first setup may take a while because PyTorch is a large download. On Debian or Ubuntu, Python may also need the `python3-venv` package.

On Windows, run the script inside WSL. In VS Code, open the project in a WSL window and use its integrated terminal. Install or activate Node.js and npm inside that WSL distribution, then confirm both with `node --version` and `npm --version` in the same terminal. If the terminal connects to the Debian VM over SSH, check both commands on the VM.

One server serves the UI at `http://127.0.0.1:8000/` and FastAPI under `/api`, including `/api/health` and `/api/docs`. Keep the terminal open and press Ctrl+C to stop both.

From your laptop, run `ssh -N -L 8000:127.0.0.1:8000 user@your-vm-host` and open `http://127.0.0.1:8000/` in your browser. If port 8000 is in use on the VM, start with `PORT=8080 bash deploy_cpu.sh` and change the remote port in the tunnel to 8080. Set `BACKEND_PYTHON` to the Python executable if your virtual environment lives outside `.venv`.

## Keep the app running on the VM

After building the frontend and installing dependencies with the appropriate launcher, stop any foreground copy with Ctrl+C. On the Debian VM, run this from the project directory as your regular user:

```bash
bash install-service.sh
```

The installer uses sudo to enable and start `cve-cwe.service`. It runs the app on `127.0.0.1:8000` for the existing Caddy reverse proxy, starts it at boot, and restarts it after a failure. If you use a different data directory or Python environment, set `DATA_ROOT` or `BACKEND_PYTHON` to its absolute path. The defaults are `/home/data` and the project's `.venv/bin/python`.

Make sure your existing Caddy service also starts at boot:

```bash
sudo systemctl enable --now caddy
```

Once the installer reports that the app is running, close VS Code or disconnect SSH and test the public link. To inspect the app later, use `sudo systemctl status cve-cwe --no-pager` or `sudo journalctl -u cve-cwe -n 50 --no-pager`.

## Run the backend separately

From the repository root with the virtual environment active and production data available:

```bash
uvicorn src.api.main:app --host 127.0.0.1 --port 8000
```

Open `/docs` for OpenAPI documentation. Other endpoints: `GET /`, `GET /health`, `GET /models`, and `POST /search`. `/health` checks process liveness; it does not preload models or verify production data. Models initialize on first use, so the first search may take longer.

Keep loopback binding behind a reverse proxy or SSH tunnel. Use `--host 0.0.0.0` only when intentionally allowing network access and configure firewall/TLS accordingly.

## Run the frontend for development

In a second terminal:

```bash
cd frontend
npm run dev
```

Open `http://127.0.0.1:5173`. `VITE_API_BASE_URL=/api` sends browser requests to Vite; Vite forwards `/api/search` to `http://127.0.0.1:8000/search`. `API_PROXY_TARGET` changes that server-side target. No backend CORS change is needed for this same-origin development setup.

### Access the VM from your laptop

Run the matching SSH command on your laptop and keep that terminal open. Replace `user@your-vm-host` with your SSH login.

- **FastAPI and Vite both run on the VM.** Run `ssh -N -L 5173:127.0.0.1:5173 user@your-vm-host`. Vite forwards search requests to FastAPI on the VM.
- **FastAPI runs on the VM and Vite runs on your laptop.** Run `ssh -N -L 8000:127.0.0.1:8000 user@your-vm-host`. Start Vite on your laptop after opening the tunnel.

Open `http://127.0.0.1:5173` in your laptop browser in either setup.

### Frontend checks

```bash
npm run typecheck
npm test
npm run build
npm run preview
```

`build` writes static files to `frontend/dist/`. `preview` serves those files locally and uses the Vite proxy settings by default. For deployment, serve `dist/` and route `/api/*` to FastAPI while stripping `/api`. For a separate API origin, set `VITE_API_BASE_URL` to its HTTPS URL at build time and configure the exact frontend origin in FastAPI CORS. Vite variables are public build-time values. See [frontend/README.md](frontend/README.md).

For a demo using the VM dataset, search for `CVE-2023-0015` and check that the app displays its resolved description. Then try a plain-language query and switch models and Top-K settings. This checks the search flow and the returned ranking format. The evaluation below measures model quality across the test set.

## API examples

With the combined app running through either deployment script or `cve-cwe.service`, send requests to `/api/search`. If you start FastAPI by itself with `uvicorn src.api.main:app`, use `/search`.

```bash
curl -X POST http://127.0.0.1:8000/api/search \
  -H 'Content-Type: application/json' \
  -d '{"query":"CVE-2023-0015","model":"tfidf","top_k":5}'

curl -X POST http://127.0.0.1:8000/api/search \
  -H 'Content-Type: application/json' \
  -d '{"query":"Unsanitized user input is inserted into a SQL query.","model":"minilm","top_k":5}'
```

Responses contain `input_type` (`cve_id` or `natural_language`), `original_query`, `resolved_query`, nullable `cve_id`, `model`, `top_k`, and `results`. Each result has `rank`, `cwe_id`, `name`, and numeric `score`. The UI offers Top 1/3/5; the backend accepts integer `top_k` values from 1 to 10.

Malformed standalone CVE IDs and empty queries return 400; unavailable local CVEs return 404; invalid request fields return 422; unavailable model/data resources return 503; retrieval failures return 500. The UI maps these to safe messages and validates successful response fields before rendering. A ranking error is a model limitation, not an HTTP integration failure.

## Verified evaluation results

These results are from the team's VM evaluation. The primary comparison uses **13,915 queries with `leak_flag == 0`**. An official CWE name in a description can directly match the candidate text and inflate scores, particularly for lexical retrieval.

Each query has one reference CWE. Recall@K measures whether it appears in the first K results, while MRR and nDCG reward higher placements. The evaluation requests five results per query, so the reported MRR gives zero credit to a match outside the returned five. The WebApp's relevance scores are on each model's own scale.

| Model | Recall@1 | Recall@3 | Recall@5 | MRR | nDCG@5 |
|---|---:|---:|---:|---:|---:|
| TF-IDF | 0.616673 | 0.741861 | 0.789436 | 0.682228 | 0.709027 |
| BM25 | 0.419763 | 0.575207 | 0.655839 | 0.507136 | 0.544148 |
| MiniLM | 0.444916 | 0.597413 | 0.679986 | 0.530485 | 0.567641 |

Full test reference (15,543 queries):

| Model | Recall@1 |
|---|---:|
| TF-IDF | 0.656180 |
| BM25 | 0.478222 |
| MiniLM | 0.499775 |

TF-IDF currently performs best. Higher full-test scores illustrate the effect of label leakage. Existing results remain under `/home/data/results/`; they are not recomputed during frontend setup.

### Reproduce the evaluation from a fresh clone

Use Python 3.13 with `venv` and `pip`. This is a Python-only workflow. The checkout includes the test split, the CWE definitions, the Top-50 candidate list, and the pretrained MiniLM bundle. The first setup needs internet access to install Python packages.

```bash
git clone https://github.com/febycloud/cs410_project.git
cd cs410_project
python3 --version  # Confirm this is Python 3.13
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
DATA_ROOT="$PWD/data" python -m src.evaluation.evaluate_baselines
```

Run the commands from the repository root under Bash on macOS, Linux, or WSL. The evaluator reads `data/processed/test.csv`, `cwe_clean.csv`, and `cve_cwe_top50.csv` from the bundled `data/processed/` directory. It runs TF-IDF, BM25, and MiniLM on the same **15,543** test queries and reports both the full set (`all`) and the **13,915** rows with `leak_flag == 0` (`clean`). Use the `clean` rows for the primary comparison. MiniLM loads the bundled weights and may take several minutes on CPU.

Start with `data/results/model_comparison.csv`. The evaluator also saves a metrics CSV and a predictions CSV for each model in `data/results/`. These files are regenerated when you rerun the evaluation.

## Data pipeline reference

Use these commands when rebuilding the datasets from the raw files on the VM. To evaluate the bundled split, follow the fresh-clone instructions above.

```bash
python -m src.data.process_cwe
python -m src.data.process_cve
python -m src.data.build_dataset
python -m src.data.validate_step2
# Only when intentionally regenerating the official grouped split:
python -m src.data.split_dataset
```

Further details: [data cleaning](docs/data_cleaning.md), [leakage analysis](docs/data_leakage_findings.md), [model documentation](docs/model_training.md), and [historical migration notes](docs/v2_changes.md).

## Current progress and remaining delivery work

As of December 1, 2026, the app is deployed on a Debian Vultr VM. Caddy forwards public HTTP requests to the app, and `cve-cwe.service` starts it at boot. The live URL is shared in the course submission materials.

Completed work includes dataset preparation, leakage controls, evaluation of TF-IDF, BM25, and MiniLM, and the Material UI search interface. Local checks passed for the frontend build, API contract, and ranked results from all three retrievers for `CVE-2023-0015`. MiniLM loaded the saved model with Hugging Face offline. The public homepage and `/api/health` both returned HTTP 200 from outside the VM.

Final delivery checklist:

- Open the public link after disconnecting SSH. Run a CVE ID search and a description search in the browser, and try all three models.
- Submit the public URL and repository link along with any required presentation or demo materials.
- Keep the VM, Caddy, and `cve-cwe.service` running throughout the grading period.
