# Finding CWE Categories from CVE Reports

UIUC CS410 · Fall 2026 · Fei Yun, Yiyang Huang

This is a retrieval tool for students, developers and security researchers. It shows how vulnerability reports relate to Common Weakness Enumeration (CWE) categories. Enter a CVE ID that is in the local dataset, or describe a vulnerability in plain language. The tool returns ranked CWE IDs with their names, positions and relevance scores.

## Easy deploy and use

One launcher script sets up the backend, builds the frontend and starts the whole app.

### Prerequisites

- Python 3.13. On Debian or Ubuntu, you may also need the `python3-venv` package.
- Node.js 20.19+ or 22.12+, and npm.
- The three search CSVs in `processed/`: `cve_clean.csv`, `cwe_clean.csv` and `cve_cwe_top50.csv`. This checkout already includes them under `data/processed/`.

### Choose a launcher

Run one of these from the repository root:

| Machine | Command |
|---|---|
| CPU VM, Linux/WSL without CUDA, or macOS | `bash deploy_cpu.sh` |
| Linux/WSL with a CUDA-ready NVIDIA GPU | `bash deploy_nvidia.sh` |

- **`deploy_cpu.sh`**: If PyTorch is missing, it installs the CPU build from the CPU wheel index on Linux and WSL. On macOS, it uses the normal Python package index.
- **`deploy_nvidia.sh`**: It installs from `requirements.txt` using pip's normal package index. Driver setup and CUDA compatibility are left to the host.

Each script does the following:

1. Checks that the three search CSVs exist, before installing anything.
2. Creates `.venv` if needed and installs the backend dependencies.
3. Installs the locked frontend dependencies and builds the React app.
4. Starts Uvicorn, which serves both the UI and the API.

The first setup can take a while because PyTorch is a large download. The CPU launcher skips installing dependencies and rebuilding the frontend when their inputs have not changed. To force a full setup and rebuild, run `DEPLOY_FORCE=1 bash deploy_cpu.sh`.

### Useful options

| Variable | Purpose | Example |
|---|---|---|
| `DATA_ROOT` | Use a different data directory | `DATA_ROOT=/home/data bash deploy_cpu.sh` |
| `PORT` | Serve on a port other than 8000 | `PORT=8080 bash deploy_cpu.sh` |
| `BACKEND_PYTHON` | Use a Python outside `.venv` | `BACKEND_PYTHON=/path/to/venv/bin/python bash deploy_cpu.sh` |
| `DEPLOY_FORCE` | Rerun setup and rebuild (CPU launcher) | `DEPLOY_FORCE=1 bash deploy_cpu.sh` |

If `DATA_ROOT` is not set, the scripts use the repository's `data/` folder when `data/processed/` exists, and `/home/data` otherwise. On the CPU VM, run `DATA_ROOT=/home/data bash deploy_cpu.sh` to use the VM's data and its existing MiniLM embeddings.

Both launchers reuse PyTorch if it is already installed. To switch between the CPU and CUDA builds, create a fresh virtual environment and point `BACKEND_PYTHON` to its Python executable.

### Open the app

When the launcher is running, open:

- UI: `http://127.0.0.1:8000/`
- API health check: `http://127.0.0.1:8000/api/health`
- API documentation: `http://127.0.0.1:8000/api/docs`

Keep the terminal open. Press Ctrl+C to stop the app.

**From your laptop, when the app runs on a VM:** run `ssh -N -L 8000:127.0.0.1:8000 user@your-vm-host`, then open `http://127.0.0.1:8000/` in your browser. If you started the app with a different `PORT`, use that port in the tunnel.

**On Windows:** run the launcher inside WSL. In VS Code, open the project in a WSL window and use its integrated terminal. Install or activate Node.js and npm inside that WSL distribution, then check both with `node --version` and `npm --version`. If the terminal is connected to the Debian VM over SSH, run those checks on the VM.

To check that everything works, search for `CVE-2023-0015` and then a plain-language description. See [How to use the website](#how-to-use-the-website) for a full walkthrough.

### Keep the app running on the VM

To keep the app running after you disconnect, first run the right launcher once so the dependencies are installed and the frontend is built. Then stop it with Ctrl+C. On the Debian VM, run this from the project directory as your regular user:

```bash
bash install-service.sh
```

The installer uses sudo to enable and start `cve-cwe.service`. The service runs the app on `127.0.0.1:8000` behind the existing Caddy reverse proxy. It starts at boot and restarts after a failure. The defaults are `/home/data` for `DATA_ROOT` and the project's `.venv/bin/python` for `BACKEND_PYTHON`. To use something else, set either variable to an absolute path.

Make sure Caddy also starts at boot:

```bash
sudo systemctl enable --now caddy
```

When the installer reports that the app is running, you can close VS Code or disconnect SSH and test the public link. To check on the app later, run:

```bash
sudo systemctl status cve-cwe --no-pager
sudo journalctl -u cve-cwe -n 50 --no-pager
```

### Model files and caches

- **MiniLM:** On the first MiniLM search, the backend loads the pretrained encoder from the existing model cache or downloads it. It then saves a reusable bundle with the weights, tokenizer and configuration under `src/weights/all-MiniLM-L6-v2/`. Later starts load that folder directly, without contacting the model hub. To reuse the bundle in another checkout, copy the whole folder to the same place. A bundle saved under the old path can be copied from `$DATA_ROOT/models/minilm/all-MiniLM-L6-v2/`. The generated CWE vectors are stored separately under `$DATA_ROOT/embeddings/minilm/`.
- **TF-IDF and BM25:** On first use, the fitted search indexes are saved to `src/weights/tfidf.json` and `src/weights/bm25.json`. Later starts reuse them when the ordered CWE corpus and the index library version still match. The processed CSVs are still needed to load the candidate definitions and resolve CVE IDs.
- **Device selection:** MiniLM uses CUDA when available, then Apple MPS, then the CPU.

## How to use the website

Open the public link from the course submission materials, or `http://127.0.0.1:8000/` if you are running the app yourself.

### The search page

![CVE to CWE Search page before a search](initialUI.png)

The page has four controls:

| Control | What it does |
|---|---|
| **CVE ID or vulnerability description** | The text box for your query. Type a CVE ID or describe a vulnerability in your own words. |
| **Retrieval model** | The ranking method: TF-IDF (default), BM25 or MiniLM. |
| **Results** | How many CWE categories to show: Top 1, Top 3 or Top 5 (default). |
| **SEARCH** | Runs the search. |

### Run a search

1. Type a query in the text box. You can use either kind of input:
   - **A CVE ID**, such as `CVE-2023-0015`. The app looks it up in the local NVD dataset, which covers CVEs published from 2023 to 2025. It does not contact the online NVD service, so CVEs outside the dataset are not found.
   - **A vulnerability description** in plain English, such as `An attacker can inject JavaScript into the comment field, and the script runs in other users' browsers.`
2. Choose a **Retrieval model**. If you are not sure, keep TF-IDF, which scored best in our evaluation.
3. Choose how many results you want under **Results**.
4. Click **SEARCH**.

The first search with each model can take longer, because the model loads on first use. Later searches are faster.

### Read the results

![Search results for a cross-site scripting description](searchedUI.png)

The results appear below the search box under **Ranked CWE categories**:

- **Model and Top-K label**: shown at the top right (for example, `TF-IDF · Top 5`), so you can see which settings produced this list.
- **Query card**: for a description, it shows **Submitted description** with your text. For a CVE ID, it shows that CVE's description from the dataset, which is the text the models actually searched with.
- **Result cards**: one per CWE category, ordered from most to least relevant. Each card shows:
  - **Rank**: the position in the list. Rank 1 is the model's best match.
  - **CWE ID**: for example `CWE-79`, shown as a link.
  - **CWE name**: the official name of the weakness, for example *Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')*.
  - **Score**: the model's relevance score. Higher means a closer match.

### Understand the scores

- Scores are raw relevance scores, not probabilities or confidence percentages. A score of 0.0745 does not mean 7.45% likely.
- Scores are only meaningful within one model's results. As the note under the results says, relevance scores are specific to the selected model. Do not compare a TF-IDF score with a BM25 or MiniLM score.
- The best answer is not always at rank 1. In the screenshot above, the description is a textbook cross-site scripting case, but TF-IDF puts CWE-79 (Cross-site Scripting) at rank 5. TF-IDF and BM25 match words, so a description with general words like "attacker" and "user" can match other CWE definitions closely. Look at the whole list, and try the other models to compare.

### Choose a model

| Model | How it ranks | When to use it |
|---|---|---|
| **TF-IDF** | Matches important words between your query and each CWE definition. | The default. It scored best overall in our evaluation. |
| **BM25** | Matches words too, with a different weighting for term frequency and text length. | To compare against TF-IDF on the same query. |
| **MiniLM** | Compares meaning using a pretrained sentence-embedding model. | When your wording differs from the official CWE wording. |

All three models search the same 50 most common CWE categories. A weakness outside those 50 cannot appear in the results.

### Example queries

| Query | Kind |
|---|---|
| `CVE-2023-0015` | CVE ID |
| `Unsanitized user input is inserted into a SQL query.` | Description |
| `An attacker can inject JavaScript into the comment field, and the script runs in other users' browsers.` | Description |
| `A request with ../ in the file parameter can read files outside the web root.` | Description |
| `Copying a long string into a fixed-size stack buffer overwrites the return address.` | Description |

### If something goes wrong

| What you see or did | What it means |
|---|---|
| A message after searching for a CVE ID | The CVE is not in the local 2023–2025 dataset, or the ID is badly formatted. Check it (for example `CVE-2023-0015`), or paste the CVE's description instead. |
| A message after clicking SEARCH with an empty box | Type a CVE ID or a description first. |
| A message that a model or data is unavailable | The server could not load the model or the data files. Try again shortly, or try another model. |
| The first search is slow | The model is loading for the first time. Wait for it to finish. |
| The results look wrong | That is a limit of the model, not an error in the app. Try rephrasing, adding detail or switching models. |

## Features and architecture

- CVE ID lookup from the processed local NVD dataset. The app makes no external NVD API calls.
- Natural-language search with TF-IDF and cosine similarity, BM25, or the pretrained `sentence-transformers/all-MiniLM-L6-v2`.
- All models search the same Top 50 CWE definitions using their `search_text`. MiniLM has not been fine-tuned.
- A React + TypeScript web app built with Material UI. It handles model selection, Top 1/3/5 results, resolved descriptions, loading states and errors.
- Scores are raw relevance scores. They are not probabilities and cannot be compared directly between models.

```text
React + TypeScript (Vite)
  → POST /search (via /api development proxy)
  → FastAPI: resolve local CVE ID or use submitted description
  → TF-IDF / BM25 / MiniLM
  → Top-50 CWE corpus → ranked JSON results
```

The frontend does not resolve CVEs or run retrieval. FastAPI handles both.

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
data/processed/         Bundled processed CSVs
deploy_cpu.sh           Launcher for CPU, Linux/WSL without CUDA, and macOS
deploy_nvidia.sh        Launcher for Linux/WSL with an NVIDIA GPU
install-service.sh      systemd service installer for the Debian VM
requirements.txt        Backend Python dependencies
initialUI.png           Screenshot of the search page
searchedUI.png          Screenshot of a search with ranked results
```

## Dataset and leakage policy

The sources are NVD CVE records for 2023–2025 and the MITRE CWE Comprehensive View. Initial cleaning produced 92,935 CVEs, 632 unique CWE mappings and 969 CWE definitions. After alignment, the full pair dataset contains 92,793 CVEs across 610 classes. The Top 25 subset contains 66,369 records and the Top 50 subset contains 77,711.

The official grouped split has 62,168 training records and 15,543 test records across exactly 50 CWE classes, with no CVE ID on both sides. Template groups stay on one side of the split. Explicit CWE identifiers are removed from retrieval queries. Official CWE names are flagged rather than rewritten using labels. Compare models on **`leak_flag == 0`**, the clean test subset of 13,915 queries. Results on the full test set are given for reference.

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

Search uses `processed/cve_clean.csv`, `processed/cwe_clean.csv` and `processed/cve_cwe_top50.csv`. The official train/test split is used for evaluation. The v1 files are kept for historical reference. Running the API or the data scripts directly, without a launcher, defaults to `/home/data`.

## Manual setup

Use this section if you want to set up and run the backend and frontend yourself instead of using a launcher.

### Backend environment

Tested by the project team on Debian 13 with Python 3.13 in a virtual environment. Run from the repository root:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

`requirements.txt` lists the backend libraries. A VM that runs only FastAPI needs only this Python environment.

### Frontend environment

Install Node.js 20.19+ or 22.12+ and npm on the machine that runs Vite. `npm ci` installs the exact versions in `frontend/package-lock.json`, including Material UI.

```bash
cd frontend
npm ci
```

The defaults work when Vite and FastAPI can reach each other on loopback. To customize the connection, copy `.env.example` to `.env.local`.

### Run the backend separately

From the repository root, with the virtual environment active and the production data available:

```bash
uvicorn src.api.main:app --host 127.0.0.1 --port 8000
```

Open `/docs` for the OpenAPI documentation. The other endpoints are `GET /`, `GET /health`, `GET /models` and `POST /search`. `/health` only checks that the process is alive. It does not preload models or check the production data. Models load on first use, so the first search may take longer.

Keep the server bound to loopback behind a reverse proxy or an SSH tunnel. Use `--host 0.0.0.0` only when you intend to allow network access, and set up a firewall and TLS to match.

### Run the frontend for development

In a second terminal:

```bash
cd frontend
npm run dev
```

Open `http://127.0.0.1:5173`. With `VITE_API_BASE_URL=/api`, the browser sends requests to Vite, and Vite forwards `/api/search` to `http://127.0.0.1:8000/search`. `API_PROXY_TARGET` changes that server-side target. This same-origin setup needs no CORS change in the backend.

#### Reach the VM from your laptop

Run the matching SSH command on your laptop and keep that terminal open. Replace `user@your-vm-host` with your SSH login.

- **FastAPI and Vite both run on the VM:** run `ssh -N -L 5173:127.0.0.1:5173 user@your-vm-host`. Vite forwards search requests to FastAPI on the VM.
- **FastAPI runs on the VM and Vite runs on your laptop:** run `ssh -N -L 8000:127.0.0.1:8000 user@your-vm-host`. Start Vite on your laptop after the tunnel is open.

In either case, open `http://127.0.0.1:5173` in your laptop's browser.

#### Frontend checks

```bash
npm run typecheck
npm test
npm run build
npm run preview
```

`build` writes static files to `frontend/dist/`. `preview` serves those files locally and uses the Vite proxy settings by default. To deploy, serve `dist/` and route `/api/*` to FastAPI with the `/api` prefix removed. For an API on a separate origin, set `VITE_API_BASE_URL` to its HTTPS URL at build time and add the exact frontend origin to FastAPI's CORS settings. Vite variables are public values fixed at build time. See [frontend/README.md](frontend/README.md).

## API examples

When the combined app is running through a launcher or `cve-cwe.service`, send requests to `/api/search`. If you started FastAPI by itself with `uvicorn src.api.main:app`, use `/search`.

```bash
curl -X POST http://127.0.0.1:8000/api/search \
  -H 'Content-Type: application/json' \
  -d '{"query":"CVE-2023-0015","model":"tfidf","top_k":5}'

curl -X POST http://127.0.0.1:8000/api/search \
  -H 'Content-Type: application/json' \
  -d '{"query":"Unsanitized user input is inserted into a SQL query.","model":"minilm","top_k":5}'
```

A response contains `input_type` (`cve_id` or `natural_language`), `original_query`, `resolved_query`, a nullable `cve_id`, `model`, `top_k` and `results`. Each result has `rank`, `cwe_id`, `name` and a numeric `score`. The UI offers Top 1, 3 and 5. The backend accepts any integer `top_k` from 1 to 10.

| Status | Meaning |
|---|---|
| 400 | Malformed standalone CVE ID, or empty query |
| 404 | CVE not available locally |
| 422 | Invalid request fields |
| 503 | Model or data resources unavailable |
| 500 | Retrieval failure |

The UI turns these into safe messages and checks the fields of a successful response before showing it. A poor ranking is a limitation of the model, not an HTTP integration failure.

## Verified evaluation results

These results come from the team's evaluation on the VM. The main comparison uses the **13,915 queries with `leak_flag == 0`**. When a description contains an official CWE name, it can match the candidate text directly and inflate scores, especially for lexical retrieval.

Each query has one reference CWE. Recall@K measures whether that CWE appears in the first K results. MRR and nDCG give more credit for higher placements. The evaluation asks for five results per query, so MRR gives no credit for a match below fifth place. The relevance scores in the web app are on each model's own scale.

| Model | Recall@1 | Recall@3 | Recall@5 | MRR | nDCG@5 |
|---|---:|---:|---:|---:|---:|
| TF-IDF | 0.616673 | 0.741861 | 0.789436 | 0.682228 | 0.709027 |
| BM25 | 0.419763 | 0.575207 | 0.655839 | 0.507136 | 0.544148 |
| MiniLM | 0.444916 | 0.597413 | 0.679986 | 0.530485 | 0.567641 |

Full test set, for reference (15,543 queries):

| Model | Recall@1 |
|---|---:|
| TF-IDF | 0.656180 |
| BM25 | 0.478222 |
| MiniLM | 0.499775 |

TF-IDF performs best at present. The higher scores on the full test set show the effect of label leakage. The existing results are in `/home/data/results/` and are not recomputed during frontend setup.

### Reproduce the evaluation from a fresh clone

This workflow needs only Python: Python 3.13 with `venv` and `pip`. The checkout includes the test split, the CWE definitions, the Top-50 candidate list and the pretrained MiniLM bundle. The first setup needs internet access to install the Python packages.

```bash
git clone https://github.com/febycloud/cs410_project.git
cd cs410_project
python3 --version  # Confirm this is Python 3.13
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
DATA_ROOT="$PWD/data" python -m src.evaluation.evaluate_baselines
```

Run these commands from the repository root in Bash on macOS, Linux or WSL. The evaluator reads `test.csv`, `cwe_clean.csv` and `cve_cwe_top50.csv` from the bundled `data/processed/` folder. It runs TF-IDF, BM25 and MiniLM on the same **15,543** test queries. It reports results for the full set (`all`) and for the **13,915** rows with `leak_flag == 0` (`clean`). Use the `clean` rows for the main comparison. MiniLM loads the bundled weights and may take several minutes on a CPU.

Start with `data/results/model_comparison.csv`. The evaluator also saves a metrics CSV and a predictions CSV for each model in `data/results/`. These files are overwritten each time you rerun the evaluation.

## Data pipeline reference

Use these commands to rebuild the datasets from the raw files on the VM. To evaluate the bundled split, follow the fresh-clone steps above instead.

```bash
python -m src.data.process_cwe
python -m src.data.process_cve
python -m src.data.build_dataset
python -m src.data.validate_step2
# Only when intentionally regenerating the official grouped split:
python -m src.data.split_dataset
```

## Current progress and remaining delivery work

As of December 1, 2026, the app is deployed on a Debian VM at Vultr. Caddy forwards public HTTP requests to the app, and `cve-cwe.service` starts it at boot. The live URL is in the course submission materials.

Completed work:

- Dataset preparation and leakage controls.
- Evaluation of TF-IDF, BM25 and MiniLM.
- The Material UI search interface.
- Local checks of the frontend build, the API contract, and ranked results from all three retrievers for `CVE-2023-0015`.
- MiniLM loading the saved model with Hugging Face in offline mode.
- The public homepage and `/api/health` both returning HTTP 200 from outside the VM.

Final delivery checklist:

- Open the public link after disconnecting SSH. In the browser, run a CVE ID search and a description search, and try all three models.
- Submit the public URL and the repository link, along with any required presentation or demo materials.
- Keep the VM, Caddy and `cve-cwe.service` running throughout the grading period.
