"""
Compare evaluation results BEFORE and AFTER the data-leakage fix.

Runs the current retrievers (TF-IDF, BM25, MiniLM) on the pre-fix (v1) data,
then prints them next to the current (v2) results. No existing code is changed.

What "before the fix" means
---------------------------
1. v1 data: the original random split of cve_cwe_top50.csv,
       train_test_split(test_size=0.20, random_state=42, stratify=cwe_id),
   exactly as the v1 split_dataset.py made it. Descriptions are raw: CWE IDs
   stay in the text, and the same template can be in both train and test.
2. v1 query handling: today's retrievers remove CWE IDs from every query.
   For this run only, that step is switched off. --strip-cwe-ids keeps it on,
   which isolates the effect of the data split alone.

leak_flag is also computed for the v1 test set (same rule as split_dataset.py),
so the "before" results can be reported on all rows and on clean rows.

Files
-----
Read (never changed):
    /home/data/processed/cve_cwe_top50.csv         source of the v1 split
    /home/data/results/{model}_metrics.csv         "after" (v2) results
Written (only under /home/data/flagged_data/):
    v1_split/train.csv, test.csv      only when the v1 split is built
    v1_results/{model}_metrics.csv    rewritten on every run
    v1_results/{model}_predictions.csv
    v1_results/before_vs_after.csv    the comparison table

The v1 split is built once and reused afterwards. If files already exist in
v1_split/ but fail the check, the script stops without changing anything;
--rebuild replaces them (with an identical split, since the seed is fixed).

Usage (from the project root, with .venv activated)
---------------------------------------------------
    python -m src.evaluation.evaluate_before_leakage
    python -m src.evaluation.evaluate_before_leakage --models tfidf bm25
    python -m src.evaluation.evaluate_before_leakage --strip-cwe-ids
    python -m src.evaluation.evaluate_before_leakage --rebuild
"""
import argparse

import pandas as pd
from sklearn.model_selection import train_test_split

import src.evaluation.evaluate_baselines as eb
import src.models.bm25_retriever as bm25_module
import src.models.minilm_retriever as minilm_module
import src.models.tfidf_retriever as tfidf_module
from src.data.split_dataset import add_leak_flag, make_norm_key
from src.models.query_preprocessing import CWE_MENTION


# ---------------------------------------------------------------------------
# Paths and settings
# ---------------------------------------------------------------------------

DATA_ROOT = eb.DATA_ROOT
TOP50_FILE = DATA_ROOT / "processed" / "cve_cwe_top50.csv"
AFTER_RESULTS_DIR = eb.RESULTS_DIR          # /home/data/results: v2 results, read only

FLAGGED_DIR = DATA_ROOT / "flagged_data"    # team convention for retired v1 files
V1_SPLIT_DIR = FLAGGED_DIR / "v1_split"
V1_TRAIN_FILE = V1_SPLIT_DIR / "train.csv"
V1_TEST_FILE = V1_SPLIT_DIR / "test.csv"
V1_RESULTS_DIR = FLAGGED_DIR / "v1_results"

METRICS = ["recall@1", "recall@3", "recall@5", "mrr", "ndcg@5"]

# One entry per model: display name, how to build the retriever, how to rank the test set.
MODELS = {
    "tfidf": {
        "name": "TF-IDF",
        "build": lambda: tfidf_module.TfidfRetriever(),
        "rank": lambda r, test: eb.rank_model_one_by_one(model_name="TF-IDF", retriever=r, test_df=test),
    },
    "bm25": {
        "name": "BM25",
        "build": lambda: bm25_module.BM25Retriever(),
        "rank": lambda r, test: eb.rank_model_one_by_one(model_name="BM25", retriever=r, test_df=test),
    },
    "minilm": {
        "name": "MiniLM",
        "build": lambda: minilm_module.MiniLMRetriever(),
        "rank": lambda r, test: eb.rank_minilm_batch(retriever=r, test_df=test),
    },
}


# ---------------------------------------------------------------------------
# Step 1: get the v1 data
# ---------------------------------------------------------------------------

def build_v1_split():
    """
    Recreate the v1 split exactly like the original v1 split_dataset.py
    (same input, columns, cleanup and train_test_split call), add leak_flag
    to the test set, and save both files.
    """
    top50 = pd.read_csv(TOP50_FILE)
    cwe_names = top50.drop_duplicates("cwe_id").set_index("cwe_id")["cwe_name"]

    df = top50[["cve_id", "cve_description", "cwe_id"]].copy()
    df = df.dropna(subset=["cve_id", "cve_description", "cwe_id"])
    df = df.drop_duplicates(subset=["cve_id"])

    train_df, test_df = train_test_split(df, test_size=0.20, random_state=42, stratify=df["cwe_id"])
    train_df = train_df.reset_index(drop=True)
    test_df = test_df.reset_index(drop=True)

    # leak_flag is an analysis column only; the descriptions stay raw.
    # (evaluate_baselines.load_test_data() also requires this column.)
    test_df["leak_flag"], _ = add_leak_flag(test_df.assign(cwe_name=test_df["cwe_id"].map(cwe_names)))

    V1_SPLIT_DIR.mkdir(parents=True, exist_ok=True)
    train_df.to_csv(V1_TRAIN_FILE, index=False, encoding="utf-8")
    test_df.to_csv(V1_TEST_FILE, index=False, encoding="utf-8")
    return train_df, test_df


def v1_split_problem(train_df, test_df):
    """
    Check existing v1 files. Returns None if they can be reused,
    otherwise a short description of the problem.
    """
    needed = {"cve_id", "cve_description", "cwe_id"}
    if not needed <= set(train_df.columns) or not (needed | {"leak_flag"}) <= set(test_df.columns):
        return "missing columns (e.g. leak_flag)"

    train_ids, test_ids = set(train_df["cve_id"]), set(test_df["cve_id"])
    if train_ids & test_ids:
        return "a CVE appears in both train and test"

    top50_ids = set(pd.read_csv(TOP50_FILE, usecols=["cve_id"])["cve_id"])
    if train_ids | test_ids != top50_ids:
        return "does not match the current cve_cwe_top50.csv"
    return None


def get_v1_split(rebuild):
    """Reuse the saved v1 split, build it if missing, and never overwrite unusable files silently."""
    files_exist = V1_TRAIN_FILE.exists() and V1_TEST_FILE.exists()

    if rebuild or not files_exist:
        print(f"Building the v1 split ({'--rebuild given' if rebuild else 'not found'})")
        return build_v1_split()

    train_df, test_df = pd.read_csv(V1_TRAIN_FILE), pd.read_csv(V1_TEST_FILE)
    problem = v1_split_problem(train_df, test_df)
    if problem:
        raise SystemExit(
            f"{V1_SPLIT_DIR} already has train.csv / test.csv, but they can't be used: {problem}.\n"
            "Nothing was changed. Check those files, then either move them elsewhere or\n"
            "rerun with --rebuild to replace them with a fresh v1 split."
        )

    print(f"Using the existing v1 split in {V1_SPLIT_DIR}")
    return train_df, test_df


def describe_v1_leakage(train_df, test_df):
    """Print how much of the v1 test set carries each kind of leakage."""
    has_cwe_id = test_df["cve_description"].str.contains(CWE_MENTION)
    has_name = test_df["leak_flag"] == 1
    train_templates = set(train_df["cve_description"].map(make_norm_key))
    template_in_train = test_df["cve_description"].map(make_norm_key).isin(train_templates)

    print(f"v1 split: {len(train_df):,} train / {len(test_df):,} test")
    print(f"  test rows with a CWE ID in the text:        {has_cwe_id.sum():,} ({has_cwe_id.mean():.1%})")
    print(f"  test rows with the official CWE name:       {has_name.sum():,} ({has_name.mean():.1%})")
    print(f"  test rows whose template is also in train:  {template_in_train.sum():,} ({template_in_train.mean():.1%})")
    print()


# ---------------------------------------------------------------------------
# Step 2: switch the query handling back to v1
# ---------------------------------------------------------------------------

def keep_cwe_ids(text):
    """v1 behaviour: only normalize whitespace, keep CWE IDs in the query."""
    return " ".join(str(text).split())


def use_v1_query_handling():
    """
    Each retriever module imports remove_cwe_ids and calls it in search().
    Replacing that name in the module (for this process only) restores v1
    behaviour without editing any file. If a retriever ever stops using this
    name, the replacement would have no effect, so stop loudly instead.
    """
    for module in (tfidf_module, bm25_module, minilm_module):
        if not hasattr(module, "remove_cwe_ids"):
            raise SystemExit(
                f"{module.__name__} no longer uses remove_cwe_ids, so CWE IDs can't be kept "
                "in the query. Run with --strip-cwe-ids, or update use_v1_query_handling()."
            )
        module.remove_cwe_ids = keep_cwe_ids


# ---------------------------------------------------------------------------
# Step 3: evaluate on the v1 test set (with Feiyun's evaluation functions)
# ---------------------------------------------------------------------------

def point_evaluation_at_v1():
    """
    evaluate_baselines reads TEST_FILE and writes to RESULTS_DIR. Pointing those
    two settings at the v1 files lets this script reuse its functions unchanged,
    without touching /home/data/processed/ or /home/data/results/.
    """
    eb.TEST_FILE = V1_TEST_FILE
    eb.RESULTS_DIR = V1_RESULTS_DIR


def evaluate_on_v1(model_keys):
    """Rank the v1 test set with each model; return all / clean metrics per model."""
    point_evaluation_at_v1()
    test_df = eb.load_test_data()
    results = []

    for key in model_keys:
        model = MODELS[key]
        print("=" * 70)
        print(f"{model['name']} on v1 data")
        print("=" * 70)

        retriever = model["build"]()
        eb.validate_retriever(model["name"], retriever)
        predictions = model["rank"](retriever, test_df)

        metrics = eb.evaluate_subsets(model_name=model["name"], predictions_df=predictions)
        eb.save_results(model_key=key, predictions_df=predictions, metrics_df=metrics)
        results.append(metrics.assign(model_key=key))
        print()

    return pd.concat(results, ignore_index=True)


# ---------------------------------------------------------------------------
# Step 4: before vs after table
# ---------------------------------------------------------------------------

def comparison_rows(key, before_metrics, after_metrics):
    """
    Up to four rows for one model:
        before (v1), all     the number you would have reported without the fix
        before (v1), clean
        after (v2),  all
        after (v2),  clean   the honest number
    """
    rows = []
    for data, subset, metrics in [
        ("before (v1)", "all", before_metrics),
        ("before (v1)", "clean", before_metrics),
        ("after (v2)", "all", after_metrics),
        ("after (v2)", "clean", after_metrics),
    ]:
        if metrics is None or subset not in metrics.index:
            continue
        row = metrics.loc[subset]
        rows.append({
            "model": MODELS[key]["name"],
            "data": data,
            "subset": subset,
            "queries": int(row["queries"]),
            **{m: float(row[m]) for m in METRICS},
        })
    return rows


def compare(before):
    """Print and save the before/after table, plus the Recall@1 gap per model."""
    rows = []
    for key in before["model_key"].unique():
        before_metrics = before[before["model_key"] == key].set_index("subset")

        after_file = AFTER_RESULTS_DIR / f"{key}_metrics.csv"
        if after_file.exists():
            after_metrics = pd.read_csv(after_file).set_index("subset")
        else:
            after_metrics = None
            print(f"  (no 'after' results for {MODELS[key]['name']} in {AFTER_RESULTS_DIR}; "
                  "run python -m src.evaluation.evaluate_baselines first)")

        rows += comparison_rows(key, before_metrics, after_metrics)

    table = pd.DataFrame(rows)
    out = V1_RESULTS_DIR / "before_vs_after.csv"
    table.to_csv(out, index=False)

    print("=" * 100)
    print("BEFORE vs AFTER the leakage fix")
    print("=" * 100)
    print(table.to_string(index=False, float_format=lambda x: f"{x:.4f}"))
    print()

    for name, model_rows in table.groupby("model", sort=False):
        recall = model_rows.set_index(["data", "subset"])["recall@1"]
        if ("before (v1)", "all") in recall.index and ("after (v2)", "clean") in recall.index:
            gap = recall[("before (v1)", "all")] - recall[("after (v2)", "clean")]
            print(f"{name}: Recall@1 before (v1, all) - after (v2, clean) = {gap * 100:+.1f} points")
    print()
    print(f"Saved: {out}")


# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Compare results before and after the leakage fix")
    parser.add_argument("--models", nargs="+", choices=list(MODELS), default=list(MODELS))
    parser.add_argument("--strip-cwe-ids", action="store_true",
                        help="keep today's CWE-ID removal (isolates the effect of the split only)")
    parser.add_argument("--rebuild", action="store_true",
                        help="rebuild the v1 split even if it already exists")
    args = parser.parse_args()

    # Step 1
    train_df, test_df = get_v1_split(args.rebuild)
    describe_v1_leakage(train_df, test_df)

    # Step 2
    if args.strip_cwe_ids:
        print("Query handling: current (CWE IDs removed)\n")
    else:
        use_v1_query_handling()
        print("Query handling: v1 (CWE IDs kept in the query)\n")

    # Steps 3 and 4
    before = evaluate_on_v1(args.models)
    compare(before)


if __name__ == "__main__":
    main()
