"""
Fine-tune all-MiniLM-L6-v2 for CVE -> CWE retrieval.

Training pairs:  (CVE description, its CWE's search_text)
Loss:            MultipleNegativesRankingLoss (the other CWEs in the batch are negatives)
Validation:      10% of train.csv, grouped by norm_key, so no template is in both
                 the training part and the validation part. test.csv is never read here.

Run from the repo root:
    pip install "sentence-transformers[train]"      # adds datasets + accelerate
    python -m src.models.finetune_minilm --epochs 2 --lr 3e-5

Then evaluate on the test set with the fine-tuned model:
    MINILM_MODEL=/home/data/models/minilm-cve-cwe python -m src.evaluation.evaluate_baselines
"""

import argparse
import os
import random
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from datasets import Dataset
from sklearn.model_selection import StratifiedGroupKFold
from sentence_transformers import (
    SentenceTransformer,
    SentenceTransformerTrainer,
    SentenceTransformerTrainingArguments,
    losses,
)
from sentence_transformers.evaluation import InformationRetrievalEvaluator
from sentence_transformers.training_args import BatchSamplers

from src.models.query_preprocessing import remove_cwe_ids


DATA_ROOT = Path(os.getenv("DATA_ROOT", "/home/data"))
PROCESSED_DIR = DATA_ROOT / "processed"
TRAIN_FILE = PROCESSED_DIR / "train.csv"
CWE_FILE = PROCESSED_DIR / "cwe_clean.csv"
DEFAULT_OUTPUT = DATA_ROOT / "models" / "minilm-cve-cwe"
BASE_MODEL = "sentence-transformers/all-MiniLM-L6-v2"


def parse_args():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--base-model", default=BASE_MODEL)
    p.add_argument("--output-dir", default=str(DEFAULT_OUTPUT))
    p.add_argument("--epochs", type=float, default=2)
    p.add_argument("--lr", type=float, default=3e-5)
    # Every CWE may appear at most once per batch (see NO_DUPLICATES below),
    # and there are only 50 CWEs, so the batch size must stay <= 50.
    p.add_argument("--batch-size", type=int, default=32)
    p.add_argument("--warmup-ratio", type=float, default=0.1)
    p.add_argument("--max-seq-length", type=int, default=256)
    p.add_argument("--max-per-class", type=int, default=2000,
                   help="Cap training rows per CWE so the big classes (e.g. CWE-79) do not dominate.")
    p.add_argument("--max-per-template", type=int, default=3,
                   help="Keep at most this many rows per norm_key template.")
    p.add_argument("--doc-field", default="search_text", choices=["search_text", "name_desc"],
                   help="CWE document text: full search_text, or just name + description.")
    p.add_argument("--drop-leak-rows", action="store_true",
                   help="Leave out rows that contain their own CWE name (leak_flag == 1).")
    p.add_argument("--val-folds", type=int, default=10, help="1 / val-folds of train.csv is used for validation.")
    p.add_argument("--seed", type=int, default=42)
    return p.parse_args()


def set_seed(seed):
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)


def load_cwe_docs(cwe_ids, doc_field):
    cwe = pd.read_csv(CWE_FILE)
    cwe["cwe_id"] = cwe["cwe_id"].astype(str).str.strip()
    cwe = cwe[cwe["cwe_id"].isin(cwe_ids)].drop_duplicates("cwe_id")
    if doc_field == "name_desc":
        text = cwe["name"].astype(str).str.strip() + ". " + cwe["description"].fillna("").astype(str).str.strip()
    else:
        text = cwe["search_text"].astype(str).str.strip()
    docs = dict(zip(cwe["cwe_id"], text))
    missing = set(cwe_ids) - set(docs)
    if missing:
        raise ValueError(f"No CWE document for: {sorted(missing)}")
    return docs


def load_train(args):
    df = pd.read_csv(TRAIN_FILE)
    df = df.dropna(subset=["cve_description", "cwe_id", "norm_key"]).reset_index(drop=True)
    df["cwe_id"] = df["cwe_id"].astype(str).str.strip()
    df["query"] = df["cve_description"].astype(str).map(remove_cwe_ids)
    df = df[df["query"].str.len() > 0].reset_index(drop=True)
    return df


def split_train_val(df, args):
    sgkf = StratifiedGroupKFold(n_splits=args.val_folds, shuffle=True, random_state=args.seed)
    tr_idx, val_idx = next(sgkf.split(df, y=df["cwe_id"], groups=df["norm_key"]))
    return df.iloc[tr_idx].reset_index(drop=True), df.iloc[val_idx].reset_index(drop=True)


def subsample(train, args):
    if args.drop_leak_rows and "leak_flag" in train.columns:
        train = train[train["leak_flag"] != 1]
    # Thin out repeated templates, then cap each class.
    train = (train.sample(frac=1.0, random_state=args.seed)
                  .groupby("norm_key", group_keys=False).head(args.max_per_template))
    train = train.groupby("cwe_id", group_keys=False).head(args.max_per_class)
    return train.sample(frac=1.0, random_state=args.seed).reset_index(drop=True)


def build_evaluator(val, docs, name="val"):
    queries = {str(i): q for i, q in zip(val.index, val["query"])}
    relevant = {str(i): {c} for i, c in zip(val.index, val["cwe_id"])}
    return InformationRetrievalEvaluator(
        queries=queries,
        corpus=docs,
        relevant_docs=relevant,
        accuracy_at_k=[1, 3, 5],
        precision_recall_at_k=[1, 3, 5],
        mrr_at_k=[5],
        ndcg_at_k=[5],
        map_at_k=[5],
        name=name,
        show_progress_bar=False,
    )


def report(title, scores):
    keys = [k for k in scores if any(s in k for s in ("accuracy@1", "accuracy@5", "mrr@5", "ndcg@5"))]
    print(f"\n{title}")
    for k in sorted(keys):
        print(f"  {k}: {scores[k]:.4f}")


def main():
    args = parse_args()
    if args.batch_size > 50:
        raise SystemExit("--batch-size must be <= 50: there are only 50 distinct CWE documents.")
    set_seed(args.seed)

    df = load_train(args)
    docs = load_cwe_docs(sorted(df["cwe_id"].unique()), args.doc_field)
    train, val = split_train_val(df, args)
    train = subsample(train, args)
    print(f"Training pairs: {len(train)}  |  validation queries: {len(val)}  |  CWE docs: {len(docs)}")
    print(train["cwe_id"].value_counts().describe().round(1).to_string())

    model = SentenceTransformer(args.base_model)
    model.max_seq_length = args.max_seq_length

    evaluator = build_evaluator(val, docs)
    clean_val = val[val["leak_flag"] == 0] if "leak_flag" in val.columns else None
    clean_evaluator = build_evaluator(clean_val, docs, name="val_clean") if clean_val is not None else None

    report("Before fine-tuning (validation, all rows):", evaluator(model))

    train_ds = Dataset.from_dict({
        "anchor": train["query"].tolist(),
        "positive": [docs[c] for c in train["cwe_id"]],
    })
    loss = losses.MultipleNegativesRankingLoss(model)

    targs = SentenceTransformerTrainingArguments(
        output_dir=args.output_dir + "-checkpoints",
        num_train_epochs=args.epochs,
        per_device_train_batch_size=args.batch_size,
        learning_rate=args.lr,
        warmup_ratio=args.warmup_ratio,
        fp16=torch.cuda.is_available(),
        # A batch must not contain the same CWE twice, otherwise a correct
        # CWE is treated as a negative for another query in the batch.
        batch_sampler=BatchSamplers.NO_DUPLICATES,
        eval_strategy="epoch",
        save_strategy="epoch",
        save_total_limit=3,
        logging_steps=50,
        seed=args.seed,
        report_to="none",
    )

    trainer = SentenceTransformerTrainer(
        model=model,
        args=targs,
        train_dataset=train_ds,
        loss=loss,
        evaluator=evaluator,
    )
    trainer.train()

    report("After fine-tuning (validation, all rows):", evaluator(model))
    if clean_evaluator is not None:
        report("After fine-tuning (validation, clean rows):", clean_evaluator(model))

    Path(args.output_dir).mkdir(parents=True, exist_ok=True)
    model.save(args.output_dir)
    print(f"\nSaved fine-tuned model to {args.output_dir}")


if __name__ == "__main__":
    main()