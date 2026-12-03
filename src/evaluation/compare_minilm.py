import pandas as pd
from src.models.minilm_retriever import MiniLMRetriever
from src.evaluation.evaluate_baselines import load_test_data, rank_minilm_batch, evaluate_subsets

test_df = load_test_data()
models = {
    "MiniLM (original)": "sentence-transformers/all-MiniLM-L6-v2",
    "MiniLM (fine-tuned)": "/home/data/models/minilm-cve-cwe",
}

results = []
for label, path in models.items():
    retriever = MiniLMRetriever(model_name=path)
    preds = rank_minilm_batch(retriever, test_df)
    results.append(evaluate_subsets(label, preds))

print(pd.concat(results).to_string(index=False))