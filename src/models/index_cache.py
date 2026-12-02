"""Store lexical search indexes as data, keyed by their ordered corpus."""

import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory


WEIGHTS_DIR = Path(__file__).resolve().parents[1] / "weights"


def corpus_key(cwe_df, index_version, library_version):
    documents = list(zip(cwe_df["cwe_id"], cwe_df["search_text"]))
    content = json.dumps([index_version, library_version, documents])
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def load_index(path, key, restore):
    try:
        with path.open(encoding="utf-8") as handle:
            cached = json.load(handle)
        if cached["key"] != key:
            return False
        restore(cached["index"])
    except (OSError, ValueError, KeyError, TypeError, OverflowError):
        return False
    print(f"Loaded search index from {path}")
    return True


def save_index(path, key, index):
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(prefix=".index-", dir=path.parent) as directory:
            temporary_path = Path(directory) / path.name
            with temporary_path.open("w", encoding="utf-8") as handle:
                json.dump({"key": key, "index": index}, handle, allow_nan=False)
            temporary_path.replace(path)
    except OSError as error:
        print(f"Could not save search index to {path}: {error}")
    else:
        print(f"Saved search index to {path}")
