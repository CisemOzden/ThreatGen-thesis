"""
build_index.py

Run this ONCE (or whenever corpus.json changes) to embed the knowledge
corpus and save the vectors to disk. The pipeline never calls this at
runtime — only retriever.py reads the saved index.

Usage:
    python build_index.py [corpus.json] [index_prefix]
"""

import json
import sys
import numpy as np
from openai import OpenAI

client = OpenAI()  # assumes OPENAI_API_KEY is set, same as the rest of the pipeline
EMBED_MODEL = "text-embedding-3-small"


def build_index(corpus_path="corpus.json", out_prefix="index"):
    with open(corpus_path) as f:
        corpus = json.load(f)

    texts = [c["text"] for c in corpus]

    vectors = []
    batch_size = 100  # embeddings API accepts batched input; corpus is tiny, one batch is plenty
    for i in range(0, len(texts), batch_size):
        batch = texts[i:i + batch_size]
        resp = client.embeddings.create(model=EMBED_MODEL, input=batch)
        vectors.extend([d.embedding for d in resp.data])

    vectors = np.array(vectors, dtype=np.float32)
    np.save(f"{out_prefix}_vectors.npy", vectors)
    with open(f"{out_prefix}_meta.json", "w") as f:
        json.dump(corpus, f, indent=2)

    print(f"Indexed {len(corpus)} chunks -> {out_prefix}_vectors.npy / {out_prefix}_meta.json")


if __name__ == "__main__":
    corpus_path = sys.argv[1] if len(sys.argv) > 1 else "corpus.json"
    out_prefix = sys.argv[2] if len(sys.argv) > 2 else "index"
    build_index(corpus_path, out_prefix)
