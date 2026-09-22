"""
retriever.py

Loads the index built by build_index.py and performs top-k retrieval by
cosine similarity, with a minimum-score threshold so irrelevant chunks are
never injected (see conversation: "if nothing retrieved is actually
relevant, inject nothing rather than forcing in a weak match").

At this corpus scale (tens to low hundreds of chunks), a plain numpy
dot-product is fast enough — no need for FAISS/Chroma/an ANN index.
"""

import json
import numpy as np
from openai import OpenAI

client = OpenAI()
EMBED_MODEL = "text-embedding-3-small"


class Retriever:
    def __init__(self, index_prefix="index"):
        self.vectors = np.load(f"{index_prefix}_vectors.npy")
        norms = np.linalg.norm(self.vectors, axis=1, keepdims=True)
        norms[norms == 0] = 1e-8
        self.normed_vectors = self.vectors / norms  # pre-normalize once for fast cosine sim

        with open(f"{index_prefix}_meta.json") as f:
            self.meta = json.load(f)

    def _embed_query(self, text):
        resp = client.embeddings.create(model=EMBED_MODEL, input=[text])
        vec = np.array(resp.data[0].embedding, dtype=np.float32)
        norm = np.linalg.norm(vec)
        return vec / norm if norm > 0 else vec

    def query(self, text, top_k=2, threshold=0.25):
        """
        Returns up to top_k chunks from the corpus most similar to `text`,
        each with its stored metadata plus a "score" field. Chunks below
        `threshold` cosine similarity are dropped entirely — an empty list
        means "nothing relevant enough to inject," which is expected and
        fine, not an error.
        """
        qvec = self._embed_query(text)
        sims = self.normed_vectors @ qvec  # cosine similarity, both sides pre-normalized
        top_idx = np.argsort(-sims)[:top_k]

        results = []
        for idx in top_idx:
            score = float(sims[idx])
            if score < threshold:
                continue
            entry = dict(self.meta[idx])
            entry["score"] = score
            results.append(entry)
        return results
