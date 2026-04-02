import math
from pathlib import Path
from typing import Dict, List, Optional
import numpy as np
import torch
import torch.nn as nn

SRC_TYPES = ["process", "file", "ip"]
DST_TYPES = ["process", "file", "ip"]

def _one_hot(idx: int, size: int):
    v = np.zeros(size, dtype=np.float32)
    if 0 <= idx < size:
        v[idx] = 1.0
    return v

def _safe_log1p(x) -> float:
    try:
        return float(math.log1p(max(0.0, float(x))))
    except Exception:
        return 0.0

def _label_len(s: str) -> float:
    return float(len(s or ""))

class AE(nn.Module):
    def __init__(self, in_dim: int, hidden: int = 64, bottleneck: int = 16):
        super().__init__()
        self.enc = nn.Sequential(
            nn.Linear(in_dim, hidden), nn.ReLU(),
            nn.Linear(hidden, bottleneck), nn.ReLU()
        )
        self.dec = nn.Sequential(
            nn.Linear(bottleneck, hidden), nn.ReLU(),
            nn.Linear(hidden, in_dim)
        )

    def forward(self, x):
        z = self.enc(x)
        return self.dec(z)

def vectorize_row(row: Dict, ev_vocab: Dict[str, int], db_vocab: Optional[Dict[str,int]] = None) -> np.ndarray:
    ev = (row.get("event_type") or "").lower()
    src_t = (row.get("source_type") or "unknown").lower()
    dst_t = (row.get("dest_type") or "unknown").lower()

    ev_vec  = _one_hot(ev_vocab.get(ev, -1), len(ev_vocab))
    src_vec = _one_hot(SRC_TYPES.index(src_t) if src_t in SRC_TYPES else 3, len(SRC_TYPES))
    dst_vec = _one_hot(DST_TYPES.index(dst_t) if dst_t in DST_TYPES else 3, len(DST_TYPES))

    dup = _safe_log1p(row.get("dup_count", 0))
    sod = _safe_log1p(row.get("src_outdeg", 0))
    did = _safe_log1p(row.get("dst_indeg", 0))
    sLL = _label_len(row.get("source_label"))
    dLL = _label_len(row.get("dest_label"))

    parts = [*ev_vec, *src_vec, *dst_vec, dup, sod, did, sLL, dLL]

    if db_vocab is not None:
        dbn = row.get("db_name", "") or ""
        parts.extend(_one_hot(db_vocab.get(dbn, -1), len(db_vocab)))

    return np.asarray(parts, dtype=np.float32)

def rows_to_matrix(rows: List[Dict], ev_vocab: Dict[str, int], db_vocab: Optional[Dict[str,int]] = None) -> np.ndarray:
    return np.stack([vectorize_row(r, ev_vocab, db_vocab) for r in rows], axis=0)

def load_autoencoder(path: Path):
    ckpt = torch.load(str(path), map_location="cpu")
    model = AE(ckpt["in_dim"])
    model.load_state_dict(ckpt["state_dict"])
    model.eval()
    return model, ckpt["ev_vocab"], ckpt.get("db_vocab"), ckpt["threshold"], ckpt.get("per_db_thresholds", {})

def score_rows(rows: List[Dict], model: nn.Module, ev_vocab: Dict[str, int], db_vocab: Optional[Dict[str,int]] = None) -> List[float]:
    X = rows_to_matrix(rows, ev_vocab, db_vocab)
    with torch.no_grad():
        recon = model(torch.tensor(X)).numpy()
        errs = ((recon - X) ** 2).mean(axis=1)
    return errs.tolist()
