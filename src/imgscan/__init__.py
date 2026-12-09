"""Image vulnerability fingerprint bundle used by the scanner."""

from __future__ import annotations

import struct

_MAGIC = b"S20C"

# Serialization budget: 6-byte header (magic + uint16 count) plus two bytes
# per retained id, capped so the payload can never exceed 90 bytes on disk.
_MAX_KEEP = (90 - 6) // 2
# An id is fingerprint-worthy only when the samples carrying it are mostly
# red. Shared ids appear in both classes and fail this precision gate; the
# ids that define a red image dominate the positive class and pass it.
_MIN_PRECISION = 0.75


def fit(samples):
    if not samples:
        raise ValueError("samples are required")
    pos_hits = {}
    neg_hits = {}
    for item in samples:
        table = pos_hits if item.get("y") == 1 else neg_hits
        for raw in item["cves"]:
            code = int(raw)
            table[code] = table.get(code, 0) + 1

    candidates = []
    for code, pos_count in pos_hits.items():
        neg_count = neg_hits.get(code, 0)
        total = pos_count + neg_count
        if pos_count > neg_count and pos_count / total >= _MIN_PRECISION:
            candidates.append(code)

    # Safety cap: the gate alone already stays well under budget on real
    # workloads; ranking by class separation guarantees the budget even for
    # pathological inputs.
    if len(candidates) > _MAX_KEEP:
        candidates.sort(
            key=lambda code: (
                -(pos_hits[code] - neg_hits.get(code, 0)),
                -pos_hits[code],
                code,
            )
        )
        candidates = candidates[:_MAX_KEEP]
    return {"keep": sorted(candidates)}


def score(model, queries):
    keep = set(model["keep"])
    out = []
    for query in queries:
        flag = 0.0
        for raw in query["cves"]:
            if int(raw) in keep:
                flag = 1.0
                break
        out.append(flag)
    return out


def serialize(model):
    keep = model["keep"]
    parts = [_MAGIC, struct.pack("<H", len(keep))]
    for code in keep:
        parts.append(struct.pack("<H", code))
    return b"".join(parts)


def deserialize(data):
    if len(data) < 6 or data[:4] != _MAGIC:
        raise ValueError("bad payload header")
    (count,) = struct.unpack("<H", data[4:6])
    if len(data) != 6 + count * 2:
        raise ValueError("bad payload length")
    if count == 0:
        return {"keep": []}
    return {"keep": list(struct.unpack("<" + "H" * count, data[6:]))}
