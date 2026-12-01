#!/usr/bin/env python3
"""Evaluate Schema v13 17-verb fundamental provenance activities against RS01-RS10 answer keys.

Scoring is strictly read-only against analysis.db (and never alters rrudrok behavior).
For any missed expected action, the script also inspects Layer 1-3 raw evidence tables
to classify whether the miss is:
  - 'activity_projection_gap': raw evidence IS present in DB tables, not projected to an activity
  - 'evicted_or_not_captured': neither activities nor raw DB tables contain the expected marker
"""
import argparse
import json
import sqlite3
import sys
from pathlib import Path

try:
    import lz4.block  # optional; fallback to pure-python raw/blob preview if missing
except ImportError:
    lz4 = None


def decompress_lz4_prepend(data: bytes, raw_len: int) -> bytes:
    """Decompress lz4_flex::compress_prepend_size (4-byte LE uncompressed len + raw LZ4 block)."""
    if len(data) < 4:
        return b""
    if lz4 is not None:
        return lz4.block.decompress(data[4:], uncompressed_size=raw_len)
    # Pure-Python minimal LZ4 block decoder for evaluation portability (zero extra deps)
    src = memoryview(data[4:])
    out = bytearray()
    i = 0
    n = len(src)
    while i < n:
        token = src[i]
        i += 1
        lit_len = token >> 4
        if lit_len == 15:
            while i < n:
                b = src[i]
                i += 1
                lit_len += b
                if b != 255:
                    break
        out.extend(src[i : i + lit_len])
        i += lit_len
        if i >= n:
            break
        offset = src[i] | (src[i + 1] << 8)
        i += 2
        if offset == 0 or offset > len(out):
            break
        match_len = (token & 0x0F) + 4
        if (token & 0x0F) == 15:
            while i < n:
                b = src[i]
                i += 1
                match_len += b
                if b != 255:
                    break
        for _ in range(match_len):
            out.append(out[-offset])
    return bytes(out)


def load_blob_text(db: sqlite3.Connection, sha256: str, cache: dict) -> str:
    if not sha256:
        return ""
    if sha256 in cache:
        return cache[sha256]
    row = db.execute(
        "SELECT encoding, raw_length, data FROM content_blobs WHERE sha256 = ?", (sha256,)
    ).fetchone()
    if not row:
        cache[sha256] = ""
        return ""
    enc, raw_len, data = row
    if raw_len > 2 * 1024 * 1024:
        # Avoid decoding huge ELF binaries into text strings during keyword scan
        cache[sha256] = ""
        return ""
    if enc == "lz4":
        raw = decompress_lz4_prepend(bytes(data), raw_len)
    else:
        raw = bytes(data)
    text = raw[:8192].decode("utf-8", errors="replace").lower()
    cache[sha256] = text
    return text


def evaluate_db(db_path: Path, scenario_key: dict, stage_filter: str | None = None) -> dict:
    with sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True) as db:
        db.execute("PRAGMA query_only=ON")
        schema_ver = db.execute("PRAGMA user_version").fetchone()[0]
        if schema_ver != 13:
            raise ValueError(f"Expected Schema v13, got v{schema_ver} in {db_path}")

        # Build process context map for enriching activity matching with subject comm/exe/cmdline
        proc_ctx = {}
        for nid, pid, comm, exe, cmd, pod in db.execute(
            "SELECT p.node_id, p.pid, COALESCE(p.comm,''), COALESCE(p.exe_path,''), "
            "COALESCE(p.cmdline,''), COALESCE(k.pod_name,'') "
            "FROM processes p LEFT JOIN k8s_pods k ON k.node_id=p.node_id AND k.pod_uid=p.pod_uid"
        ):
            proc_ctx[(nid, pid)] = f"{comm} {exe} {cmd} {pod}".lower()

        # Load all activities + evidence summaries
        ev_map: dict[int, list[str]] = {}
        for aid, tbl, key, desc in db.execute(
            "SELECT activity_id, source_table, COALESCE(source_key,''), COALESCE(detail,'') FROM activity_evidence"
        ):
            ev_map.setdefault(aid, []).append(f"{tbl} {key} {desc}".lower())

        activities = []
        blob_cache: dict[str, str] = {}
        for row in db.execute(
            "SELECT activity_id, node_id, verb, temporal_state, subject_kind, subject_id, "
            "COALESCE(subject_label,''), COALESCE(subject_pod,''), object_kind, object_id, "
            "COALESCE(object_label,''), COALESCE(object_pod,''), COALESCE(summary,''), "
            "COALESCE(basis,''), data_sha256, data_size, COALESCE(data_preview,''), confidence "
            "FROM activities"
        ):
            (
                aid, nid, verb, tstate, skind, sid, slabel, spod,
                okind, oid, olabel, opod, summary, basis,
                dsha, dsize, dprev, conf,
            ) = row
            p_extra = ""
            if skind == "process" and sid and sid.isdigit():
                p_extra = proc_ctx.get((nid, int(sid)), "")
            blob_txt = load_blob_text(db, dsha, blob_cache) if dsha else ""
            ev_txt = " ".join(ev_map.get(aid, []))
            haystack = " ".join([
                slabel, spod, olabel, opod, summary, basis, dprev, p_extra, ev_txt, blob_txt
            ]).lower()
            activities.append({
                "activity_id": aid,
                "node_id": nid,
                "verb": verb,
                "temporal_state": tstate,
                "subject_label": slabel,
                "subject_pod": spod,
                "object_label": olabel,
                "object_pod": opod,
                "summary": summary,
                "basis": basis,
                "has_data": bool(dsha or (dsize and dsize > 0) or dprev),
                "data_size": dsize or 0,
                "confidence": conf,
                "haystack": haystack,
            })

        # Build raw Layer 1-3 fallback search text for miss root-cause classification
        raw_texts = []
        raw_queries = [
            "SELECT COALESCE(comm,'') || ' ' || COALESCE(exe_path,'') || ' ' || COALESCE(cmdline,'') || ' ' || COALESCE(lifecycle,'') FROM processes",
            "SELECT COALESCE(path,'') || ' ' || COALESCE(fs_type,'') FROM files",
            "SELECT COALESCE(mount_point,'') || ' ' || COALESCE(root,'') || ' ' || COALESCE(fs_type,'') FROM mounts",
            "SELECT COALESCE(family,'') || ' ' || COALESCE(protocol,'') || ' ' || COALESCE(state,'') || ' ' || COALESCE(local_addr,'') || ':' || COALESCE(local_port,'') || ' ' || COALESCE(remote_addr,'') || ':' || COALESCE(remote_port,'') FROM sockets",
            "SELECT COALESCE(protocol,'') || ' ' || COALESCE(method,'') || ' ' || COALESCE(target,'') || ' ' || COALESCE(request_preview,'') || ' ' || COALESCE(response_preview,'') FROM sessions",
            "SELECT COALESCE(secret_kind,'') || ' ' || COALESCE(cipher,'') || ' ' || COALESCE(summary,'') FROM secrets",
            "SELECT COALESCE(kind,'') || ' ' || COALESCE(path,'') || ' ' || COALESCE(summary,'') FROM drift_files",
            "SELECT COALESCE(pod_name,'') || ' ' || COALESCE(namespace,'') || ' ' || COALESCE(owner_kind,'') || ' ' || COALESCE(owner_name,'') FROM k8s_pods",
            "SELECT COALESCE(kind,'') || ' ' || COALESCE(summary,'') FROM indicators",
            "SELECT COALESCE(type_name,'') || ' ' || COALESCE(summary,'') FROM runtime_objects",
        ]
        for q in raw_queries:
            try:
                for (txt,) in db.execute(q):
                    if txt:
                        raw_texts.append(txt.lower())
            except sqlite3.Error:
                pass
        raw_corpus = "\n".join(raw_texts)

        verb_counts: dict[str, int] = {}
        temporal_counts: dict[str, int] = {}
        with_data = 0
        for a in activities:
            verb_counts[a["verb"]] = verb_counts.get(a["verb"], 0) + 1
            temporal_counts[a["temporal_state"]] = temporal_counts.get(a["temporal_state"], 0) + 1
            if a["has_data"]:
                with_data += 1

        stage_rank = {"S1": 1, "S2": 2, "S3": 3, "T0": 3, "T60": 3, "T300": 3}
        cur_rank = stage_rank.get(stage_filter or "S3", 3)

        action_results = []
        matched_count = 0
        applicable_count = 0
        mem_diff_total = 0
        mem_diff_matched = 0
        for act in scenario_key["expected_actions"]:
            req_rank = stage_rank.get(act["stage"], 3)
            if req_rank > cur_rank:
                continue
            applicable_count += 1
            if act.get("memory_differentiator"):
                mem_diff_total += 1
            expected_verbs = set(act["expected_verbs"])
            patterns = [p.lower() for p in act["patterns"]]

            strict_hits = []
            verb_relaxed_hits = []
            for a in activities:
                if any(pat in a["haystack"] for pat in patterns):
                    if a["verb"] in expected_verbs:
                        strict_hits.append(a)
                    else:
                        verb_relaxed_hits.append(a)

            if strict_hits:
                matched_count += 1
                if act.get("memory_differentiator"):
                    mem_diff_matched += 1
                best = max(strict_hits, key=lambda x: (1 if x["has_data"] else 0, x["data_size"]))
                status = "matched"
                root_cause = None
                sample = {
                    "activity_id": best["activity_id"],
                    "verb": best["verb"],
                    "temporal_state": best["temporal_state"],
                    "subject": best["subject_label"],
                    "object": best["object_label"],
                    "has_data": best["has_data"],
                    "data_size": best["data_size"],
                    "summary": best["summary"][:160],
                }
            else:
                status = "missed"
                sample = None
                if verb_relaxed_hits:
                    root_cause = "verb_mismatch_only"
                    sample = {
                        "verb": verb_relaxed_hits[0]["verb"],
                        "subject": verb_relaxed_hits[0]["subject_label"],
                        "object": verb_relaxed_hits[0]["object_label"],
                        "summary": verb_relaxed_hits[0]["summary"][:160],
                    }
                elif any(pat in raw_corpus for pat in patterns):
                    root_cause = "activity_projection_gap"
                else:
                    root_cause = "evicted_or_not_captured"

            action_results.append({
                "id": act["id"],
                "stage": act["stage"],
                "description": act["description"],
                "expected_verbs": act["expected_verbs"],
                "memory_differentiator": act.get("memory_differentiator", False),
                "status": status,
                "match_count": len(strict_hits),
                "data_attached_hits": sum(1 for h in strict_hits if h["has_data"]),
                "root_cause": root_cause,
                "sample": sample,
            })

        return {
            "db_path": str(db_path),
            "db_bytes": db_path.stat().st_size,
            "total_activities": len(activities),
            "activities_with_data": with_data,
            "data_attachment_rate": round(with_data / len(activities), 4) if activities else 0.0,
            "verb_counts": dict(sorted(verb_counts.items())),
            "temporal_counts": dict(sorted(temporal_counts.items())),
            "applicable_expected": applicable_count,
            "matched_expected": matched_count,
            "recall": round(matched_count / applicable_count, 4) if applicable_count else 0.0,
            "mem_diff_matched": mem_diff_matched,
            "mem_diff_total": mem_diff_total,
            "actions": action_results,
        }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--keys", type=Path, required=True)
    p.add_argument("--scenario", required=True)
    p.add_argument("--db", type=Path, required=True)
    p.add_argument("--stage", default="S3", choices=["S1", "S2", "S3", "T0", "T60", "T300"])
    args = p.parse_args()
    keys = json.loads(args.keys.read_text(encoding="utf-8"))
    if args.scenario not in keys["scenarios"]:
        raise SystemExit(f"Unknown scenario {args.scenario}")
    res = evaluate_db(args.db, keys["scenarios"][args.scenario], args.stage)
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
