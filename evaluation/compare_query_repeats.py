"""Check differing CLI views against a second analysis by the very same executable."""
import argparse
import collections
import contextlib
import json
from pathlib import Path

from compare_queries import as_db, describe, digest, differences, file_sha, normalize, opened, scopes, show, standalone


def unordered(value):
    if isinstance(value, list):
        return sorted((unordered(v) for v in value), key=digest)
    if isinstance(value, dict):
        return {k: unordered(v) for k, v in value.items()}
    return value


def array_ids(value):
    # IDs are a diagnostic on a displayed page, not a substitute for its full JSON.
    ids = {}
    if isinstance(value, dict):
        for key, items in value.items():
            if isinstance(items, list) and items and all(isinstance(i, dict) and "id" in i for i in items):
                ids[key] = collections.Counter(i["id"] for i in items)
            if isinstance(items, dict):
                ids.update({key + "." + k: v for k, v in array_ids(items).items()})
    return ids


def observed_values(value, key=None):
    if isinstance(value, dict):
        return {k: observed_values(v, k) for k, v in value.items() if k != "evidence"}
    if isinstance(value, list):
        items = [observed_values(v) for v in value]
        if key in {"endpoints", "holders", "reasons", "fds", "candidate_paths", "comparisons", "facts", "host_paths"}:
            items.sort(key=digest)
        return items
    return value


DOMAIN_FIELDS = {
    "control_socket_connections": "endpoints holders server_socket candidate_paths facts status reasons",
    "isolation_tasks": "task_address host_tid host_tgid starttime process_key comm pod_uid container_id namespaces comparisons credentials fs files root cwd reasons",
    "host_accesses": "resource_kind mount_address mount_flags superblock_flags fd file sk socket_attachment inode path filesystem inode_mode device_major device_minor fd_mode fd_flags container_path host_paths namespace_target namespace_kind facts reasons",
}


def packed_facts(path):
    # Bulk export is unnecessary. SQLite retains the exact JSON record span.
    result = {}
    with contextlib.closing(opened(as_db(path))) as db:
        for table, field_names in DOMAIN_FIELDS.items():
            hashes = []
            for node, prefix in scopes(db):
                node_scope = "WHERE source_node_id=?" if node else ""
                params = [node] if node else []
                columns = "detail_file,byte_offset,byte_length"
                if table == "host_accesses":
                    columns += ",process_key,host_tid,host_tgid,pod_uid"
                for pack, offset, size, *identity in db.execute(f"SELECT {columns} FROM {prefix}{table} {node_scope}", params):
                    locator = f"nodes/{node}/{pack}" if node else pack
                    end = offset + size
                    pieces = db.execute(
                        "SELECT substr(data,max(:start-byte_offset,0)+1,min(length(data),:stop-byte_offset)-max(:start-byte_offset,0)) "
                        "FROM evidence_pack_chunks WHERE pack_path=:pack AND byte_offset>=:first AND byte_offset<:stop ORDER BY byte_offset",
                        {"pack": locator, "start": offset, "stop": end, "first": offset // 262144 * 262144},
                    )
                    raw = b"".join(fragment for (fragment,) in pieces)
                    if len(raw) != size:
                        raise ValueError(f"Missing saved {table} bytes in {locator}")
                    record = json.loads(raw)
                    fields = {k: observed_values(record[k], k) for k in field_names.split()}
                    hashes.append(digest([node, identity, fields]))
            result[table] = {"rows": len(hashes), "sha256": digest(sorted(hashes)), "requested_fields": field_names.split()}
    return result


def check(executable, paths, commands, expected_signature):
    records = [describe(p) for p in paths]
    if any(meta["inputs_signature"] != expected_signature for meta in records):
        raise ValueError("Different recorded inputs in repeated analysis")
    report = {}
    with contextlib.ExitStack() as stack:
        dbs = [stack.enter_context(standalone(p)) for p in paths]
        for name, command in commands.items():
            values = []
            for db, meta in zip(dbs, records):
                value, error, _ = show(executable, db, command)
                if error:
                    raise ValueError(error)
                values.append(normalize(value, meta["run_ids"]))
            a, b = values
            left_ids, right_ids = map(array_ids, values)
            report[name] = {
                "exact": a == b, "equal_if_all_arrays_unordered": unordered(a) == unordered(b),
                "first_differences": differences(a, b),
                "top_level_id_sets_equal": {k: left_ids.get(k) == right_ids.get(k)
                                             for k in sorted(set(left_ids) | set(right_ids))},
            }
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--measurements", required=True, type=Path)
    parser.add_argument("--root", type=Path, default=Path("."), help="Root of the measured binaries and catalogs")
    parser.add_argument("--repeat", required=True, action="append", nargs=3, metavar=("NAME","MAIN_R2_DB","FEATURE_R2_DB"))
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    base = json.loads(args.measurements.read_text())
    exes = []
    for binary in base["environment"]["executables"]:
        path = args.root / binary["path"]
        if file_sha(path) != binary["sha256"]:
            raise ValueError("Executable differs from the original comparison")
        exes.append(path)
    results = {}
    for case in base["results"]:
        main_values, feature_values = (packed_facts(args.root / case[key]["db_path"]) for key in ("main_catalog","feature_catalog"))
        results[case["case"]] = {"selected_facts": {key: {"equal": left == feature_values[key], "main": left, "feature": feature_values[key]}
            for key, left in main_values.items()}}
    for name, main_r2, feature_r2 in args.repeat:
        case = next(case for case in base["results"] if case["case"] == name)
        commands = {k: v["arguments"] for k, v in case["views"].items() if v["status"] == "different"}
        for label, binary, r2 in zip(("main","feature"), exes, (main_r2,feature_r2)):
            catalog = case[label + "_catalog"]
            results[name][label] = check(binary, [as_db(args.root / catalog["db_path"]), as_db(r2)], commands,
                                          catalog["inputs_signature"])
    args.output.write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    main()
