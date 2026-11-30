"""Compare v11 address coverage, original offsets and saved bytes with independent file parsing.

Run on closed results. Supply each input to verify as --source INPUT_ID=FILE.
Uses only the standard library. A complete, well-formed LiME or ELF64 LE Core is
required for this whole-payload check. Partial evidence is reported by the product.
"""
import argparse
import bisect
from collections import defaultdict
import hashlib
import json
import mmap
from pathlib import Path
import sqlite3
import struct


def lime_ranges(raw):
    result = []
    offset = 0
    while offset < len(raw):
        magic, version, start, end = struct.unpack_from("<IIQQ", raw, offset)
        if magic != 0x4C694D45 or version != 1 or end < start:
            raise ValueError(f"Invalid LiME range at {offset}")
        size = end - start + 1
        if size > len(raw) - (offset + 32):
            raise ValueError("Truncated LiME payload")
        result.append((offset + 32, start, size))
        offset += 32 + size
    return result


def core_ranges(raw):
    if raw[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", raw, 16)[0] != 4:
        raise ValueError("Expected ELF64 little-endian Core")
    start = struct.unpack_from("<Q", raw, 32)[0]
    stride, count = struct.unpack_from("<HH", raw, 54)
    if count == 65535:
        section = struct.unpack_from("<Q", raw, 40)[0]
        count = struct.unpack_from("<I", raw, section + 44)[0]
    if stride < 56 or start + stride * count > len(raw):
        raise ValueError("Invalid ELF program-header table")
    loads, notes = {}, {}
    for index in range(count):
        kind, _, offset, va, _, size, mem_size, _ = struct.unpack_from("<IIQQQQQQ", raw, start + index * stride)
        if kind in (1, 4) and size and offset + size > len(raw):
            raise ValueError(f"Truncated ELF segment {index}")
        if kind == 1:
            loads[index] = (offset, va, size, mem_size)
        if kind == 4:
            notes[index] = (offset, size)
    return loads, notes


def require(value, message):
    if not value:
        raise ValueError(message)


def verify(db, input_id, path):
    source = db.execute("SELECT address_space FROM memory_sources WHERE input_id=?", (input_id,)).fetchone()
    require(source, f"Unknown source {input_id}")
    physical = source[0] == "physical"
    with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as raw:
        physical_spans = lime_ranges(raw) if physical else []
        starts = [p[0] for p in physical_spans]
        loads, notes = ({}, {}) if physical else core_ranges(raw)
        total = sum(p[2] for p in physical_spans) + sum(s[2] for s in loads.values())
        positions = defaultdict(int)
        note_positions = defaultdict(int)
        count = size = 0
        sql = """SELECT e.region_index,r.start_address,e.relative_offset,e.source_offset,e.byte_length,e.status,e.data
            FROM memory_extents e JOIN memory_regions r USING(input_id,region_index)
            WHERE e.input_id=? AND e.status IN ('stored','zero') ORDER BY e.region_index,e.relative_offset"""
        for index, va, delta, at, length, state, data in db.execute(sql, (input_id,)):
            require(at is not None and length > 0, "Missing source extent")
            if physical:
                key = bisect.bisect_right(starts, at) - 1
                require(key >= 0, "Extent points into a LiME header")
                base, original_va, limit = physical_spans[key]
            else:
                key = index
                base, original_va, limit, _ = loads[key]
            relative = at - base
            require(relative == positions[key] and relative + length <= limit, "Overlapping or missing input bytes")
            require(int(va, 16) + delta == original_va + relative, "Incorrect captured address")
            expected = raw[at:at + length]
            require((data if state == "stored" else bytes(length)) == expected, "Original and stored bytes differ")
            positions[key] += length
            size += length
            count += 1
        require(size == total, f"Recovered {size} of {total} declared memory bytes")
        for index, base, declared, saved in db.execute("SELECT segment_index,file_offset,declared_size,stored_size FROM elf_note_segments WHERE input_id=?", (input_id,)):
            require((base, declared) == notes[index] and declared == saved, "Wrong note geometry")
            note_positions[index] = 0
        require(set(note_positions) == set(notes), "Missing note segment")
        for index, at, data in db.execute("SELECT segment_index,relative_offset,data FROM elf_note_chunks WHERE input_id=? ORDER BY segment_index,relative_offset", (input_id,)):
            base, limit = notes[index]
            require(at == note_positions[index] and at + len(data) <= limit, "Discontinuous note")
            require(data == raw[base+at:base+at+len(data)], "Note bytes differ")
            note_positions[index] += len(data)
        require(all(note_positions[i] == length for i, (_, length) in notes.items()), "Missing note bytes")
        return {"input_id": input_id, "input_sha256": hashlib.sha256(raw).hexdigest(),
                "address_space": source[0], "matched_memory_bytes": size, "matched_extents": count,
                "matched_note_bytes": sum(note_positions.values())}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("database", type=Path)
    p.add_argument("--node", help="Exact node ID for a merged database")
    p.add_argument("--source", action="append", required=True, metavar="INPUT_ID=FILE")
    args = p.parse_args()
    with sqlite3.connect(args.database.resolve().as_uri() + "?mode=ro", uri=True) as db:
        if args.node:
            require(db.execute("SELECT 1 FROM node_reader_tables WHERE node_id=? AND table_name='memory_sources'", (args.node,)).fetchone(), "No inventory for this node")
            quoted = db.execute("SELECT quote(?)", (args.node,)).fetchone()[0]
            for name in ["memory_sources", "memory_extents", "memory_regions", "elf_note_segments", "elf_note_chunks"]:
                db.execute(f"CREATE TEMP VIEW {name} AS SELECT * FROM main.node_local_{name} WHERE source_node_id={quoted}")
        elif db.execute("SELECT 1 FROM node_reader_tables LIMIT 1").fetchone():
            raise ValueError("Select a node ID with --node")
        results = []
        for arg in args.source:
            input_id, path = arg.split("=", 1)
            results.append(verify(db, input_id, Path(path)))
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
