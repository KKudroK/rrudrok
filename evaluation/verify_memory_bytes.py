"""Compare Schema v13 address coverage, original offsets, and content_blobs bytes against raw LiME/ELF Core inputs.

Run on completed Schema v13 results. Supply each input to verify as --source INPUT_ID=FILE.
Uses only the Python standard library.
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


def lz4_decompress_block(src: bytes, raw_size: int) -> bytes:
    """Decode raw LZ4 block bytes (matching crates/rrudrok-storage/src/lz4_block.rs)."""
    out = bytearray()
    i = 0
    n = len(src)
    while i < n:
        token = src[i]
        i += 1
        lit_len = token >> 4
        if lit_len == 15:
            while True:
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
            raise ValueError("Invalid LZ4 back-reference offset")
        match_len = (token & 0x0F) + 4
        if (token & 0x0F) == 15:
            while True:
                b = src[i]
                i += 1
                match_len += b
                if b != 255:
                    break
        for _ in range(match_len):
            out.append(out[-offset])
    if len(out) != raw_size:
        raise ValueError(f"LZ4 length mismatch: got {len(out)}, expected {raw_size}")
    return bytes(out)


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
        kind, _, offset, va, _, size, mem_size, _ = struct.unpack_from(
            "<IIQQQQQQ", raw, start + index * stride
        )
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


def unpack_blob(encoding: str, raw_length: int, data: bytes) -> bytes:
    if encoding == "raw":
        require(len(data) == raw_length, f"Raw blob length mismatch: {len(data)} vs {raw_length}")
        return data
    if encoding == "lz4":
        return lz4_decompress_block(data, raw_length)
    raise ValueError(f"Unsupported blob encoding {encoding}")


def verify_v13(db: sqlite3.Connection, input_id: str, path: Path, node_id: str):
    source = db.execute(
        "SELECT address_space FROM inputs WHERE node_id=? AND input_id=? AND address_space IS NOT NULL",
        (node_id, input_id),
    ).fetchone()
    require(source, f"Unknown input {input_id} on node {node_id}")
    physical = source[0] == "physical"

    with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as raw:
        physical_spans = lime_ranges(raw) if physical else []
        starts = [p[0] for p in physical_spans]
        loads, notes = ({}, {}) if physical else core_ranges(raw)
        total = sum(p[2] for p in physical_spans) + sum(s[2] for s in loads.values())
        positions = defaultdict(int)
        note_positions = defaultdict(int)
        count = size = 0

        sql = """
            SELECT e.region_index, r.start_addr_be, e.extent_offset, e.source_file_offset,
                   e.byte_length, e.status, b.encoding, b.raw_length, b.data
            FROM memory_extents e
            JOIN memory_regions r
              ON r.node_id = e.node_id AND r.input_id = e.input_id AND r.region_index = e.region_index
            LEFT JOIN content_blobs b ON b.sha256 = e.content_sha256
            WHERE e.node_id = ? AND e.input_id = ? AND r.kind != 'elf_pt_note'
              AND e.status IN ('stored', 'zero')
            ORDER BY e.region_index, e.extent_offset
        """
        for index, va_be, delta, at, length, state, encoding, raw_length, data in db.execute(
            sql, (node_id, input_id)
        ):
            require(at is not None and length > 0, "Missing source extent")
            va = int.from_bytes(va_be, "big")
            if physical:
                key = bisect.bisect_right(starts, at) - 1
                require(key >= 0, "Extent points into a LiME header")
                base, original_va, limit = physical_spans[key]
            else:
                key = index
                base, original_va, limit, _ = loads[key]
            relative = at - base
            require(
                relative == positions[key] and relative + length <= limit,
                "Overlapping or missing input bytes",
            )
            require(va + delta == original_va + relative, "Incorrect captured address")
            expected = raw[at : at + length]
            if state == "stored":
                require(data is not None, "Missing content_blobs row for stored extent")
                actual = unpack_blob(encoding, raw_length, data)
            else:
                actual = bytes(length)
            require(actual == expected, "Original and stored bytes differ")
            positions[key] += length
            size += length
            count += 1
        require(size == total, f"Recovered {size} of {total} declared memory bytes")

        seg_rows = db.execute(
            "SELECT region_index, coalesce(file_offset, 0), byte_length, coalesce(file_length, 0) "
            "FROM memory_regions WHERE node_id=? AND input_id=? AND kind='elf_pt_note'",
            (node_id, input_id),
        )
        for index, base, declared, saved in seg_rows:
            require((base, declared) == notes[index] and declared == saved, "Wrong note geometry")
            note_positions[index] = 0
        require(set(note_positions) == set(notes), "Missing note segment")

        chunk_rows = db.execute(
            """
            SELECT e.region_index, e.extent_offset, e.byte_length, b.encoding, b.raw_length, b.data
            FROM memory_extents e
            JOIN memory_regions r
              ON r.node_id = e.node_id AND r.input_id = e.input_id AND r.region_index = e.region_index
            JOIN content_blobs b ON b.sha256 = e.content_sha256
            WHERE e.node_id = ? AND e.input_id = ? AND r.kind = 'elf_pt_note'
            ORDER BY e.region_index, e.extent_offset
            """,
            (node_id, input_id),
        )
        for index, at, _length, encoding, raw_length, data in chunk_rows:
            base, limit = notes[index]
            chunk = unpack_blob(encoding, raw_length, data)
            require(at == note_positions[index] and at + len(chunk) <= limit, "Discontinuous note")
            require(chunk == raw[base + at : base + at + len(chunk)], "Note bytes differ")
            note_positions[index] += len(chunk)
        require(
            all(note_positions[i] == length for i, (_, length) in notes.items()),
            "Missing note bytes",
        )
        return {
            "input_id": input_id,
            "input_sha256": hashlib.sha256(raw).hexdigest(),
            "address_space": source[0],
            "matched_memory_bytes": size,
            "matched_extents": count,
            "matched_note_bytes": sum(note_positions.values()),
        }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("database", type=Path)
    p.add_argument("--node", help="Exact node_id for a multi-node database")
    p.add_argument("--source", action="append", required=True, metavar="INPUT_ID=FILE")
    args = p.parse_args()
    with sqlite3.connect(args.database.resolve().as_uri() + "?mode=ro", uri=True) as db:
        uv = db.execute("pragma user_version").fetchone()[0]
        require(uv == 13, f"Expected Schema v13 analysis.db, got v{uv}")
        nodes = [r[0] for r in db.execute("SELECT node_id FROM capture_nodes ORDER BY node_id")]
        node_id = args.node
        if node_id:
            require(node_id in nodes, f"Unknown node {node_id}")
        elif len(nodes) == 1:
            node_id = nodes[0]
        else:
            raise ValueError("Select a node_id with --node")
        results = []
        for arg in args.source:
            input_id, path = arg.split("=", 1)
            results.append(verify_v13(db, input_id, Path(path), node_id=node_id))
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
