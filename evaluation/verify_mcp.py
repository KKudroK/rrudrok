"""Open the stdio server with the MCP SDK and compare its answers with the same CLI."""

import argparse
import asyncio
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


def digest(file):
    with file.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


async def verify(args):
    server = Path(__file__).resolve().parents[1] / "mcp_server" / "server.py"
    params = StdioServerParameters(command=sys.executable, args=[
        str(server), "--db", str(args.db), "--rrudrok", str(args.rrudrok),
    ])
    before = digest(args.db)
    cases = [
        ("case_view", {"view": "pods"}, ["pods"]),
        ("memory_sources", {}, ["memory"]),
        ("input_records", {"input_id": args.input, "kind": "resources", "fd": args.fd},
         ["memory", "--input", args.input, "--resources", "--fd", str(args.fd)]),
        ("kernel_fields", {"type_name": args.type, "member": args.member, "address": args.owner},
         ["memory", "--fields", "--type", args.type, "--field", args.member, "--address", args.owner]),
        ("memory_bytes", {"input_id": args.lime, "address": args.physical, "length": args.length},
         ["memory", "--input", args.lime, "--address", args.physical, "--length", str(args.length)]),
    ]
    summaries = []
    async with stdio_client(params) as (receive, send), ClientSession(receive, send) as session:
        protocol = await session.initialize()
        listed = (await session.list_tools()).tools
        assert {t.name for t in listed} == {c[0] for c in cases}
        assert all(t.annotations.readOnlyHint for t in listed)
        for tool, request, command in cases:
            if args.node is not None:
                request["node"] = args.node
                command.extend(["--node", args.node])
            result = await session.call_tool(tool, request)
            if tool != "memory_bytes":
                command.extend(["--limit", "10"])
            expected = json.loads(subprocess.check_output(
                [args.rrudrok, "show", *command, "--out", args.db, "--json"], text=True
            ))
            assert not result.isError and expected and json.loads(result.content[0].text) == expected, tool
            summaries.append({"tool": tool, "same_as_cli": True})
        invalid = await session.call_tool("memory_bytes", {"input_id": args.lime, "address": "0", "length": 4097})
        assert invalid.isError
        for offset in (0, 1):
            page = await session.call_tool("kernel_fields", {"limit": 1, "offset": offset, "node": args.node})
            command = [args.rrudrok, "show", "memory", "--fields", "--limit=1", f"--offset={offset}", "--out", args.db, "--json"]
            if args.node:
                command.append(f"--node={args.node}")
            expected = json.loads(subprocess.check_output(command, text=True))
            assert not page.isError and len(expected) == 1 and json.loads(page.content[0].text) == expected
            if offset:
                assert expected != first_page
            else:
                first_page = expected
    assert before == digest(args.db)
    print(json.dumps({"protocol": protocol.protocolVersion, "tools": summaries, "rejects_oversize": True, "field_pagination": True,
                      "db_sha256_unchanged": before}, indent=2))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--rrudrok", type=Path, required=True)
    p.add_argument("--db", type=Path, required=True)
    for key in ("input", "type", "member", "owner", "physical"):
        p.add_argument(f"--{key}", required=True)
    p.add_argument("--node")
    p.add_argument("--lime", default="lime:primary")
    p.add_argument("--fd", type=int, default=1)
    p.add_argument("--length", type=int, default=8)
    asyncio.run(verify(p.parse_args()))
