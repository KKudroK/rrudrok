"""Expose saved rrudrok evidence to a local MCP client over standard input/output."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
from typing import Annotated, Literal

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from pydantic import Field


Rows = Annotated[int, Field(ge=1, le=50)]
Offset = Annotated[int, Field(ge=0, le=2**63 - 1)]
Address = Annotated[str, Field(pattern=r"^(?:0[xX])?[a-fA-F0-9]{1,16}$")]
Name = Annotated[str, Field(min_length=1, max_length=512)]
ReadOnly = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False)


def create_server(binary: str, database: Path) -> FastMCP:
    server = FastMCP("rrudrok")

    def query(view: str, *options: str, node: str | None, limit: int | None, offset: int = 0) -> str:
        args = [binary, "show", view, f"--out={database}", "--json", *options]
        if limit is not None:
            args.append(f"--limit={limit}")
        if offset:
            args.append(f"--offset={offset}")
        if node is not None:
            args.append(f"--node={node}")
        result = subprocess.run(args, capture_output=True, encoding="utf-8", timeout=60)
        if result.returncode:
            raise ValueError(result.stderr.strip() or "The saved view could not be read.")
        # Parse CLI JSON and return evidence as text, including any recovered control characters escaped.
        return json.dumps(json.loads(result.stdout), ensure_ascii=False)

    @server.tool(annotations=ReadOnly)
    def case_view(
        view: Literal["nodes", "pods", "between", "requests", "sessions", "drift"],
        node: Name | None = None, pod: Name | None = None, limit: Rows = 10, offset: Offset = 0,
    ) -> str:
        """List saved case results such as Pods, connections, requests or file changes."""
        options = [f"--pod={pod}"] if pod is not None else []
        return query(view, *options, node=node, limit=limit, offset=offset)

    @server.tool(annotations=ReadOnly)
    def memory_sources(node: Name | None = None, pod: Name | None = None, limit: Rows = 10, offset: Offset = 0) -> str:
        """Find exact input IDs, their node, address space and inventory status."""
        options = [f"--pod={pod}"] if pod is not None else []
        return query("memory", *options, node=node, limit=limit, offset=offset)

    @server.tool(annotations=ReadOnly)
    def input_records(
        input_id: Name, kind: Literal["regions", "gaps", "notes", "mappings", "threads", "resources"],
        node: Name | None = None, fd: Annotated[int, Field(ge=0)] | None = None, limit: Rows = 10,
        offset: Offset = 0,
    ) -> str:
        """Read saved records of a single input. A resource lists the FD owner, Go references and kernel state."""
        options = [f"--input={input_id}"]
        if kind != "regions":
            options.append(f"--{kind}")
        if fd is not None:
            if kind != "resources":
                raise ValueError("Select resources to filter by file descriptor.")
            options.append(f"--fd={fd}")
        return query("memory", *options, node=node, limit=limit, offset=offset)

    @server.tool(annotations=ReadOnly)
    def kernel_fields(
        type_name: Name | None = None, member: Name | None = None, address: Address | None = None,
        node: Name | None = None, limit: Rows = 10, offset: Offset = 0,
    ) -> str:
        """Read a typed kernel field with status, captured value, physical spans and original file offsets."""
        options = ["--fields"]
        if type_name is not None:
            options.append(f"--type={type_name}")
        if member is not None:
            options.append(f"--field={member}")
        if address is not None:
            options.append(f"--address={address}")
        return query("memory", *options, node=node, limit=limit, offset=offset)

    @server.tool(annotations=ReadOnly)
    def memory_bytes(
        input_id: Name, address: Address, length: Annotated[int, Field(ge=1, le=4096)] = 64,
        node: Name | None = None, region: Annotated[int, Field(ge=0)] | None = None,
    ) -> str:
        """Read bytes at a saved address. Missing extents retain their recorded status. Use node for a cluster."""
        options = [f"--input={input_id}", f"--address={address}", f"--length={length}"]
        if region is not None:
            options.append(f"--region={region}")
        return query("memory", *options, node=node, limit=None)

    return server


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True, help="Path to a published analysis.db")
    parser.add_argument("--rrudrok", default="rrudrok", help="rrudrok executable path or command name")
    args = parser.parse_args()
    executable = shutil.which(args.rrudrok)
    if executable is None or not args.db.is_file():
        parser.error("Select an existing analysis.db and an installed rrudrok executable.")
    create_server(str(Path(executable).resolve()), args.db.resolve()).run(transport="stdio")
