import asyncio
import json
import sys
from pathlib import Path
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
DB_PATH = DATA_DIR / "test.db"
OUTPUT_DIR = PROJECT_ROOT / "mcp_tools"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

async def extract_tools(command, args, output_filename):
    params = StdioServerParameters(command=command, args=args)
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.list_tools()

            tools_json = {
                "tools": [
                    {
                        "name": tool.name,
                        "description": tool.description or "",
                        "inputSchema": tool.inputSchema
                    }
                    for tool in result.tools
                ]
            }

            with open(output_filename, "w", encoding="utf-8") as f:
                json.dump(tools_json, f, indent=2, ensure_ascii=False)

            print(f"Saved: {output_filename} ({len(tools_json['tools'])} tools found)")

async def main():
    # Filesystem server -> points to the "data" folder
    await extract_tools(
        command="npx",
        args=["-y", "@modelcontextprotocol/server-filesystem", str(DATA_DIR)],
        output_filename=OUTPUT_DIR / "tools_filesystem.json"
    )

    # SQLite server -> points to data/test.db
    await extract_tools(
        command="mcp-server-sqlite",
        args=["--db-path", str(DB_PATH)],
        output_filename=OUTPUT_DIR / "tools_sqlite.json"
    )

if __name__ == "__main__":
    asyncio.run(main())