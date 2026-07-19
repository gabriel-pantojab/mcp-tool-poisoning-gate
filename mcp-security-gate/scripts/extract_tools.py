import json
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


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