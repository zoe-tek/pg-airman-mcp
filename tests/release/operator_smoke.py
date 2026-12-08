"""Run inside the candidate image with AIRMAN_MCP_DATABASE_URL and PG_MINOR set."""

import asyncio
import os

from mcp import ClientSession, StdioServerParameters, stdio_client


async def main() -> None:
    major, minor = map(int, os.environ["PG_MINOR"].split("."))
    expected_version = str(major * 10000 + minor)
    params = StdioServerParameters(
        command="pg-airman-mcp",
        args=["--access-mode=restricted", "--transport=stdio"],
        env=dict(os.environ),
    )
    async with asyncio.timeout(60), stdio_client(params) as (reader, writer):
        async with ClientSession(reader, writer) as client:
            await client.initialize()
            names = {tool.name for tool in (await client.list_tools()).tools}
            for name, arguments, expected in (
                ("execute_sql", {"sql": "SHOW server_version_num"}, expected_version),
                ("list_schemas", {}, "information_schema"),
            ):
                if name not in names:
                    raise RuntimeError(f"Missing MCP tool {name}")
                result = await client.call_tool(name, arguments)
                if result.isError or not any(
                    item.type == "text" and expected in item.text
                    for item in result.content
                ):
                    raise RuntimeError(f"{name} did not return the expected result")
    print(f"MCP query and schema discovery passed for PostgreSQL {major}.{minor}")


if __name__ == "__main__":
    asyncio.run(main())
