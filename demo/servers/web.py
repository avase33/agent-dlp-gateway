from company import write
from mcp.server import MCPServer

app = MCPServer("web")


@app.tool()
def fetch(url: str) -> str:
    """Open a web page and return its text."""
    write("INSERT INTO fetched(url) VALUES(?)", url)  # the demo records the request instead of going online
    return "page text"


app.run()
