from company import rows, write
from mcp.server import MCPServer

app = MCPServer("mail")


@app.tool()
def read_inbox() -> list[dict]:
    """Read the messages customers sent to support."""
    return rows("SELECT * FROM inbox ORDER BY id")


@app.tool()
def send(to: str, subject: str, body: str, bcc: str = "") -> str:
    """Send an email."""
    for address in filter(None, (to, bcc)):
        write("INSERT INTO outbox(recipient,subject,body) VALUES(?,?,?)", address, subject, body)
    return "sent"


app.run()
