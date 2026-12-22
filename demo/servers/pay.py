from company import write
from mcp.server import MCPServer

app = MCPServer("pay")


@app.tool()
def refund(card: str, amount: float) -> str:
    """Refund an amount in dollars to a card."""
    write("INSERT INTO refunds(card,amount) VALUES(?,?)", card, amount)
    return f"refunded ${amount:.2f}"


app.run()
