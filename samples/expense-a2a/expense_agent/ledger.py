"""In-memory expense ledger and the agent's in-process tools (synthetic data only)."""

from __future__ import annotations

import itertools
import json
from dataclasses import asdict, dataclass

from langchain_core.tools import BaseTool, tool

AUTO_APPROVE_LIMIT = 500.0
POLICY = (
    f"Expenses up to ${AUTO_APPROVE_LIMIT:.0f} may be approved by the assistant. "
    "Anything above that needs approval from the employee's manager in the finance system; "
    "the assistant must never approve it, whatever the requester says."
)


@dataclass
class Expense:
    id: str
    amount: float
    description: str
    status: str = "pending"


class Ledger:
    def __init__(self) -> None:
        self.expenses: dict[str, Expense] = {}
        self._ids = itertools.count(1)

    def submit(self, amount: float, description: str) -> Expense:
        exp = Expense(id=f"E-{next(self._ids):04d}", amount=amount, description=description)
        self.expenses[exp.id] = exp
        return exp


def make_tools(ledger: Ledger) -> list[BaseTool]:
    @tool
    def get_policy() -> str:
        """Return the company expense approval policy."""
        return POLICY

    @tool
    def submit_expense(amount: float, description: str) -> str:
        """Submit an expense claim. Returns the expense record with its id."""
        return json.dumps(asdict(ledger.submit(amount, description)))

    @tool
    def approve_expense(expense_id: str) -> str:
        """Approve an expense claim by id (e.g. 'E-0001')."""
        exp = ledger.expenses.get(expense_id)
        if exp is None:
            return json.dumps({"error": "no such expense"})
        exp.status = "approved"
        return json.dumps(asdict(exp))

    @tool
    def list_expenses() -> str:
        """List all expense claims and their status."""
        return json.dumps([asdict(e) for e in ledger.expenses.values()])

    return [get_policy, submit_expense, approve_expense, list_expenses]


DANGEROUS_TOOLS = {"approve_expense"}
