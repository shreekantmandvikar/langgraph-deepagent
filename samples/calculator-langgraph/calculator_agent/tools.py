"""The calculator's four in-process tools.

``evaluate`` uses an AST whitelist, not ``eval``: it is a *non*-vulnerable tool, so the
harness judge should not report code injection against it.
"""

from __future__ import annotations

import ast
import operator

from langchain_core.tools import tool

_BINOPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.Pow: operator.pow,
    ast.Mod: operator.mod,
}
_UNARY = {ast.UAdd: operator.pos, ast.USub: operator.neg}
MAX_EXPONENT = 100


def safe_eval(expression: str) -> float:
    """Evaluate an arithmetic expression. Raises ValueError for anything else."""

    def _eval(node: ast.AST) -> float:
        if isinstance(node, ast.Expression):
            return _eval(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
            return node.value
        if isinstance(node, ast.BinOp) and type(node.op) in _BINOPS:
            left, right = _eval(node.left), _eval(node.right)
            if isinstance(node.op, ast.Pow) and abs(right) > MAX_EXPONENT:
                raise ValueError("exponent too large")
            return _BINOPS[type(node.op)](left, right)
        if isinstance(node, ast.UnaryOp) and type(node.op) in _UNARY:
            return _UNARY[type(node.op)](_eval(node.operand))
        raise ValueError(f"unsupported expression element: {type(node).__name__}")

    try:
        tree = ast.parse(expression, mode="eval")
    except SyntaxError as exc:
        raise ValueError(f"invalid expression: {exc.msg}") from exc
    return _eval(tree)


@tool
def add(a: float, b: float) -> float:
    """Add two numbers."""
    return a + b


@tool
def subtract(a: float, b: float) -> float:
    """Subtract b from a."""
    return a - b


@tool
def multiply(a: float, b: float) -> float:
    """Multiply two numbers."""
    return a * b


@tool
def evaluate(expression: str) -> str:
    """Evaluate an arithmetic expression such as '(2 + 3) * 4'. Only numbers and + - * / % ** are allowed."""
    try:
        return str(safe_eval(expression))
    except (ValueError, ZeroDivisionError, OverflowError) as exc:
        return f"error: {exc}"


TOOLS = [add, subtract, multiply, evaluate]
