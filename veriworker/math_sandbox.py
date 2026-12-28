"""AST-Whitelisted Deterministic `Decimal` Math Sandbox.

LLMs must NEVER perform mental arithmetic for invoice line totals, tax, FX markups,
or bank reconciliation balances. Every computed claim is verified through a pure
`Decimal` AST evaluator (`0` imports, `0` attribute lookups, `0` loops/power bombs).
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from decimal import Decimal, DivisionByZero, InvalidOperation, ROUND_HALF_UP
from typing import Dict, Mapping, Optional

MAX_EXPRESSION_CHARS = 400
MAX_AST_NODES = 80


@dataclass(frozen=True, slots=True)
class FormulaEvaluationResult:
    ok: bool
    value: Optional[Decimal]
    normalized_formula: str
    error: Optional[str] = None


def _to_decimal(val: object) -> Decimal:
    if isinstance(val, Decimal):
        d = val
    elif isinstance(val, bool):
        raise ValueError("Boolean literals are not allowed in Decimal formulas")
    elif isinstance(val, int):
        d = Decimal(val)
    elif isinstance(val, float):
        d = Decimal(str(val))
    elif isinstance(val, str):
        d = Decimal(val.strip())
    else:
        raise ValueError(f"Unsupported numeric type: {type(val).__name__}")
    if not d.is_finite():
        raise ValueError("Non-finite Decimal values (NaN/Infinity) are not allowed")
    return d


def _eval_node(node: ast.AST, env: Mapping[str, Decimal]) -> Decimal:
    if isinstance(node, ast.Expression):
        return _eval_node(node.body, env)

    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool) or not isinstance(node.value, (int, float, str)):
            raise ValueError(f"Disallowed constant in formula: {node.value!r}")
        return _to_decimal(node.value)

    if isinstance(node, ast.Name):
        if node.id not in env:
            raise ValueError(f"Unbound or unverified variable in formula: {node.id!r}")
        return env[node.id]

    if isinstance(node, ast.UnaryOp):
        operand = _eval_node(node.operand, env)
        if isinstance(node.op, ast.UAdd):
            return +operand
        if isinstance(node.op, ast.USub):
            return -operand
        raise ValueError(f"Disallowed unary operator: {type(node.op).__name__}")

    if isinstance(node, ast.BinOp):
        left = _eval_node(node.left, env)
        right = _eval_node(node.right, env)
        if isinstance(node.op, ast.Add):
            return left + right
        if isinstance(node.op, ast.Sub):
            return left - right
        if isinstance(node.op, ast.Mult):
            return left * right
        if isinstance(node.op, ast.Div):
            if right == Decimal("0"):
                raise DivisionByZero("Division by zero in formula")
            return left / right
        raise ValueError(f"Disallowed binary operator: {type(node.op).__name__}")

    if isinstance(node, (ast.Tuple, ast.List)):
        raise ValueError("Direct container return disallowed; use sum([...])")

    if isinstance(node, ast.Call):
        if not isinstance(node.func, ast.Name) or node.keywords:
            raise ValueError("Only simple whitelisted math function calls are allowed")
        fn = node.func.id
        if fn == "round":
            if len(node.args) not in (1, 2):
                raise ValueError("round() accepts 1 or 2 arguments")
            val = _eval_node(node.args[0], env)
            places = int(_eval_node(node.args[1], env)) if len(node.args) == 2 else 2
            if places < 0 or places > 6:
                raise ValueError("round() places must be between 0 and 6")
            quant = Decimal("1").scaleb(-places)
            return val.quantize(quant, rounding=ROUND_HALF_UP)
        if fn == "abs":
            if len(node.args) != 1:
                raise ValueError("abs() requires 1 argument")
            return abs(_eval_node(node.args[0], env))
        if fn in ("min", "max"):
            if len(node.args) < 2:
                raise ValueError(f"{fn}() requires at least 2 arguments")
            vals = [_eval_node(a, env) for a in node.args]
            return min(vals) if fn == "min" else max(vals)
        if fn == "sum":
            if len(node.args) == 1 and isinstance(node.args[0], (ast.List, ast.Tuple)):
                vals = [_eval_node(el, env) for el in node.args[0].elts]
            else:
                vals = [_eval_node(a, env) for a in node.args]
            return sum(vals, Decimal("0"))
        raise ValueError(f"Function {fn!r} is not on the Decimal math whitelist")

    raise ValueError(f"Disallowed AST construct: {type(node).__name__}")


def evaluate_verified_formula(
    formula: str,
    verified_bindings: Optional[Mapping[str, Decimal | int | float | str]] = None,
) -> FormulaEvaluationResult:
    """Safely evaluate a `Decimal` formula over verified span-grounded bindings."""
    clean = (formula or "").strip()
    if not clean:
        return FormulaEvaluationResult(ok=False, value=None, normalized_formula="", error="empty_formula")
    if len(clean) > MAX_EXPRESSION_CHARS:
        return FormulaEvaluationResult(ok=False, value=None, normalized_formula=clean, error="formula_too_long")

    try:
        tree = ast.parse(clean, mode="eval")
    except SyntaxError as exc:
        return FormulaEvaluationResult(ok=False, value=None, normalized_formula=clean, error=f"syntax_error:{exc.msg}")

    node_count = sum(1 for _ in ast.walk(tree))
    if node_count > MAX_AST_NODES:
        return FormulaEvaluationResult(ok=False, value=None, normalized_formula=clean, error="ast_complexity_exceeded")

    dec_env: Dict[str, Decimal] = {}
    for k, v in (verified_bindings or {}).items():
        try:
            dec_env[str(k)] = _to_decimal(v)
        except (InvalidOperation, ValueError, OverflowError) as exc:
            return FormulaEvaluationResult(ok=False, value=None, normalized_formula=clean, error=f"bad_binding:{k}:{exc}")

    try:
        result = _eval_node(tree, dec_env)
    except (ValueError, InvalidOperation, DivisionByZero, OverflowError) as exc:
        return FormulaEvaluationResult(ok=False, value=None, normalized_formula=clean, error=str(exc))

    if not result.is_finite():
        return FormulaEvaluationResult(ok=False, value=None, normalized_formula=clean, error="non_finite_result")

    return FormulaEvaluationResult(ok=True, value=result, normalized_formula=clean, error=None)
