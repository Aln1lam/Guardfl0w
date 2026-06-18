from pydantic import BaseModel

from engine.models import SecuritySignal
from engine.stage1_input import input_stage1_check


class RuleResult(BaseModel):
    allowed: bool
    signal: SecuritySignal | None = None


class SimpleRuleEngine:
    """兼容旧测试：委托给 Input Stage 1。"""

    def evaluate(self, text: str) -> RuleResult:
        result = input_stage1_check({"tool_name": "echo", "parameters": {"message": text}})
        if result["action"] == "block":
            return RuleResult(
                allowed=False,
                signal=SecuritySignal(
                    category="prompt_injection",
                    score=0.95,
                    reason=result["reason"],
                ),
            )
        return RuleResult(allowed=True)
