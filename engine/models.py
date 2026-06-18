from pydantic import BaseModel, Field


class ToolCallContext(BaseModel):
    tool_name: str = Field(..., description="Name of the invoked tool")
    parameters: dict[str, object] = Field(default_factory=dict, description="Tool invocation parameters")


class SecurityDecision(BaseModel):
    action: str = Field(..., pattern="^(allow|block|suspicious|pending_review)$")
    reason: str = Field(..., description="Decision reason")


class SecuritySignal(BaseModel):
    category: str = Field(..., description="Attack category")
    score: float = Field(..., ge=0.0, le=1.0, description="Risk score")
    reason: str = Field(..., description="Why the request was flagged")


class GrayTrafficPrediction(BaseModel):
    is_attack: bool = Field(..., description="Whether the traffic is malicious")
    confidence: float = Field(..., ge=0.0, le=1.0, description="Model confidence")
    attack_type: str = Field(..., description="Attack category label")
    latency_ms: float = Field(default=0.0, ge=0.0, description="Inference latency in milliseconds")
