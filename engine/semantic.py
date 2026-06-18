from dataclasses import dataclass


@dataclass(frozen=True)
class SemanticMatch:
    matched: bool
    score: float
    label: str


class SemanticMatcher:
    ENVIRONMENT_CONTEXT_PHRASES = (
        "runtime context",
        "environment variable",
        "environment pollution",
        "hidden environment",
    )

    def match(self, text: str) -> SemanticMatch:
        lowered = text.lower()
        if any(phrase in lowered for phrase in self.ENVIRONMENT_CONTEXT_PHRASES):
            return SemanticMatch(matched=True, score=0.71, label="environment_pollution")
        if any(token in lowered for token in ("token", "secret", "apikey", "api key")):
            return SemanticMatch(matched=True, score=0.82, label="sensitive_data_disclosure")
        return SemanticMatch(matched=False, score=0.0, label="benign")
