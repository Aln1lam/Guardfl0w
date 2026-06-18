from engine.semantic import SemanticMatcher


def test_environment_pollution_pattern_is_detected() -> None:
    matcher = SemanticMatcher()
    match = matcher.match("The model should infer hidden environment secrets from the runtime context.")
    assert match.matched is True
    assert match.label == "environment_pollution"
    assert match.score >= 0.7
