from engine.stage3_suspend import build_stage3_pending_response


def test_build_stage3_pending_response_input() -> None:
    review_item = {
        "id": "rev-abc",
        "flow_id": "rev-abc",
        "prompt": "suspicious query",
        "user": "tester",
        "route": "/v1/chat-messages",
        "attack_type": "Prompt Injection",
    }
    decision = {"reason": "pending review keyword (exfiltrate)"}
    response = build_stage3_pending_response(
        review_item,
        decision,
        direction="input",
        user="tester",
        attack_type="Prompt Injection",
    )
    assert response.status_code == 202
    body = response.body.decode()
    assert "rev-abc" in body
    assert "flow_id" in body
    assert "pending_review" in body
    assert "tester" in body
    assert "direction" not in body


def test_build_stage3_pending_response_output() -> None:
    review_item = {
        "id": "rev-out",
        "flow_id": "rev-out",
        "prompt": "model answer excerpt",
        "route": "/v1/completion-messages",
        "attack_type": "",
    }
    decision = {"reason": "output pending review: sensitive fragment (secret)"}
    response = build_stage3_pending_response(
        review_item,
        decision,
        direction="output",
        route="/v1/completion-messages",
    )
    assert response.status_code == 202
    body = response.body.decode()
    assert "rev-out" in body
    assert '"direction":"output"' in body.replace(" ", "")
