"""AC2: 200+ synthetic samples, recall targets and false-positive measurement."""
import json

from app.redaction import detect, evaluate, load_samples, redact, restore


def test_shipped_sample_count_and_content():
    samples = load_samples()
    assert len(samples) >= 200
    assert all(s["source"] == "synthetic" for s in samples)
    assert all(s["expected"] for s in samples)


def test_recall_targets():
    metrics = evaluate(load_samples())
    assert metrics["recall_by_type"]["PHONE"] == 1.0
    assert metrics["recall_by_type"]["ID"] == 1.0
    assert metrics["recall_by_type"]["NAME"] >= 0.95
    assert metrics["recall_by_type"]["ADDRESS"] >= 0.95
    assert metrics["detected_spans"] >= 200


def test_boundary_cases():
    text = "电话 138 0013 8000 或 138-0013-8000；住址：广东省深圳市南山区科技园科苑路88号3栋502室；申请人 John Smith。"
    redacted, spans = redact(text)
    assert "〔PHONE_1〕" in redacted and "〔PHONE_2〕" in redacted
    assert "〔ADDRESS_1〕" in redacted and "〔NAME_1〕" in redacted
    assert "138 0013 8000" not in redacted and "John Smith" not in redacted
    assert {s.type for s in spans} == {"PHONE", "ADDRESS", "NAME"}


def test_restore_requires_explicit_mapping():
    redacted, spans = redact("姓名：李建国，手机：13800138000")
    assert restore(redacted, {}) == redacted
    mapping = {s.token: s.value for s in spans}
    assert restore(redacted, mapping) == "姓名：李建国，手机：13800138000"


def test_evaluation_report_is_json_serializable():
    assert json.dumps(evaluate(load_samples()))
