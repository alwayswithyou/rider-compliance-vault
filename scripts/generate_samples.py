"""Generate deterministic, purely synthetic PII samples for redaction QA.

Run: python scripts/generate_samples.py
No real personal data is generated or shipped.
"""
from __future__ import annotations

import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from app.redaction.sdk import ID_CHECK, ID_WEIGHTS  # noqa: E402

RNG = random.Random(20261128)

NAMES = [
    "李建国", "王秀英", "张伟", "陈敏", "刘洋", "赵磊", "孙丽", "周杰", "吴芳", "郑强",
    "欧阳明", "司马相如", "黄志强", "林晓东", "何淑芬", "高翔", "马丽", "罗文", "梁静", "宋涛",
]
FOREIGN = ["John Smith", "Emily Chen", "Michael Jordan", "Anna Lee", "Robert Brown"]
AREAS = ["110101", "310101", "330106", "510107", "440305", "420111"]
ROADS = [
    "广东省深圳市南山区科技园科苑路{n}号{b}栋{r}室",
    "北京市朝阳区建国路{n}号华贸中心{r}室",
    "浙江省杭州市余杭区文一西路{n}号{b}幢{r}室",
    "上海市浦东新区张江镇祖冲之路{n}号",
    "成都市武侯区天府大道{n}号{b}栋{r}室",
]


def make_id() -> str:
    base = (
        RNG.choice(AREAS)
        + f"{RNG.randint(1985, 2000):04d}{RNG.randint(1, 12):02d}{RNG.randint(1, 28):02d}"
        + f"{RNG.randint(0, 999):03d}"
    )
    return base + ID_CHECK[sum(int(c) * w for c, w in zip(base, ID_WEIGHTS)) % 11]


def _luhn_digit(partial: str) -> str:
    digits = [int(c) for c in partial]
    for candidate in range(10):
        total = 0
        for i, digit in enumerate(reversed(digits + [candidate])):
            if i % 2 == 1:
                digit *= 2
                if digit > 9:
                    digit -= 9
            total += digit
        if total % 10 == 0:
            return str(candidate)
    return "0"


def make_bank() -> str:
    partial = RNG.choice(["6222", "6217", "6228"]) + "".join(str(RNG.randint(0, 9)) for _ in range(11))
    return partial + _luhn_digit(partial)


def make_phone() -> str:
    return "1" + RNG.choice("35789") + "".join(str(RNG.randint(0, 9)) for _ in range(9))


def spaced(value: str, first: int, second: int) -> str:
    return f"{value[:first]} {value[first:second]} {value[second:]}"


def hyphenated(value: str) -> str:
    return f"{value[:3]}-{value[3:7]}-{value[7:]}"


def make_address() -> str:
    return RNG.choice(ROADS).format(n=RNG.randint(1, 999), b=RNG.randint(1, 20), r=RNG.randint(101, 2500))


def build_samples() -> list[dict]:
    samples: list[dict] = []
    for i in range(60):
        name, foreign = NAMES[i % len(NAMES)], FOREIGN[i % len(FOREIGN)]
        phone, id_card, bank, address = make_phone(), make_id(), make_bank(), make_address()
        phone_h, phone_s = hyphenated(phone), spaced(phone, 3, 7)
        id_s = spaced(id_card, 6, 14)
        bank_s = spaced(bank, 4, 8)

        variants = [
            (f"姓名：{name}，手机号：{phone}。", [
                {"type": "NAME", "value": name}, {"type": "PHONE", "value": phone}]),
            (f"联系人 {name} 的电话 {phone_h}，身份证 {id_s}。", [
                {"type": "NAME", "value": name}, {"type": "PHONE", "value": phone_h},
                {"type": "ID", "value": id_s}]),
            (f"求职者：{name}；手机 {phone_s}；住址：{address}。", [
                {"type": "NAME", "value": name}, {"type": "PHONE", "value": phone_s},
                {"type": "ADDRESS", "value": address}]),
            (f"申请人 {foreign}，银行卡 {bank_s}，身份证 {id_card}。", [
                {"type": "NAME", "value": foreign}, {"type": "BANK", "value": bank_s},
                {"type": "ID", "value": id_card}]),
        ]
        for text, expected in variants:
            samples.append({"id": f"syn-{len(samples) + 1:04d}", "text": text,
                            "expected": expected, "source": "synthetic"})
    return samples


if __name__ == "__main__":
    out = ROOT / "data" / "synthetic_samples.jsonl"
    out.parent.mkdir(parents=True, exist_ok=True)
    rows = build_samples()
    with out.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    print(f"wrote {len(rows)} synthetic samples -> {out}")
