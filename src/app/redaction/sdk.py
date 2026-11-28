"""Chinese PII detection/redaction.

Replaces detected values with typed tokens such as ``〔PHONE_1〕``. Restoration
is intentionally not possible from the redacted string alone: the caller must
supply a mapping obtained from the controlled vault environment.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

SEPS = r"[\s\-‐-―]"
ID_STRICT = re.compile(r"^[1-9]\d{5}(?:18|19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]$")
ID_RE = re.compile(r"(?<![0-9])[1-9](?:" + SEPS + r"?\d){16}[\dXx](?![0-9])")
PHONE_RE = re.compile(r"(?<![0-9])1[3-9]\d(?:" + SEPS + r"?\d){8}(?![0-9])")
BANK_RE = re.compile(r"(?<![0-9])\d{4}(?:" + SEPS + r"?\d{4}){3}(?:" + SEPS + r"?\d{3})?(?![0-9])")
ADDR_RE = re.compile(
    r"[\u4e00-\u9fa5]{2,8}(?:省|自治区|市)[\u4e00-\u9fa5]{2,10}(?:市|区|县|旗)"
    r"[^\n，。；,;]{2,80}(?:号|室|栋|幢|单元|层|楼)"
)
ADDR_RE2 = re.compile(
    r"[\u4e00-\u9fa5]{2,10}(?:区|县|街道|镇)[^\n，。；,;]{2,80}"
    r"(?:路|街|大道|巷|弄|村|小区|花园|苑)[^\n，。；,;]{0,40}(?:号|室|栋|幢|单元|层|楼)"
)
COMPOUND = (
    "欧阳|上官|司马|诸葛|东方|独孤|南宫|夏侯|皇甫|尉迟|公孙|慕容|长孙|宇文|司徒|司空|"
    "赵|钱|孙|李|周|吴|郑|王|冯|陈|褚|卫|蒋|沈|韩|杨|朱|秦|尤|许|何|吕|施|张|孔|曹|严|"
    "华|金|魏|陶|姜|戚|谢|邹|喻|柏|水|窦|章|云|苏|潘|葛|奚|范|彭|郎|鲁|韦|昌|马|苗|"
    "凤|花|方|俞|任|袁|柳|酆|鲍|史|唐|费|廉|岑|薛|雷|贺|倪|汤|滕|殷|罗|毕|郝|邬|安|"
    "常|乐|于|时|傅|皮|卞|齐|康|伍|余|元|卜|顾|孟|平|黄|和|穆|萧|尹|姚|邵|湛|汪|祁|"
    "禹|狄|米|贝|明|臧|计|伏|成|戴|谈|宋|茅|庞|熊|纪|舒|屈|项|祝|董|梁|杜|阮|闵|席|"
    "季|麻|强|贾|路|娄|江|童|颜|郭|梅|盛|林|刁|钟|徐|邱|骆|高|夏|蔡|田|樊|胡|凌|霍|"
    "虞|万|支|柯|昝|管|卢|莫|经|房|裘|缪|干|解|应|宗|丁|宣|贲|邓|郁|单|杭|洪|包|诸|"
    "左|石|崔|吉|钮|龚|嵇|邢|滑|裴|陆|荣|翁|荀|羊|於|惠|甄|曲|家|封|芮|羿|储|靳|汲|"
    "邴|糜|松|井|段|富|巫|乌|焦|巴|弓|牧|隗|山|谷|车|侯|宓|蓬|全|郗|班|仰|秋|仲|伊|"
    "宫|宁|仇|栾|暴|甘|钭|厉|戎|祖|武|符|刘|景|詹|束|龙|叶|幸|司|韶|郜|黎|蓟|薄|印|"
    "宿|白|怀|蒲|邰|从|鄂|索|咸|籍|赖|卓|蔺|屠|蒙|池|乔|阴|郁|胥|能|苍|双|闻|莘|党|"
    "翟|谭|贡|劳|逄|姬|申|扶|堵|冉|宰|郦|雍|郤|璩|桑|桂|濮|牛|寿|通|边|扈|燕|冀|郏|"
    "浦|尚|农|温|别|庄|晏|柴|瞿|阎|充|慕|连|茹|习|宦|艾|鱼|容|向|古|易|慎|戈|廖|庾|"
    "终|暨|居|衡|步|都|耿|满|弘|匡|国|文|寇|广|禄|阙|东|欧|殳|沃|利|蔚|越|夔|隆|师|"
    "巩|厍|聂|晁|勾|敖|融|冷|訾|辛|阚|那|简|饶|空|曾|毋|沙|乜|养|鞠|须|丰|巢|关|蒯|"
    "相|查|后|荆|红|游|竺|权|逯|盖|益|桓|公"
)
NAME_RE = re.compile(
    r"(?:姓名|名字|我叫|名叫|联系人|求职者|候选人|申请人|员工|客户|先生|女士|同学|收货人)"
    r"[：:\s]*((?:" + COMPOUND + r")[\u4e00-\u9fa5]{1,3})(?![\u4e00-\u9fa5])"
)
FOREIGN_NAME_RE = re.compile(r"(?<![A-Za-z])[A-Z][a-z]{1,15}(?:\s+[A-Z][a-z]{1,15})+")

ID_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
ID_CHECK = "10X98765432"


def _plain(value: str) -> str:
    return re.sub(SEPS, "", value)


def valid_id(value: str) -> bool:
    s = _plain(value).upper()
    if not ID_STRICT.match(s):
        return False
    return ID_CHECK[sum(int(c) * w for c, w in zip(s[:17], ID_WEIGHTS)) % 11] == s[17]


def valid_luhn(value: str) -> bool:
    digits = [int(c) for c in _plain(value)]
    if not 16 <= len(digits) <= 19:
        return False
    total = 0
    for i, digit in enumerate(reversed(digits)):
        if i % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


@dataclass
class Span:
    type: str
    value: str
    start: int
    end: int
    token: str = field(default="")


def _matches(text: str, pii_type: str, regex: re.Pattern, validator=None, group: int = 0) -> list[Span]:
    out: list[Span] = []
    for match in regex.finditer(text):
        value = match.group(group)
        if validator and not validator(value):
            continue
        out.append(Span(pii_type, value, match.start(group), match.end(group)))
    return out


def detect(text: str) -> list[Span]:
    """Detect PII spans with priority ID > phone > bank > address > name."""
    candidates: list[Span] = []
    candidates += _matches(text, "ID", ID_RE, valid_id)
    candidates += _matches(text, "PHONE", PHONE_RE, lambda v: len(_plain(v)) == 11)
    candidates += _matches(text, "BANK", BANK_RE, valid_luhn)
    candidates += _matches(text, "ADDRESS", ADDR_RE)
    candidates += _matches(text, "ADDRESS", ADDR_RE2)
    candidates += _matches(text, "NAME", NAME_RE, group=1)
    candidates += _matches(text, "NAME", FOREIGN_NAME_RE,
                           lambda v: v.split()[0] not in {"The", "This", "New", "OpenAI", "Hello"})

    priority = {"ID": 5, "PHONE": 4, "BANK": 3, "ADDRESS": 2, "NAME": 1}
    candidates.sort(key=lambda s: (s.start, -priority[s.type], -(s.end - s.start)))
    kept: list[Span] = []
    occupied = -1
    for span in candidates:
        if span.start < occupied:
            continue
        kept.append(span)
        occupied = span.end
    kept.sort(key=lambda s: s.start)
    return kept


def redact(text: str) -> tuple[str, list[Span]]:
    spans = detect(text)
    counters: dict[str, int] = {}
    chunks: list[str] = []
    cursor = 0
    for span in spans:
        chunks.append(text[cursor:span.start])
        counters[span.type] = counters.get(span.type, 0) + 1
        span.token = f"〔{span.type}_{counters[span.type]}〕"
        chunks.append(span.token)
        cursor = span.end
    chunks.append(text[cursor:])
    return "".join(chunks), spans


def restore(redacted_text: str, mapping: dict[str, str]) -> str:
    """Restore tokens only when an explicit controlled-environment mapping is given."""
    for token, value in mapping.items():
        redacted_text = redacted_text.replace(token, value)
    return redacted_text


def evaluate(samples: list[dict]) -> dict:
    """Measure recall per type and the false-positive rate over synthetic samples."""
    hits: dict[str, int] = {}
    totals: dict[str, int] = {}
    false_positive = 0
    detected_total = 0
    for sample in samples:
        _, spans = redact(sample["text"])
        got = {(s.type, s.value) for s in spans}
        detected_total += len(spans)
        for expected in sample["expected"]:
            key = (expected["type"], expected["value"])
            totals[key[0]] = totals.get(key[0], 0) + 1
            if key in got:
                hits[key[0]] = hits.get(key[0], 0) + 1
        expected_keys = {(e["type"], e["value"]) for e in sample["expected"]}
        false_positive += sum(1 for key in got if key not in expected_keys)
    recall = {t: round(hits.get(t, 0) / n, 4) for t, n in totals.items()}
    true_positive = sum(hits.values())
    return {
        "samples": len(samples),
        "recall_by_type": recall,
        "false_positives": false_positive,
        "detected_spans": detected_total,
        "false_positive_rate": round(false_positive / detected_total, 4) if detected_total else 0.0,
    }


def load_samples(path: str | None = None) -> list[dict]:
    default = Path(__file__).resolve().parents[3] / "data" / "synthetic_samples.jsonl"
    p = Path(path or default)
    return [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]
