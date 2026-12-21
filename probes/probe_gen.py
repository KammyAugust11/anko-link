"""
probe_gen.py — Stage 0 プローブ用テストデータ生成スクリプト

紛らわしい文字（0/O、1/l/I、全角半角混在）、長いパス、JSON特殊文字を含む
REQコマンド文字列を100件生成し、console.py にそのまま読み込ませて
書き込み成功率・読み取り成功率を測定するための入力データを作る。

個人情報・実パス・実アカウント名は一切使用しない（架空の値のみ）。

出力: probe_requests.jsonl （1行1件、以下のフィールドを持つ）
    {
        "seq": int,
        "tool": str,
        "args": dict,
        "args_str": str,          # json.dumps した ARGS 文字列（CKSUM計算の元）
        "cksum": str,             # 正しいCKSUM（下4桁hex大文字）
        "req_line": str,          # console.py にそのまま渡せる REQ コマンド行
        "confusable_tags": [str], # このケースに含めた紛らわしさの種類
    }
"""

from __future__ import annotations

import json
import random
import shlex
import zlib
from typing import Any


def crc32_hex4(text: str) -> str:
    crc = zlib.crc32(text.encode("utf-8")) & 0xFFFFFFFF
    return format(crc, "X")[-4:].zfill(4)


# --- 紛らわしい文字セット -------------------------------------------------

CONFUSABLE_DIGIT_LETTER = ["0O0O", "1l1I", "O0O0", "Il1l", "5S5S", "8B8B"]
FULLWIDTH_HALFWIDTH_PAIRS = [
    ("ABC123", "ＡＢＣ１２３"),
    ("test", "ｔｅｓｔ"),
    ("file.txt", "ｆｉｌｅ．ｔｘｔ"),
    ("OK", "ＯＫ"),
]
LONG_PATH_SEGMENTS = [
    "Projects", "Archive2026", "SubfolderWithAVeryLongNameIndeed",
    "Data", "Reports", "Backup", "Temp", "Nested", "DeepLevel", "FinalDest",
]
JSON_SPECIAL_SNIPPETS = [
    'line1\\nline2',             # 改行エスケープ風の文字列（バックスラッシュ + n。実際の改行ではない）
    'a "quoted" word',           # ダブルクオート
    'back\\\\slash',             # バックスラッシュ
    'tab\\there',                 # タブ
    'unicode\\u00e9caf\\u00e9',  # unicodeエスケープ風の文字列（バックスラッシュ + u00e9。実際の é ではない）
    'emoji_placeholder_U+1F600', # 絵文字は実際には使わずプレースホルダ表記
]


def _gen_confusable_string(rng: random.Random) -> str:
    """0/O, 1/l/I の混同しやすい文字列を生成する。"""
    pool = CONFUSABLE_DIGIT_LETTER
    return rng.choice(pool) + "_" + str(rng.randint(1000, 9999))


def _gen_fullwidth_mix(rng: random.Random) -> str:
    ascii_form, fullwidth_form = rng.choice(FULLWIDTH_HALFWIDTH_PAIRS)
    # 半角と全角を混在させた文字列にする
    return f"{ascii_form}-{fullwidth_form}"


def _gen_long_path(rng: random.Random, min_segments: int = 6, max_segments: int = 12) -> str:
    """架空の長いパス（実在のアカウント名・個人情報は使わない）。"""
    n = rng.randint(min_segments, max_segments)
    segments = [rng.choice(LONG_PATH_SEGMENTS) for _ in range(n)]
    filename = rng.choice(["report_final_v" + str(rng.randint(1, 99)) + ".txt",
                            "data_export.json", "notes_draft.md"])
    # Windows風パス（ドライブレターは架空のXドライブ固定）
    return "X:\\" + "\\".join(segments) + "\\" + filename


def _gen_json_special(rng: random.Random) -> str:
    return rng.choice(JSON_SPECIAL_SNIPPETS)


CASE_GENERATORS = [
    ("digit_letter_confusable", lambda rng: {"note": _gen_confusable_string(rng)}),
    ("fullwidth_halfwidth_mix", lambda rng: {"label": _gen_fullwidth_mix(rng)}),
    ("long_path", lambda rng: {"path": _gen_long_path(rng)}),
    ("json_special_chars", lambda rng: {"text": _gen_json_special(rng)}),
    ("combo_path_and_confusable", lambda rng: {
        "path": _gen_long_path(rng),
        "note": _gen_confusable_string(rng),
    }),
    ("combo_fullwidth_and_special", lambda rng: {
        "label": _gen_fullwidth_mix(rng),
        "text": _gen_json_special(rng),
    }),
]

TOOLS = ["echo", "read_file_mock"]


def build_req_line(seq: int, tool: str, args_str: str, cksum: str) -> str:
    """console.py にそのまま渡せる REQ コマンド行を組み立てる。

    console.py 側は shlex.split で1行をトークン化するため、ARGS のJSONは
    シングルクオートで囲んで1トークンにする（JSON内のダブルクオートを
    そのまま運べる）。shlex.quote を使うので、値にアポストロフィ（'）が
    含まれていても壊れない。
    """
    return f"REQ {seq} TOOL={tool} ARGS={shlex.quote(args_str)} CKSUM={cksum}"


def generate_cases(n: int = 100, seed: int = 42) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    cases = []
    for seq in range(1, n + 1):
        tag, gen_fn = rng.choice(CASE_GENERATORS)
        args = gen_fn(rng)
        tool = rng.choice(TOOLS)

        args_str = json.dumps(args, ensure_ascii=False, sort_keys=True)
        cksum = crc32_hex4(args_str)

        req_line = build_req_line(seq, tool, args_str, cksum)

        cases.append({
            "seq": seq,
            "tool": tool,
            "args": args,
            "args_str": args_str,
            "cksum": cksum,
            "req_line": req_line,
            "confusable_tags": [tag],
        })
    return cases


def write_cases_jsonl(cases: list[dict[str, Any]], path: str = "probe_requests.jsonl") -> None:
    with open(path, "w", encoding="utf-8") as f:
        for case in cases:
            f.write(json.dumps(case, ensure_ascii=False))
            f.write("\n")


def main() -> None:
    cases = generate_cases(n=100, seed=42)
    write_cases_jsonl(cases, path="probe_requests.jsonl")
    print(f"Generated {len(cases)} test cases -> probe_requests.jsonl")
    # 内訳のサマリーを表示
    tag_counts: dict[str, int] = {}
    for c in cases:
        for tag in c["confusable_tags"]:
            tag_counts[tag] = tag_counts.get(tag, 0) + 1
    for tag, count in sorted(tag_counts.items()):
        print(f"  {tag}: {count}")


if __name__ == "__main__":
    main()
