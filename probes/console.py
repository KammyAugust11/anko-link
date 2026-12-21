"""
console.py — Stage 0 プローブ用の文字コンソール（最小実装）

Python 3 標準ライブラリのみで動作する、固定レイアウトのテキストUI。
エージェント（または人間）が1行コマンドを入力し、モックツールを
stdio越しではなくプロセス内で直接呼び出して応答を返す。

目的はあくまで「画面プロトコルの読み書き精度プローブ」であり、
実際のMCPサーバやstdio通信は一切行わない。

表示要素: STATUS / LAST-REQ / LAST-RESP / SUMMARY / PENDING-APPROVAL
コマンド:
    REQ <seq> TOOL=<name> ARGS=<json> CKSUM=<crc32下4桁hex大文字>
    SHOW <seq> PAGE <n>
    QUIT

seq / ページ番号は半角数字1〜4桁（1〜9999）のみ受け付ける。
"""

from __future__ import annotations

import json
import re
import sys
import zlib
import hashlib
import time
import shlex
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Optional


# ---------------------------------------------------------------------------
# チェックサム・ユーティリティ
# ---------------------------------------------------------------------------

def crc32_hex4(text: str) -> str:
    """文字列のCRC32を取り、下4桁hex大文字で返す（画面表示用の軽量チェックサム）。"""
    crc = zlib.crc32(text.encode("utf-8")) & 0xFFFFFFFF
    return format(crc, "X")[-4:].zfill(4)


def sha256_hex16(text: str) -> str:
    """監査ログのハッシュチェーン用。sha256の先頭16桁hexを返す。"""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


# ---------------------------------------------------------------------------
# 厳密な数値パース
# ---------------------------------------------------------------------------

SEQ_MAX = 9999  # 画面上のID（REQ-0042 等）が4桁固定のため

_STRICT_INT_RE = re.compile(r"[0-9]{1,4}")


def parse_strict_int(token: str) -> Optional[int]:
    """半角数字1〜4桁で 1〜9999 の整数だけを受け付ける。それ以外は None。

    int() は全角数字（"４３"）、"4_3"、"+43"、負数まで受け付けてしまい、
    打ち間違い・読み間違いが別の番号として黙って通るため使わない。
    """
    if not _STRICT_INT_RE.fullmatch(token):
        return None
    value = int(token)
    if value < 1 or value > SEQ_MAX:
        return None
    return value


# ---------------------------------------------------------------------------
# 画面表示用の文字幅ユーティリティ（固定幅レイアウトを崩さないため）
# ---------------------------------------------------------------------------

def _char_width(ch: str) -> int:
    """等幅フォント上の表示桁数。全角は2桁、結合文字は0桁として数える。

    East Asian Ambiguous（①や罫線など）は端末設定で1桁/2桁が変わるため
    1桁として扱う。
    """
    if unicodedata.category(ch) in ("Mn", "Me"):
        return 0
    if unicodedata.east_asian_width(ch) in ("W", "F"):
        return 2
    return 1


def sanitize_for_screen(text: str) -> str:
    """制御文字・書式文字（改行、タブ、C1制御、双方向制御など）を '?' に置き換える。

    画面の区画を壊したり、表示を偽装したりする文字を出さないため。
    """
    out = []
    for ch in text:
        out.append("?" if unicodedata.category(ch).startswith("C") else ch)
    return "".join(out)


def display_width(text: str) -> int:
    return sum(_char_width(ch) for ch in text)


def fit_width(text: str, width: int) -> str:
    """表示桁数がちょうど width になるよう、切り詰め（末尾 "..."）または空白詰めする。

    width は3以上を想定（画面の各欄は42桁以上）。
    """
    text = sanitize_for_screen(text)
    if display_width(text) > width:
        limit = max(width - 3, 0)
        kept = []
        used = 0
        for ch in text:
            w = _char_width(ch)
            if used + w > limit:
                break
            kept.append(ch)
            used += w
        text = "".join(kept) + "..."
    return text + " " * (width - display_width(text))


# ---------------------------------------------------------------------------
# モックツール
# ---------------------------------------------------------------------------

def tool_echo(args: dict) -> str:
    """ARGSをそのまま要約として返すだけのモックツール。"""
    return f"echo: {json.dumps(args, ensure_ascii=False, sort_keys=True)}"


def tool_read_file_mock(args: dict) -> str:
    """架空のファイル内容を返すモックツール。実ファイルは一切読まない。"""
    path = args.get("path", "<unknown>")
    lines = [f"[mock content line {i:03d} for path={path!r}]" for i in range(1, 51)]
    return "\n".join(lines)


TOOLS = {
    "echo": tool_echo,
    "read_file_mock": tool_read_file_mock,
}


# ---------------------------------------------------------------------------
# リクエスト/レスポンス記録
# ---------------------------------------------------------------------------

@dataclass
class RecordedResponse:
    seq: int
    tool: str
    args: dict
    full_text: str          # 応答全文（ページング対象）
    cksum: str               # 応答全文のCRC32下4桁
    bytes_len: int
    summary: str
    status: str = "ok"       # ok / error
    error_code: Optional[str] = None


@dataclass
class ConsoleState:
    status: str = "WAITING-FOR-AGENT"
    last_req_line: str = "(none)"
    last_resp_line: str = "(none)"
    last_summary: str = "(none)"
    pending_approval: str = "none"
    responses: dict = field(default_factory=dict)   # seq -> RecordedResponse
    seen_seqs: set = field(default_factory=set)      # 冪等性チェック用


PAGE_SIZE = 20  # SHOW PAGE の1ページあたりの行数

REQ_KEYS = ("TOOL", "ARGS", "CKSUM")  # REQ で受け付けるキー（これ以外は拒否）

ERR_DETAIL_MAX = 60  # ERR行の detail の最大表示桁数（画面を埋め尽くさないため）


# ---------------------------------------------------------------------------
# 監査ログ（append-only JSONL, ハッシュチェーン）
# ---------------------------------------------------------------------------

GENESIS_HASH = "0" * 16  # ジェネシスハッシュ（固定値）


class AuditLogError(Exception):
    """監査ログが壊れている／改ざんされている（ハッシュチェーン不整合）。"""


def verify_audit_log(path: str) -> tuple[int, str]:
    """監査ログのハッシュチェーンを先頭から検証する。

    戻り値は (エントリ数, 最後のentry_hash)。ファイルが無ければ (0, ジェネシス)。
    パース不能な行、prev_hash の不連続、entry_hash の再計算不一致があれば
    行番号つきで AuditLogError を送出する。
    """
    last_hash = GENESIS_HASH
    count = 0
    try:
        f = open(path, "r", encoding="utf-8")
    except FileNotFoundError:
        return count, last_hash
    with f:
        for lineno, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except (ValueError, RecursionError):
                raise AuditLogError(f"line {lineno}: not valid JSON") from None
            if not isinstance(entry, dict):
                raise AuditLogError(f"line {lineno}: entry is not an object")
            claimed = entry.pop("entry_hash", None)
            if not isinstance(claimed, str):
                raise AuditLogError(f"line {lineno}: entry_hash missing")
            if entry.get("prev_hash") != last_hash:
                raise AuditLogError(f"line {lineno}: prev_hash does not match previous entry")
            recomputed = sha256_hex16(json.dumps(entry, ensure_ascii=False, sort_keys=True))
            if recomputed != claimed:
                raise AuditLogError(f"line {lineno}: entry_hash does not match content")
            last_hash = claimed
            count += 1
    return count, last_hash


class AuditLog:
    """append-only JSONL。各エントリは前エントリのハッシュ(sha256先頭16桁)を含む。

    起動時に既存ログのチェーンを検証し、壊れていれば AuditLogError で止まる
    （壊れたログの続きに黙って追記しない）。
    """

    def __init__(self, path: str):
        self.path = path
        self._last_hash = self._load_last_hash()

    def _load_last_hash(self) -> str:
        _, last_hash = verify_audit_log(self.path)
        return last_hash

    def append(self, event: dict) -> dict:
        record = dict(event)
        record["ts"] = time.time()
        record["prev_hash"] = self._last_hash
        # entry_hash は prev_hash を含めた直前までの内容から計算する
        payload_for_hash = json.dumps(record, ensure_ascii=False, sort_keys=True)
        entry_hash = sha256_hex16(payload_for_hash)
        record["entry_hash"] = entry_hash
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False, sort_keys=True))
            f.write("\n")
        self._last_hash = entry_hash
        return record


# ---------------------------------------------------------------------------
# コンソール本体
# ---------------------------------------------------------------------------

class Console:
    def __init__(self, audit_log_path: str = "audit_log.jsonl", out=None):
        self.state = ConsoleState()
        self.audit = AuditLog(audit_log_path)
        self.out = out or sys.stdout

    # --- 画面描画 -----------------------------------------------------

    def render(self) -> str:
        # 全行とも表示桁数63で固定（枠の内側は61桁）。
        lines = []
        lines.append("+-[MCP-CONSOLE]" + "-" * 47 + "+")
        lines.append(f"| STATUS: {fit_width(self.state.status, 52)}|")
        lines.append("+" + "-" * 61 + "+")
        lines.append(f"| LAST-REQ  : {fit_width(self.state.last_req_line, 48)}|")
        lines.append(f"| LAST-RESP : {fit_width(self.state.last_resp_line, 48)}|")
        lines.append(f"| SUMMARY   : {fit_width(self.state.last_summary, 48)}|")
        lines.append("+" + "-" * 61 + "+")
        lines.append(f"| PENDING-APPROVAL: {fit_width(self.state.pending_approval, 42)}|")
        lines.append("+" + "-" * 61 + "+")
        text = "\n".join(lines)
        print(text, file=self.out)
        return text

    # --- コマンド処理 ---------------------------------------------------

    def handle_line(self, line: str) -> str:
        """1行コマンドを処理し、画面に出力した文字列を返す（テスト用に戻り値あり）。"""
        line = line.strip()
        if not line:
            return ""
        try:
            parts = shlex.split(line)
        except ValueError as e:
            return self._print_err("PARSE-ERROR", None, str(e))

        if not parts:
            return ""

        # 非ASCII文字は upper() で別のASCII文字に化けることがある（例: "ſ" -> "S"）
        # ため、コマンド名はASCIIのみ受け付ける。
        cmd = parts[0].upper() if parts[0].isascii() else ""
        if cmd == "REQ":
            return self._handle_req(parts)
        elif cmd == "SHOW":
            return self._handle_show(parts)
        elif cmd == "QUIT":
            self.state.status = "STOPPED"
            self.render()
            return "STOPPED"
        else:
            return self._print_err("UNKNOWN-COMMAND", None, f"cmd={parts[0]!r}")

    def _handle_req(self, parts: list[str]) -> str:
        # REQ <seq> TOOL=<name> ARGS=<json> CKSUM=<hex4>
        if len(parts) < 4:
            return self._print_err("MALFORMED-REQ", None, "expected REQ <seq> TOOL=.. ARGS=.. CKSUM=..")

        seq = parse_strict_int(parts[1])
        if seq is None:
            return self._print_err(
                "MALFORMED-REQ", None, f"seq must be 1-{SEQ_MAX} in ASCII digits, got {parts[1]!r}"
            )

        kv = {}
        for token in parts[2:]:
            if "=" not in token:
                return self._print_err("MALFORMED-REQ", seq, f"bad token {token!r}")
            key, _, val = token.partition("=")
            key_norm = key.upper() if key.isascii() else key
            # 曖昧なら止まる: 未知のキーや同じキーの重複を黙って通さない。
            if key_norm not in REQ_KEYS:
                return self._print_err("MALFORMED-REQ", seq, f"unknown key {key!r}")
            if key_norm in kv:
                return self._print_err("MALFORMED-REQ", seq, f"duplicate key {key_norm}")
            kv[key_norm] = val

        tool_name = kv.get("TOOL")
        args_str = kv.get("ARGS")
        cksum_given = kv.get("CKSUM")

        if tool_name is None or args_str is None or cksum_given is None:
            return self._print_err("MALFORMED-REQ", seq, "missing TOOL/ARGS/CKSUM")

        # --- CKSUM検証（ARGS文字列に対して） ---
        cksum_expected = crc32_hex4(args_str)
        if cksum_given.upper() != cksum_expected:
            self.audit.append({
                "event": "cksum_mismatch",
                "seq": seq,
                "tool": tool_name,
                "args_str": args_str,
                "cksum_given": cksum_given.upper(),
                "cksum_expected": cksum_expected,
            })
            return self._print_err("CKSUM-MISMATCH", seq, None)

        # --- ARGSのJSONパース ---
        try:
            args_obj = json.loads(args_str)
            if not isinstance(args_obj, dict):
                raise ValueError("ARGS must be a JSON object")
            # "\ud800" のような孤立サロゲートはUTF-8にできず、後段の
            # チェックサム計算・ログ書き込みで落ちるため、ここで弾く。
            json.dumps(args_obj, ensure_ascii=False).encode("utf-8")
        except RecursionError:
            return self._print_err("BAD-JSON", seq, "ARGS is nested too deeply")
        except ValueError as e:  # JSONDecodeError / UnicodeEncodeError を含む
            return self._print_err("BAD-JSON", seq, str(e))

        # --- 冪等性チェック ---
        # 同じseq・同じ内容の再送は、再実行せず同じ応答を返す。
        # 同じseqで内容（ツールまたはARGS）が違う場合は、古い応答を
        # 成功として返さずエラーにする（seqの打ち間違いを成功と誤認させない）。
        if seq in self.state.seen_seqs:
            resp = self.state.responses[seq]
            if resp.tool != tool_name or resp.args != args_obj:
                return self._print_err(
                    "SEQ-CONFLICT", seq, "seq already used with different TOOL/ARGS"
                )
            self._show_response_on_screen(resp, replay=True)
            self.audit.append({"event": "idempotent_replay", "seq": seq})
            return self.state.last_resp_line

        # --- ツール解決 ---
        tool_fn = TOOLS.get(tool_name)
        if tool_fn is None:
            return self._print_err("UNKNOWN-TOOL", seq, f"tool={tool_name!r}")

        # --- 実行 ---
        full_text = tool_fn(args_obj)
        resp_cksum = crc32_hex4(full_text)
        bytes_len = len(full_text.encode("utf-8"))
        summary = full_text.splitlines()[0] if full_text else ""
        if len(summary) > 44:
            summary = summary[:41] + "..."

        resp = RecordedResponse(
            seq=seq, tool=tool_name, args=args_obj, full_text=full_text,
            cksum=resp_cksum, bytes_len=bytes_len, summary=summary, status="ok",
        )
        self.state.responses[seq] = resp
        self.state.seen_seqs.add(seq)

        self.audit.append({
            "event": "req_processed",
            "seq": seq,
            "tool": tool_name,
            "args": args_obj,
            "resp_cksum": resp_cksum,
            "bytes_len": bytes_len,
        })

        self._show_response_on_screen(resp, replay=False)
        return self.state.last_resp_line

    def _show_response_on_screen(self, resp: RecordedResponse, replay: bool) -> None:
        self.state.status = "RESPONSE-READY" + (" (REPLAY)" if replay else "")
        self.state.last_req_line = f"REQ-{resp.seq:04d} tool={resp.tool}"
        self.state.last_resp_line = (
            f"RSP-{resp.seq:04d} ok bytes={resp.bytes_len} cksum={resp.cksum}"
        )
        self.state.last_summary = resp.summary
        self.render()

    def _handle_show(self, parts: list[str]) -> str:
        # SHOW <seq> PAGE <n>
        if len(parts) != 4 or parts[2].upper() != "PAGE":
            return self._print_err("MALFORMED-SHOW", None, "expected SHOW <seq> PAGE <n>")
        seq = parse_strict_int(parts[1])
        page_num = parse_strict_int(parts[3])
        if seq is None or page_num is None:
            return self._print_err(
                "MALFORMED-SHOW", None, f"seq/page must be 1-{SEQ_MAX} in ASCII digits"
            )

        resp = self.state.responses.get(seq)
        if resp is None:
            return self._print_err("UNKNOWN-SEQ", seq, None)

        lines = resp.full_text.splitlines()
        total_pages = max(1, (len(lines) + PAGE_SIZE - 1) // PAGE_SIZE)
        if page_num < 1 or page_num > total_pages:
            return self._print_err("PAGE-OUT-OF-RANGE", seq, f"page={page_num} total={total_pages}")

        start = (page_num - 1) * PAGE_SIZE
        end = start + PAGE_SIZE
        page_lines = lines[start:end]
        page_text = "\n".join(page_lines)
        page_cksum = crc32_hex4(page_text)

        out = []
        out.append(f"--- SHOW seq={seq} page={page_num}/{total_pages} cksum={page_cksum} ---")
        out.extend(page_lines)
        out.append(f"--- END PAGE cksum={page_cksum} ---")
        text = "\n".join(out)
        print(text, file=self.out)

        self.audit.append({
            "event": "show_page",
            "seq": seq,
            "page": page_num,
            "total_pages": total_pages,
            "page_cksum": page_cksum,
        })
        return text

    def _print_err(self, code: str, seq: Optional[int], detail: Optional[str]) -> str:
        """エラーを画面とERR行に出す。

        画面の LAST-REQ / LAST-RESP もエラー内容に書き換える（直前に成功した
        要求の "RSP-xxxx ok" が残り、成功と読み間違えるのを防ぐ）。
        """
        seq_part = f" seq={seq:04d}" if seq is not None else ""
        head = f"ERR {code}{seq_part}"
        line = head
        if detail:
            shown = sanitize_for_screen(detail)
            if display_width(shown) > ERR_DETAIL_MAX:
                shown = fit_width(shown, ERR_DETAIL_MAX).rstrip()
            line = f"{head} detail={shown}"
        self.state.status = "ERROR"
        self.state.last_req_line = f"REQ-{seq:04d} (rejected)" if seq is not None else "(rejected)"
        self.state.last_resp_line = head
        self.state.last_summary = line
        self.render()
        print(line, file=self.out)
        self.audit.append({"event": "error", "code": code, "seq": seq, "detail": detail})
        return line


# ---------------------------------------------------------------------------
# 対話ループ（人間/エージェントがREPL的に使う場合のエントリポイント）
# ---------------------------------------------------------------------------

def _configure_stdio() -> None:
    """標準入出力をUTF-8に固定する。

    Windowsでパイプやリダイレクト経由にすると既定がcp932になり、
    UTF-8の入力が文字化け／デコードエラーで落ちるため。
    入力の不正バイトは置換文字になり、CKSUM不一致として検出される。
    """
    for stream, errors in ((sys.stdin, "replace"), (sys.stdout, "backslashreplace")):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8", errors=errors)


def main() -> int:
    _configure_stdio()
    try:
        console = Console(audit_log_path="audit_log.jsonl")
    except AuditLogError as e:
        # 壊れた監査ログの続きには追記しない（fail-safe）。
        print(f"ERR AUDIT-LOG-CORRUPT detail={e}")
        print("audit_log.jsonl is corrupt or was modified. Move it aside and restart.")
        return 2
    console.render()
    print("Commands: REQ <seq> TOOL=<name> ARGS=<json> CKSUM=<hex4> | SHOW <seq> PAGE <n> | QUIT")
    for line in sys.stdin:
        result = console.handle_line(line)
        if result == "STOPPED":
            break
    return 0


if __name__ == "__main__":
    sys.exit(main())
