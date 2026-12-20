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
"""

from __future__ import annotations

import json
import sys
import zlib
import hashlib
import time
import shlex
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


# ---------------------------------------------------------------------------
# 監査ログ（append-only JSONL, ハッシュチェーン）
# ---------------------------------------------------------------------------

class AuditLog:
    """append-only JSONL。各エントリは前エントリのハッシュ(sha256先頭16桁)を含む。"""

    def __init__(self, path: str):
        self.path = path
        self._last_hash = self._load_last_hash()

    def _load_last_hash(self) -> str:
        last_hash = "0" * 16  # ジェネシスハッシュ（固定値）
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    entry = json.loads(line)
                    last_hash = entry.get("entry_hash", last_hash)
        except FileNotFoundError:
            pass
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
        lines = []
        lines.append("+-[MCP-CONSOLE]" + "-" * 44 + "+")
        lines.append(f"| STATUS: {self.state.status:<52}|")
        lines.append("+" + "-" * 61 + "+")
        lines.append(f"| LAST-REQ  : {self.state.last_req_line:<48}|")
        lines.append(f"| LAST-RESP : {self.state.last_resp_line:<48}|")
        lines.append(f"| SUMMARY   : {self.state.last_summary:<48}|")
        lines.append("+" + "-" * 61 + "+")
        lines.append(f"| PENDING-APPROVAL: {self.state.pending_approval:<42}|")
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

        cmd = parts[0].upper()
        if cmd == "REQ":
            return self._handle_req(parts)
        elif cmd == "SHOW":
            return self._handle_show(parts)
        elif cmd == "QUIT":
            self.state.status = "STOPPED"
            self.render()
            return "STOPPED"
        else:
            return self._print_err("UNKNOWN-COMMAND", None, f"cmd={cmd!r}")

    def _handle_req(self, parts: list[str]) -> str:
        # REQ <seq> TOOL=<name> ARGS=<json> CKSUM=<hex4>
        if len(parts) < 4:
            return self._print_err("MALFORMED-REQ", None, "expected REQ <seq> TOOL=.. ARGS=.. CKSUM=..")

        try:
            seq = int(parts[1])
        except ValueError:
            return self._print_err("MALFORMED-REQ", None, f"seq must be int, got {parts[1]!r}")

        kv = {}
        for token in parts[2:]:
            if "=" not in token:
                return self._print_err("MALFORMED-REQ", seq, f"bad token {token!r}")
            key, _, val = token.partition("=")
            kv[key.upper()] = val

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

        # --- 冪等性チェック: 既に処理済みのseqは再実行せず同じ応答を返す ---
        if seq in self.state.seen_seqs:
            resp = self.state.responses[seq]
            self._show_response_on_screen(resp, replay=True)
            self.audit.append({"event": "idempotent_replay", "seq": seq})
            return self.state.last_resp_line

        # --- ARGSのJSONパース ---
        try:
            args_obj = json.loads(args_str)
            if not isinstance(args_obj, dict):
                raise ValueError("ARGS must be a JSON object")
        except (json.JSONDecodeError, ValueError) as e:
            return self._print_err("BAD-JSON", seq, str(e))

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
        try:
            seq = int(parts[1])
            page_num = int(parts[3])
        except ValueError:
            return self._print_err("MALFORMED-SHOW", None, "seq/page must be int")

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
        seq_part = f" seq={seq}" if seq is not None else ""
        detail_part = f" detail={detail}" if detail else ""
        line = f"ERR {code}{seq_part}{detail_part}"
        self.state.status = "ERROR"
        self.state.last_summary = line[:48]
        print(line, file=self.out)
        self.audit.append({"event": "error", "code": code, "seq": seq, "detail": detail})
        return line


# ---------------------------------------------------------------------------
# 対話ループ（人間/エージェントがREPL的に使う場合のエントリポイント）
# ---------------------------------------------------------------------------

def main() -> None:
    console = Console(audit_log_path="audit_log.jsonl")
    console.render()
    print("Commands: REQ <seq> TOOL=<name> ARGS=<json> CKSUM=<hex4> | SHOW <seq> PAGE <n> | QUIT")
    for line in sys.stdin:
        result = console.handle_line(line)
        if result == "STOPPED":
            break


if __name__ == "__main__":
    main()
