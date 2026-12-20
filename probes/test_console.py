"""
test_console.py — console.py / probe_gen.py の unittest

Python標準ライブラリの unittest のみを使用。
実ファイル・実パス・個人情報は一切使わない。
"""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest

import console as console_mod
import probe_gen


class TestCrc32Hex4(unittest.TestCase):
    def test_deterministic(self):
        s = '{"path": "X:\\\\dummy\\\\file.txt"}'
        a = console_mod.crc32_hex4(s)
        b = console_mod.crc32_hex4(s)
        self.assertEqual(a, b)
        self.assertEqual(len(a), 4)
        self.assertTrue(all(c in "0123456789ABCDEF" for c in a))

    def test_different_strings_usually_differ(self):
        a = console_mod.crc32_hex4("foo")
        b = console_mod.crc32_hex4("bar")
        self.assertNotEqual(a, b)


class TestSha256Hex16(unittest.TestCase):
    def test_length_and_determinism(self):
        h1 = console_mod.sha256_hex16("hello")
        h2 = console_mod.sha256_hex16("hello")
        self.assertEqual(h1, h2)
        self.assertEqual(len(h1), 16)


class TestMockTools(unittest.TestCase):
    def test_echo(self):
        result = console_mod.tool_echo({"a": 1})
        self.assertIn("echo:", result)
        self.assertIn('"a": 1', result)

    def test_read_file_mock_does_not_touch_real_fs(self):
        # 実ファイルを読まないことの確認: 存在しないパスを渡しても例外が出ない
        result = console_mod.tool_read_file_mock({"path": "X:\\does\\not\\exist.txt"})
        self.assertIn("mock content", result)
        self.assertEqual(len(result.splitlines()), 50)


class ConsoleTestBase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.audit_path = os.path.join(self.tmpdir.name, "audit_log.jsonl")
        self.buf = io.StringIO()
        self.console = console_mod.Console(audit_log_path=self.audit_path, out=self.buf)

    def tearDown(self):
        self.tmpdir.cleanup()

    def _make_req_line(self, seq: int, tool: str, args: dict) -> str:
        args_str = json.dumps(args, ensure_ascii=False, sort_keys=True)
        cksum = console_mod.crc32_hex4(args_str)
        return f"REQ {seq} TOOL={tool} ARGS='{args_str}' CKSUM={cksum}"


class TestReqHandling(ConsoleTestBase):
    def test_valid_req_echo(self):
        line = self._make_req_line(1, "echo", {"msg": "hello"})
        result = self.console.handle_line(line)
        self.assertTrue(result.startswith("RSP-0001 ok"))
        self.assertIn(1, self.console.state.seen_seqs)

    def test_valid_req_read_file_mock(self):
        line = self._make_req_line(2, "read_file_mock", {"path": "X:\\a\\b.txt"})
        result = self.console.handle_line(line)
        self.assertTrue(result.startswith("RSP-0002 ok"))
        resp = self.console.state.responses[2]
        self.assertEqual(len(resp.full_text.splitlines()), 50)

    def test_cksum_mismatch_detected(self):
        args_str = json.dumps({"msg": "hello"}, ensure_ascii=False, sort_keys=True)
        bad_cksum = "0000" if console_mod.crc32_hex4(args_str) != "0000" else "FFFF"
        line = f"REQ 3 TOOL=echo ARGS='{args_str}' CKSUM={bad_cksum}"
        result = self.console.handle_line(line)
        self.assertIn("ERR CKSUM-MISMATCH", result)
        self.assertIn("seq=3", result)
        self.assertNotIn(3, self.console.state.seen_seqs)

    def test_unknown_tool(self):
        line = self._make_req_line(4, "not_a_real_tool", {"x": 1})
        result = self.console.handle_line(line)
        self.assertIn("ERR UNKNOWN-TOOL", result)

    def test_bad_json(self):
        cksum = console_mod.crc32_hex4("{not valid json")
        line = f"REQ 5 TOOL=echo ARGS='{{not valid json' CKSUM={cksum}"
        result = self.console.handle_line(line)
        self.assertIn("ERR BAD-JSON", result)

    def test_malformed_req_missing_fields(self):
        result = self.console.handle_line("REQ 6 TOOL=echo")
        self.assertIn("ERR MALFORMED-REQ", result)

    def test_unknown_command(self):
        result = self.console.handle_line("FOO BAR")
        self.assertIn("ERR UNKNOWN-COMMAND", result)


class TestIdempotency(ConsoleTestBase):
    def test_same_seq_replay_returns_same_response(self):
        line = self._make_req_line(10, "echo", {"v": 1})
        first = self.console.handle_line(line)
        second = self.console.handle_line(line)
        self.assertEqual(first, second)

    def test_same_seq_does_not_reexecute_tool(self):
        call_count = {"n": 0}
        original_echo = console_mod.TOOLS["echo"]

        def counting_echo(args):
            call_count["n"] += 1
            return original_echo(args)

        console_mod.TOOLS["echo"] = counting_echo
        try:
            line = self._make_req_line(11, "echo", {"v": 2})
            self.console.handle_line(line)
            self.console.handle_line(line)
            self.console.handle_line(line)
            self.assertEqual(call_count["n"], 1)
        finally:
            console_mod.TOOLS["echo"] = original_echo


class TestShowPaging(ConsoleTestBase):
    def test_show_pages_cover_all_lines_without_gap_or_duplicate(self):
        line = self._make_req_line(20, "read_file_mock", {"path": "X:\\p\\q.txt"})
        self.console.handle_line(line)
        resp = self.console.state.responses[20]
        total_lines = len(resp.full_text.splitlines())
        total_pages = (total_lines + console_mod.PAGE_SIZE - 1) // console_mod.PAGE_SIZE

        seen_lines = []
        for page in range(1, total_pages + 1):
            self.buf.truncate(0)
            self.buf.seek(0)
            result = self.console._handle_show(["SHOW", "20", "PAGE", str(page)])
            self.assertIn(f"page={page}/{total_pages}", result)
            body_lines = [
                ln for ln in result.splitlines()
                if not ln.startswith("---")
            ]
            seen_lines.extend(body_lines)

        self.assertEqual(seen_lines, resp.full_text.splitlines())

    def test_show_page_out_of_range(self):
        line = self._make_req_line(21, "echo", {"v": 3})
        self.console.handle_line(line)
        result = self.console._handle_show(["SHOW", "21", "PAGE", "999"])
        self.assertIn("ERR PAGE-OUT-OF-RANGE", result)

    def test_show_unknown_seq(self):
        result = self.console._handle_show(["SHOW", "999", "PAGE", "1"])
        self.assertIn("ERR UNKNOWN-SEQ", result)

    def test_show_page_checksum_matches_recomputation(self):
        line = self._make_req_line(22, "read_file_mock", {"path": "X:\\r\\s.txt"})
        self.console.handle_line(line)
        result = self.console._handle_show(["SHOW", "22", "PAGE", "1"])
        # 結果文字列からchecksumを抽出して、本文から再計算した値と突き合わせる
        lines = result.splitlines()
        header = lines[0]
        given_cksum = header.split("cksum=")[1].split(" ")[0].rstrip("-").strip()
        body = "\n".join(lines[1:-1])
        recomputed = console_mod.crc32_hex4(body)
        self.assertEqual(given_cksum, recomputed)


class TestAuditLogHashChain(ConsoleTestBase):
    def test_entries_are_chained(self):
        self.console.handle_line(self._make_req_line(30, "echo", {"v": 1}))
        self.console.handle_line(self._make_req_line(31, "echo", {"v": 2}))

        with open(self.audit_path, "r", encoding="utf-8") as f:
            entries = [json.loads(ln) for ln in f if ln.strip()]

        self.assertGreaterEqual(len(entries), 2)
        for i in range(1, len(entries)):
            self.assertEqual(entries[i]["prev_hash"], entries[i - 1]["entry_hash"])

    def test_tamper_detection_via_recompute(self):
        self.console.handle_line(self._make_req_line(40, "echo", {"v": 1}))
        with open(self.audit_path, "r", encoding="utf-8") as f:
            entries = [json.loads(ln) for ln in f if ln.strip()]

        entry = entries[0]
        claimed_hash = entry.pop("entry_hash")
        recomputed = console_mod.sha256_hex16(
            json.dumps(entry, ensure_ascii=False, sort_keys=True)
        )
        self.assertEqual(claimed_hash, recomputed)

        # 改ざんしたら再計算値が変わる(=検出できる)ことを確認
        tampered = dict(entry)
        tampered["event"] = "TAMPERED"
        tampered_hash = console_mod.sha256_hex16(
            json.dumps(tampered, ensure_ascii=False, sort_keys=True)
        )
        self.assertNotEqual(claimed_hash, tampered_hash)

    def test_audit_log_persists_across_console_restarts(self):
        self.console.handle_line(self._make_req_line(50, "echo", {"v": 1}))
        # 同じログファイルで新しいConsoleインスタンスを作る(プロセス再起動相当)
        buf2 = io.StringIO()
        console2 = console_mod.Console(audit_log_path=self.audit_path, out=buf2)
        console2.handle_line(self._make_req_line(51, "echo", {"v": 2}))

        with open(self.audit_path, "r", encoding="utf-8") as f:
            entries = [json.loads(ln) for ln in f if ln.strip()]
        for i in range(1, len(entries)):
            self.assertEqual(entries[i]["prev_hash"], entries[i - 1]["entry_hash"])


class TestProbeGen(unittest.TestCase):
    def test_generates_100_cases_by_default(self):
        cases = probe_gen.generate_cases(n=100, seed=1)
        self.assertEqual(len(cases), 100)

    def test_seqs_are_unique_and_sequential(self):
        cases = probe_gen.generate_cases(n=100, seed=2)
        seqs = [c["seq"] for c in cases]
        self.assertEqual(seqs, list(range(1, 101)))

    def test_cksum_matches_args_str(self):
        cases = probe_gen.generate_cases(n=20, seed=3)
        for c in cases:
            expected = probe_gen.crc32_hex4(c["args_str"])
            self.assertEqual(c["cksum"], expected)

    def test_req_line_is_consumable_by_console(self):
        """probe_gen が作るREQ行が console.handle_line でエラーにならず処理できることを確認する。"""
        cases = probe_gen.generate_cases(n=30, seed=4)
        with tempfile.TemporaryDirectory() as tmpdir:
            audit_path = os.path.join(tmpdir, "audit_log.jsonl")
            buf = io.StringIO()
            cons = console_mod.Console(audit_log_path=audit_path, out=buf)
            for c in cases:
                result = cons.handle_line(c["req_line"])
                self.assertTrue(
                    result.startswith("RSP-"),
                    msg=f"unexpected result for seq={c['seq']}: {result}",
                )

    def test_no_real_personal_info_markers(self):
        """生成データに典型的な個人情報・実アカウント名のプレースホルダが混入していないことの簡易チェック。"""
        cases = probe_gen.generate_cases(n=100, seed=5)
        forbidden_markers = ["C:\\Users\\", "/home/", "@gmail.com", "@outlook.com"]
        for c in cases:
            for marker in forbidden_markers:
                self.assertNotIn(marker, c["args_str"])

    def test_write_cases_jsonl_roundtrip(self):
        cases = probe_gen.generate_cases(n=10, seed=6)
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "probe_requests.jsonl")
            probe_gen.write_cases_jsonl(cases, path=path)
            with open(path, "r", encoding="utf-8") as f:
                loaded = [json.loads(ln) for ln in f if ln.strip()]
            self.assertEqual(len(loaded), 10)
            self.assertEqual(loaded[0]["seq"], cases[0]["seq"])


if __name__ == "__main__":
    unittest.main()
