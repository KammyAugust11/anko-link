"""
test_console.py — console.py / probe_gen.py の unittest

Python標準ライブラリの unittest のみを使用。
実ファイル・実パス・個人情報は一切使わない。
"""

from __future__ import annotations

import io
import json
import os
import shlex
import subprocess
import sys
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
        return f"REQ {seq} TOOL={tool} ARGS={shlex.quote(args_str)} CKSUM={cksum}"

    def _screen_lines(self) -> list:
        """直近に描画された画面（枠で囲まれた9行）を返す。"""
        box = [ln for ln in self.buf.getvalue().splitlines() if ln[:1] in ("+", "|")]
        return box[-9:]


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
        self.assertIn("seq=0003", result)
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


class TestStrictParsing(ConsoleTestBase):
    """打ち間違い・読み間違いが「別の正しい要求」として黙って通らないこと。"""

    def test_seq_rejects_non_ascii_digits_and_odd_forms(self):
        # int() なら通ってしまう形（全角数字、アンダースコア、符号）と範囲外
        for bad in ["４３", "4_4", "+45", "-5", "0", "12345", "4.0", "0x10"]:
            with self.subTest(seq=bad):
                line = self._make_req_line(bad, "echo", {"v": 1})
                result = self.console.handle_line(line)
                self.assertIn("ERR MALFORMED-REQ", result)
        self.assertEqual(self.console.state.seen_seqs, set())

    def test_seq_accepts_one_to_four_ascii_digits(self):
        for good, expected in [("1", 1), ("0043", 43), ("9999", 9999)]:
            with self.subTest(seq=good):
                result = self.console.handle_line(self._make_req_line(good, "echo", {"v": 1}))
                self.assertTrue(result.startswith(f"RSP-{expected:04d} ok"))

    def test_show_rejects_non_ascii_digits(self):
        self.console.handle_line(self._make_req_line(43, "echo", {"v": 1}))
        self.assertIn("ERR MALFORMED-SHOW", self.console.handle_line("SHOW ４３ PAGE 1"))
        self.assertIn("ERR MALFORMED-SHOW", self.console.handle_line("SHOW 43 PAGE １"))
        self.assertIn("ERR MALFORMED-SHOW", self.console.handle_line("SHOW 43 PAGE 1_0"))

    def test_duplicate_key_rejected(self):
        args_str = '{"v": 1}'
        cksum = console_mod.crc32_hex4(args_str)
        line = f"REQ 7 TOOL=read_file_mock TOOL=echo ARGS='{args_str}' CKSUM={cksum}"
        result = self.console.handle_line(line)
        self.assertIn("ERR MALFORMED-REQ", result)
        self.assertIn("duplicate key", result)
        self.assertNotIn(7, self.console.state.seen_seqs)

    def test_unknown_key_rejected(self):
        args_str = '{"v": 1}'
        cksum = console_mod.crc32_hex4(args_str)
        line = f"REQ 8 TOOL=echo ARGS='{args_str}' CKSUM={cksum} RISK=LOW"
        result = self.console.handle_line(line)
        self.assertIn("ERR MALFORMED-REQ", result)
        self.assertIn("unknown key", result)
        self.assertNotIn(8, self.console.state.seen_seqs)

    def test_non_ascii_command_lookalike_rejected(self):
        # "ſ".upper() == "S" なので、素朴な upper() 比較だと SHOW として通ってしまう
        result = self.console.handle_line("ſhow 1 PAGE 1")
        self.assertIn("ERR UNKNOWN-COMMAND", result)

    def test_deeply_nested_json_is_error_not_crash(self):
        args_str = '{"a":' + "[" * 100000 + "]" * 100000 + "}"
        cksum = console_mod.crc32_hex4(args_str)
        result = self.console.handle_line(f"REQ 9 TOOL=echo ARGS='{args_str}' CKSUM={cksum}")
        self.assertIn("ERR BAD-JSON", result)
        self.assertNotIn(9, self.console.state.seen_seqs)

    def test_lone_surrogate_is_error_not_crash(self):
        args_str = '{"t": "\\ud800"}'  # JSONのエスケープとしての孤立サロゲート
        cksum = console_mod.crc32_hex4(args_str)
        result = self.console.handle_line(f"REQ 12 TOOL=echo ARGS='{args_str}' CKSUM={cksum}")
        self.assertIn("ERR BAD-JSON", result)
        self.assertNotIn(12, self.console.state.seen_seqs)


class TestScreenLayout(ConsoleTestBase):
    """固定幅・固定位置の画面が崩れないこと、エラー後に古い成功表示が残らないこと。"""

    WIDTH = 63

    def _assert_box_is_fixed_width(self):
        lines = self._screen_lines()
        self.assertEqual(len(lines), 9)
        for ln in lines:
            self.assertEqual(console_mod.display_width(ln), self.WIDTH, msg=repr(ln))
            self.assertIn(ln[-1], "+|")

    def test_initial_screen_is_fixed_width(self):
        self.console.render()
        self._assert_box_is_fixed_width()

    def test_fullwidth_summary_keeps_box_aligned(self):
        self.console.handle_line(self._make_req_line(1, "echo", {"label": "ABC123-ＡＢＣ１２３"}))
        self._assert_box_is_fixed_width()

    def test_long_values_are_truncated_not_overflowing(self):
        self.console.handle_line(self._make_req_line(2, "echo", {"label": "ＡＢＣ" * 40}))
        self._assert_box_is_fixed_width()
        self.console.handle_line("X" * 300)  # 長いエラー表示
        self._assert_box_is_fixed_width()

    def test_control_characters_do_not_reach_the_box(self):
        self.console.state.last_summary = "a\tb\x1b[2Jc\u202ed\x9b"
        self.console.render()
        self._assert_box_is_fixed_width()
        summary_line = self._screen_lines()[5]
        self.assertIn("a?b?[2Jc?d?", summary_line)

    def test_error_replaces_previous_ok_on_screen(self):
        self.console.handle_line(self._make_req_line(70, "echo", {"v": 1}))
        result = self.console.handle_line("REQ 71 TOOL=echo ARGS='{}' CKSUM=0000")
        self.assertEqual(result, "ERR CKSUM-MISMATCH seq=0071")
        screen = "\n".join(self._screen_lines())
        self.assertIn("STATUS: ERROR", screen)
        self.assertIn("LAST-RESP : ERR CKSUM-MISMATCH seq=0071", screen)
        self.assertNotIn("RSP-0070 ok", screen)
        self._assert_box_is_fixed_width()

    def test_error_detail_is_bounded(self):
        result = self.console.handle_line("Y" * 500)
        self.assertIn("ERR UNKNOWN-COMMAND", result)
        self.assertLess(len(result), 120)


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


    def test_same_seq_with_different_args_is_conflict(self):
        first = self.console.handle_line(self._make_req_line(12, "echo", {"v": "first"}))
        result = self.console.handle_line(self._make_req_line(12, "echo", {"v": "second"}))
        self.assertIn("ERR SEQ-CONFLICT", result)
        self.assertIn("seq=0012", result)
        self.assertEqual(self.console.state.status, "ERROR")
        # 最初の応答は書き換わらず、同じ内容の再送なら引き続き同じ応答が返る
        self.assertIn("first", self.console.state.responses[12].full_text)
        again = self.console.handle_line(self._make_req_line(12, "echo", {"v": "first"}))
        self.assertEqual(again, first)

    def test_same_seq_with_different_tool_is_conflict(self):
        self.console.handle_line(self._make_req_line(13, "echo", {"path": "X:\\a.txt"}))
        result = self.console.handle_line(
            self._make_req_line(13, "read_file_mock", {"path": "X:\\a.txt"})
        )
        self.assertIn("ERR SEQ-CONFLICT", result)
        self.assertEqual(self.console.state.responses[13].tool, "echo")

    def test_same_request_with_different_json_spacing_is_replay(self):
        # 同じ内容なら、JSONの空白の違いは再送として扱う
        first = self.console.handle_line("REQ 14 TOOL=echo ARGS='{\"v\": 1}' CKSUM="
                                         + console_mod.crc32_hex4('{"v": 1}'))
        second = self.console.handle_line("REQ 14 TOOL=echo ARGS='{\"v\":1}' CKSUM="
                                          + console_mod.crc32_hex4('{"v":1}'))
        self.assertTrue(first.startswith("RSP-0014 ok"))
        self.assertEqual(first, second)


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


    def test_verify_audit_log_counts_entries(self):
        self.console.handle_line(self._make_req_line(60, "echo", {"v": 1}))
        self.console.handle_line(self._make_req_line(61, "echo", {"v": 2}))
        count, last_hash = console_mod.verify_audit_log(self.audit_path)
        self.assertEqual(count, 2)
        self.assertEqual(len(last_hash), 16)

    def test_verify_missing_log_is_empty_chain(self):
        missing = os.path.join(self.tmpdir.name, "no_such_log.jsonl")
        self.assertEqual(console_mod.verify_audit_log(missing), (0, console_mod.GENESIS_HASH))

    def _rewrite_log(self, transform):
        with open(self.audit_path, "r", encoding="utf-8") as f:
            lines = f.read().splitlines()
        with open(self.audit_path, "w", encoding="utf-8") as f:
            f.write("\n".join(transform(lines)) + "\n")

    def test_tampered_entry_is_detected_on_restart(self):
        self.console.handle_line(self._make_req_line(62, "echo", {"v": 1}))
        self.console.handle_line(self._make_req_line(63, "echo", {"v": 2}))
        self._rewrite_log(lambda lines: [lines[0].replace('"v": 1', '"v": 999')] + lines[1:])
        with self.assertRaises(console_mod.AuditLogError) as ctx:
            console_mod.Console(audit_log_path=self.audit_path, out=io.StringIO())
        self.assertIn("line 1", str(ctx.exception))

    def test_deleted_entry_is_detected_on_restart(self):
        for seq in (64, 65, 66):
            self.console.handle_line(self._make_req_line(seq, "echo", {"v": seq}))
        self._rewrite_log(lambda lines: [lines[0], lines[2]])
        with self.assertRaises(console_mod.AuditLogError) as ctx:
            console_mod.Console(audit_log_path=self.audit_path, out=io.StringIO())
        self.assertIn("line 2", str(ctx.exception))

    def test_truncated_last_line_is_reported_not_a_traceback(self):
        self.console.handle_line(self._make_req_line(67, "echo", {"v": 1}))
        with open(self.audit_path, "a", encoding="utf-8") as f:
            f.write('{"event": "req_proc')  # 書き込み途中で切れた行
        with self.assertRaises(console_mod.AuditLogError) as ctx:
            console_mod.Console(audit_log_path=self.audit_path, out=io.StringIO())
        self.assertIn("line 2", str(ctx.exception))


class TestMainEntryPoint(unittest.TestCase):
    """console.py をプロセスとして起動したときの挙動（パイプ入力、壊れたログ）。"""

    CONSOLE_PY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "console.py")

    def _run(self, cwd: str, stdin_bytes: bytes, encoding_env: str):
        env = dict(os.environ)
        env["PYTHONIOENCODING"] = encoding_env  # Windowsのパイプ既定(cp932)を再現する
        env.pop("PYTHONUTF8", None)
        return subprocess.run(
            [sys.executable, self.CONSOLE_PY], input=stdin_bytes, cwd=cwd, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60,
        )

    def test_utf8_piped_input_works_even_if_default_encoding_is_cp932(self):
        args_str = json.dumps({"t": "é☃ＡＢＣ"}, ensure_ascii=False)
        line = f"REQ 1 TOOL=echo ARGS='{args_str}' CKSUM={console_mod.crc32_hex4(args_str)}\nQUIT\n"
        with tempfile.TemporaryDirectory() as tmpdir:
            proc = self._run(tmpdir, line.encode("utf-8"), "cp932")
        out = proc.stdout.decode("utf-8")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr.decode("utf-8", "replace"))
        self.assertIn("RSP-0001 ok", out)
        self.assertNotIn("Traceback", proc.stderr.decode("utf-8", "replace"))

    def test_invalid_input_bytes_become_cksum_mismatch_not_crash(self):
        line = b"REQ 1 TOOL=echo ARGS='{\"t\": \"\xff\xfe\"}' CKSUM=0000\nQUIT\n"
        with tempfile.TemporaryDirectory() as tmpdir:
            proc = self._run(tmpdir, line, "utf-8")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr.decode("utf-8", "replace"))
        self.assertIn("ERR CKSUM-MISMATCH seq=0001", proc.stdout.decode("utf-8"))

    def test_corrupt_audit_log_stops_startup_with_clear_error(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "audit_log.jsonl"), "w", encoding="utf-8") as f:
                f.write("this is not json\n")
            proc = self._run(tmpdir, b"QUIT\n", "utf-8")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("ERR AUDIT-LOG-CORRUPT", proc.stdout.decode("utf-8"))
        self.assertNotIn("Traceback", proc.stderr.decode("utf-8", "replace"))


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

    def test_req_line_survives_apostrophe_in_args(self):
        """値にアポストロフィ（'）があってもREQ行が壊れないこと。"""
        args_str = json.dumps({"text": "it's a 'quoted' word"}, ensure_ascii=False)
        req_line = probe_gen.build_req_line(1, "echo", args_str, probe_gen.crc32_hex4(args_str))
        with tempfile.TemporaryDirectory() as tmpdir:
            cons = console_mod.Console(
                audit_log_path=os.path.join(tmpdir, "audit_log.jsonl"), out=io.StringIO()
            )
            result = cons.handle_line(req_line)
            self.assertTrue(result.startswith("RSP-0001 ok"), msg=result)
            self.assertEqual(cons.state.responses[1].args, {"text": "it's a 'quoted' word"})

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
