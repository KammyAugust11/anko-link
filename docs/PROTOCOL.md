# プロトコル

## 画面プロトコル（コンソール案）

原則：固定幅・固定位置、等幅フォント、罫線で区画を明示。
要約と全文を分離し、画面には要約行のみ出す。
IDは短い連番＋種別プレフィックス（REQ/RSP/ERR/APR）。
チェックサムはCRC32下4桁程度（目的は誤読検出、暗号強度ではない）。

```
┌─[MCP-CONSOLE]────────────────────────────── seq:0042 ──┐
│ STATUS: WAITING-FOR-AGENT                               │
├─────────────────────────────────────────────────────────┤
│ LAST-REQ  : REQ-0042  tool=read_file  risk=LOW           │
│ LAST-RESP : RSP-0042  ok  bytes=118  cksum=A3F2          │
│ SUMMARY   : "readme.txt opened, 118 bytes, utf-8"        │
│ FULL-LOG  : rsp_0042.log  (page 1/1)                     │
├─────────────────────────────────────────────────────────┤
│ PENDING-APPROVAL: none                                   │
└─────────────────────────────────────────────────────────┘
> _
```

要求書式（1行、短く）：

```
REQ 43 TOOL=read_file_mock ARGS='{"path":"C:\\x.txt"}' CKSUM=A163
```

ARGSはシングルクオートで囲む（shlex分割前提。JSON内のダブルクオートを
そのまま運ぶため）。Stage 0実装（probes/console.py）はこの書式。

- CKSUMはARGS文字列に対する簡易チェックサム。不一致は即
  `ERR CKSUM-MISMATCH seq=0043` を返し、エージェントは再送する。
- よく使う操作には短縮コマンドを用意し、生JSONタイプは最終手段。
- 貼り付けが使える場合はARGSを貼り付け、コマンド部分だけタイプする。
- seqは単調増加。直前に読んだseqより進んでいることを確認してから処理する。
- 全文は `SHOW rsp_0042.log PAGE 1` で固定行数ページング。
  各ページにページ番号・総ページ数・ページ単体チェックサムを付ける。
- エラーは `ERR <コード>` の列挙型コードで固定（ERR TIMEOUT / ERR DENIED /
  ERR CKSUM-MISMATCH / ERR UNKNOWN-TOOL 等）。コードは自由文にしない。

### Stage 0実装（probes/console.py）での扱い

- ツールはモックの `echo` と `read_file_mock` のみ。
- seq とページ番号は半角数字1〜4桁（1〜9999）だけを受け付ける。
  全角数字、`4_3`、符号付き、範囲外は `ERR MALFORMED-REQ` /
  `ERR MALFORMED-SHOW`（別の番号として黙って通さない）。
- REQ のキーは TOOL / ARGS / CKSUM のみ。未知のキーや同じキーの重複は
  `ERR MALFORMED-REQ`。
- 同じseq・同じ内容（TOOLとARGS）の再送は、再実行せず同じ応答を返す。
  同じseqで内容が違う場合は `ERR SEQ-CONFLICT`（古い応答を成功として返さない）。
- エラー時は画面の LAST-REQ / LAST-RESP もエラー内容に書き換える
  （直前の `RSP-xxxx ok` を残さない）。
- 全文表示は `SHOW <seq> PAGE <n>`（例: `SHOW 42 PAGE 1`）。
- エラーコード: PARSE-ERROR / UNKNOWN-COMMAND / MALFORMED-REQ /
  CKSUM-MISMATCH / BAD-JSON / SEQ-CONFLICT / UNKNOWN-TOOL /
  MALFORMED-SHOW / UNKNOWN-SEQ / PAGE-OUT-OF-RANGE。
  デバッグ用に `detail=...`（最大60桁）が付くことがあるが、判定には使わない。
- 画面の各欄は表示桁数で固定（全角は2桁として数える）。長い値は末尾を
  `...` で切り、制御文字は `?` に置き換える。
- 未実装: ヘッダの seq 表示、FULL-LOG 行、短縮コマンド。
- CKSUM が守るのは ARGS のみ。seq や TOOL 名の打ち間違いは CKSUM では
  検出できない（Stage 1でCKSUMの対象を広げるかは未決）。

## キュープロトコル（B案）

コマンド（エージェント→ランナー）とイベント（ランナー→エージェント）の
2論理チャネルに分離する。双方向を1配列に混ぜない。

共通エンベロープ：

```json
{
  "schema_version": "1.0",
  "message_id": "uuid-v4",
  "idempotency_key": "run_id:step_seq",
  "issued_at": "2026-01-05T08:00:00+09:00",
  "expires_at": "2026-01-05T08:05:00+09:00",
  "sender": "agent | runner",
  "type": "scenario.submit | run.stop | run.status | run.result | approval.request | approval.response",
  "payload": {},
  "signature": "base64(ed25519_sign(canonical_json_without_signature))"
}
```

- 冪等キーは run_id:step_seq。二重処理しない（処理済みキーを永続化）。
- sequence欠番・逆行は順序異常として処理を止め、再同期を要求する。
- expires_at超過のコマンドは無条件破棄。承認期限切れは自動却下。
- 大きな成果物はキューに乗せない。メタデータ＋ポインタ＋sha256のみ。
- 停止系統は別経路：軽量フラグを短間隔（500ms〜1秒）で監視し、
  ステップ境界で協調的に止まる。
