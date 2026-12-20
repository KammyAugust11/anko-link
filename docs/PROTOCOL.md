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
REQ 43 TOOL=read_file ARGS='{"path":"C:\\x.txt"}' CKSUM=7B1D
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
- エラーは列挙型コードで固定（ERR-TIMEOUT / ERR-DENIED /
  ERR-CKSUM / ERR-UNKNOWN-TOOL 等）。自由文にしない。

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
