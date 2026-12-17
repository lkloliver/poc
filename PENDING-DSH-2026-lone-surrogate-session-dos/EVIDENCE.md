# EVIDENCE — 实际受影响会话与修复验证

## Affected session identity

| Item | Value |
|---|---|
| Session ID | `session-6723ef84-85ae-48c4-9755-fa47383c5fee` |
| Title | 论文修改2 |
| CWD | `/Users/zhangxiaorui/Work/Agent/AGENT_SECURITY` |
| Session log | `~/.dsh/sessions/--Users-zhangxiaorui-Work-Agent-AGENT_SECURITY--/session-6723ef84-85ae-48c4-9755-fa47383c5fee/session.v4.jsonl.zstd` |
| Affected event | `seq 12619`, `type=tool/result`, turn 154 step 7 |
| Originating tool call | `seq 12615` assistant `run_code` call `call_00_q235LtjiNpainwCOGD6U0987` |
| Source URL | `https://ar5iv.labs.arxiv.org/html/2605.11039` (HTTP 200, truncated to 100,000 chars) |

## Exact defect in the event text

- Event text length: 3,058 UTF-16 code units.
- At UTF-16 index **774** the text contained a lone high surrogate **U+D835** (after `<mi>`), from the sliced math symbol `𝖫` (U+1D5AB, UTF-16 `D835 DDAB`).
- Raw JSON log encoded this as the six ASCII bytes `\ud835` inside the event's JSON line.
- The event contained the strings:

```text
...<semantics><mi>\ud835
==code==
lass="ltx_Math" alttext="\mathsf{L3}" ...
```

In the live log the `\ud835` was a JSON escape (single lone surrogate); in the backup it is the exact corrupt bytes.

## Failure observed

- Turn 154 step 8 (`seq 12622`→`12624`, 2026-12-17T07:57:01Z):

```text
Failed to parse the request body as JSON: messages[156].content[0].content[0].text: unexpected end of hex escape at line 1 column 1241790 (request_id: 2199c1d4-794a-44d0-bd04-cfe9c9690870)
code: INVALID_REQUEST, status: 400
```

- User follow-up observed at `seq 12629`; turn 155 step 1 (`seq 12630`, 2026-12-17T07:57:51Z) failed identically:

```text
Failed to parse the request body as JSON: messages[156].content[0].content[0].text: unexpected end of hex escape at line 1 column 1241790 (request_id: a880cb01-055b-4eb0-bf6d-08188f5453f7)
```

- The entire session contains exactly one lone surrogate across all 12,633 events (the seq 12619 tool result). This is why the payload error points exactly at the last tool result.

## Compression/file facts and repair

| Item | Original | Repaired |
|---|---|---|
| File size | 15,647,951 bytes | 15,647,957 bytes |
| Zstandard frames | 4,693 | 4,693 |
| SHA-256 | `c0058d5621a90c188a89719cdaf06c6235434228ec1802bb7fd3f0747dceb54a` | `23d6dcbbc634e17860dcf6168df2c54b05d4a8a7b5a62a233965264a4aae2b2f` |
| Lone surrogates | 1 (seq 12619 @ 774) | 0 |

- Repair changed only the six-byte JSON escape inside frame index 4,687 (the frame containing seqs 12618–12620): `\ud835` → `\ufffd` (U+FFFD replacement character), then recompressed that one frame with the same checksummed Zstandard settings. All other bytes of the 4,693-frame container were preserved from the original backup.
- Structural check: all 12,634 JSONL lines parse; first Zstandard frame contains exactly the one `session` header line (required by `assertZstdHeaderFrame` in DSH); `zstd -t` passes checksum validation.
- The repaired file is the file currently installed; original backup file name:
  `session.v4.jsonl.zstd.bak-2026-12-17T08-06-49-977Z`.

## Post-repair verification

- After a complete DSH Desktop restart (new app instance), `session_list(query='6723ef84')` returns the session.
- `session_event_read(session, 12619)` returns the event with `<mi>�` (U+FFFD) at the prior offset; no lone surrogate remains.
- Note: while the initial bad header frame was being investigated, a single-frame recompression produced a file DSH rejects (`first frame is not exactly one header line`), causing the session to be temporarily absent from the host list and its workspace membership to be pruned. Restoring the original 4,693-frame layout fixed host listing; workspace membership is currently ungrouped and can be restored by dragging the session back into AGENT_SECURITY.
- The final model call after repair was not re-sent automatically to avoid modifying the user's research session; the host read/list path and context string integrity are verified. The user should open the session and send the next message to confirm end-to-end.

