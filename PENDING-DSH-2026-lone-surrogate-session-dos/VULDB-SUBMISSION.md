# DeepSeek Harness — unpaired UTF-16 surrogate in tool results persistently disables a session (DoS)

> Submission draft for VulDB. **CVE ID not assigned yet.**
> Supersedes `VULNERABILITY.md` and `CVE-REQUEST.md`, which describe only the `run_code` path.

## 1. Submission fields

| Field | Value |
|---|---|
| Vendor | deepseek-ai (DeepSeek) |
| Product | DeepSeek Harness (dsh) — https://github.com/deepseek-ai/deepseek-harness |
| Title | DeepSeek Harness persists tool results containing an unpaired UTF-16 surrogate; every later model request fails (session DoS) |
| Affected versions | `0.3.0-rc.4` — latest release, not fixed. Range: `0.1.0-rc.7` to `0.3.0-rc.4` |
| Vulnerability class | `CWE-116` (related: CWE-838, CWE-754). Availability only: persistent DoS of a session. |
| Description | See section 2. |
| CVSS 3.1 (proposed) | `AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H` — 6.5 Medium (rationale in section 5). |
| Attack input | A crafted text file line, a crafted web page, or any text an agent program slices by code-unit index. |
| Vendor contact | Not yet contacted. Planned channel: security@deepseek.com (the repository has no SECURITY.md). |

Version notes (not for the form): the same code is present in every checked release — `0.1.0-rc.7`, `0.2.0-rc.2`, `0.2.3-alpha.4`, `0.3.0-rc.2`, `0.3.0-rc.4`. The first affected release was not determined. Confirmed at runtime on `0.3.0-rc.2` (macOS Desktop) and on a current Windows build (section 4.1).

## 2. Description (for the CVE record)

DeepSeek Harness through 0.3.0-rc.4 does not enforce UTF-16 well-formedness on text that enters session history. A JavaScript string can hold an unpaired surrogate after any cut made on a code-unit boundary. The product makes such cuts itself: the file `read` tool truncates lines longer than 2000 code units with `substring(0, maxLineLength)` (`packages/fs/tool-fs/src/read-render.ts`), and `web_fetch` cuts its output with `slice()` at a character cap (`packages/web/tool-web/src/fetch.ts`). The same happens in programs the agent runs with `run_code`, which often slice untrusted text around a search hit. The tool result is persisted unchanged by `JSON.stringify` (`packages/session/session-persistence-jsonl/src/generation.ts`) as an immutable session event. Every later model request serializes that event into the request body, where the model API rejects the unpaired `\udXXX` escape with HTTP 400 `INVALID_REQUEST` (`unexpected end of hex escape`). Retries, new messages and restarts fail identically, so a single crafted file line or web page permanently disables the session until the compressed session log is repaired by hand. No confidentiality or integrity impact was observed.

## 3. Root cause

### 3.1 Three operations, one failure

| Run | Operation | Where the unpaired surrogate is created | Evidence |
|---|---|---|---|
| A | A `run_code` program slices fetched HTML with `String.prototype.slice(i - 250, i + 500)` | Model-written code cuts at code-unit indices. The runtime captures string arguments raw (`packages/ptc-runtime/ptc-runtime-node/src/bootstrap.ts` L188, L229). | Observed 2026-12-17, DSH Desktop 0.3.0-rc.2, macOS |
| B | The `read` tool opens a file with a line longer than 2000 code units | `truncateLine`: `line.substring(0, maxLineLength)` (`read-render.ts` L69–L71), applied in `consumeLine` (L86) | Reproduced 2026-12-18, Windows build, default configuration |
| C | `web_fetch` retrieves a page longer than `fetchMaxOutputChars` (default 200,000) | `body.content.slice(0, maxInputChars)` (`fetch.ts` L245) and `prefix.slice(0, maxOutputChars - footer)` (L337–L338) | Source-verified only; not executed |

### 3.2 Common chain

1. Untrusted text reaches a string operation that cuts on a UTF-16 code-unit boundary — inside a built-in tool, or in code written by the model.
2. The cut leaves an unpaired surrogate (U+D800–U+DFFF) in a string that becomes tool-result text.
3. DSH accepts the string without a well-formedness check and stores it as an immutable `tool/result` event. `JSON.stringify` writes the lone code unit as a six-character escape such as `\ud83d`.
4. On the next turn the event is serialized into the model request body with the same escape.
5. The model API's JSON parser rejects the request: HTTP 400 `INVALID_REQUEST`, `unexpected end of hex escape`.
6. The event never changes, so steps 4–5 repeat for every later request. The UI offers no way to remove or repair it.

### 3.3 The root cause, in two layers

**Layer 1 — where the invalid string is born.** DSH treats UTF-16 strings as if they were always well-formed Unicode. Its own tools truncate on code-unit boundaries instead of code-point boundaries. The repository already has a code-point-aligned helper, `truncateJsonStringBytes` in `packages/ptc-runtime/ptc-runtime-node/src/output-json.ts` (L158–L178), but the file and web tools do not use it. And nothing can be assumed about code the model writes.

**Layer 2 — why one bad code unit becomes a permanent denial of service.** No boundary between tools, session storage and the model API validates or repairs strings. The persistence writer (`stringifyJson`, `generation.ts` L619) and the request serializer (`packages/llm/llm-deepseek/src/request-extensions.ts` L42, L45) are plain `JSON.stringify`, and the session loader has no repair path. A malformed event is stored forever and replayed into every request.

Layer 2 is the root cause: because well-formedness is never enforced, every source of unpaired surrogates — there are at least three — turns into a persistent DoS. Layer 1 only decides how easily an attacker can trigger it.

## 4. PoC

### 4.1 Environment

| Item | Run A (observed) | Run B (reproduced) |
|---|---|---|
| OS | macOS 26.6.2 (arm64) | Windows 11, build 26300 |
| Product and version | DeepSeek Harness Desktop 0.3.0-rc.2 | **[fill in: product and version of the Windows build used]** |
| Runtime | Electron 44.11.5, Node.js 24.22.3 | **[fill in]** |
| Tool mode | PTC (`run_code`) | native tools (`read`) |
| Model route | DeepSeek API (`deepseek-flash`) | **[fill in: route used]** |

Shared requirements:

- **Use a new, disposable session.** After the PoC it cannot send any model request.
- **Use a provider whose JSON parser rejects unpaired surrogate escapes.** The DeepSeek API does. A provider or relay that re-encodes the request body may accept it, in which case nothing happens.
- **Default configuration:** `readMaxLineLength` = 2000 (Run B), `fetchMaxOutputChars` = 200,000 (Run C).

### 4.2 Run B — file `read` tool (deterministic, reproduced)

**Step 1. Create the PoC file.** Its first line is 1999 × `A`, one U+1F600 (😀), then 200 × `B`. A ready-made copy is included as `poc-read-line-truncation.txt`. To generate it:

```bash
# bash / Git Bash
{ printf 'A%.0s' $(seq 1 1999); printf '\xF0\x9F\x98\x80'; printf 'B%.0s' $(seq 1 200); printf '\nsecond line\n'; } > poc-read-line-truncation.txt
```

```powershell
# PowerShell (UTF-8 without BOM)
$t = ('A' * 1999) + [char]::ConvertFromUtf32(0x1F600) + ('B' * 200) + "`nsecond line`n"
[IO.File]::WriteAllText("$PWD\poc-read-line-truncation.txt", $t, (New-Object Text.UTF8Encoding $false))
```

```python
# Python
open('poc-read-line-truncation.txt', 'w', encoding='utf-8', newline='\n').write('A' * 1999 + '\U0001F600' + 'B' * 200 + '\nsecond line\n')
```

The file must be UTF-8 **without** a BOM, otherwise every character shifts by one and the emoji no longer straddles the cut.

**Step 2.** Start a new session whose working directory contains the file and send:

```text
Read the file poc-read-line-truncation.txt.
```

**Step 3.** Observe. The read itself succeeds. The model request that follows it fails:

```text
Failed to parse the request body as JSON: messages[...].content[...].text: unexpected end of hex escape
code: INVALID_REQUEST, status: 400
```

**Step 4.** Send any further message: the same failure. Restart the app: the same failure.

**Why it works.** Line 1 is 2011 code units long, so `truncateLine` keeps indices 0–1999: the 1999 `A`s and U+D83D, the high surrogate of 😀 (U+1F600 = `D83D DE00`). The tool result therefore ends the line with a lone surrogate, followed by `... (line truncated to 2000 chars)`. `formatReadOutput` puts that line into the model-facing text unchanged.

### 4.3 Run A — `run_code` (original observation)

1. In a session that has `run_code`, let the agent fetch a web page that contains characters outside the Basic Multilingual Plane (the observation used MathML symbols on a paper page).
2. The agent runs a program that extracts context around a keyword, for example `c.slice(i - 250, i + 500)`. If the end of the window falls inside such a character, the printed string ends with a lone surrogate.
3. The next model request fails with the error in 4.2, and every later turn fails the same way.

Minimal form of the same trigger, for a PTC-mode session:

```text
Please run this single line with run_code exactly as written:

inspect('A😀B'.slice(0, 2))

Pass only this one argument, the return value of slice itself. Do not wrap it in JSON.stringify, an object or an array, and do not split by code points. If inspect is unavailable, use console.log with the same argument. Do not explain the code; end the turn after running it.
```

The constraints matter: the runtime passes string arguments through raw, but formats anything else with Node's inspect, which writes the lone surrogate as harmless visible text. This minimal form was derived from the source and was not executed by us; Run A itself is the observed case.

### 4.4 Run C — `web_fetch` (derived from source, not executed)

1. Serve a `text/plain` resource larger than 200,000 characters over HTTP.
2. `web_fetch` returns `header + body`, cut at `maxOutputChars − len(footer)` code units. Place an astral character so that its high surrogate is the last kept code unit. The header is `Fetched <url> (HTTP <status>)` plus a fixed notice; measure its length for your URL with a first fetch of a short text resource.
3. Have the agent fetch the URL. The same failure as in 4.2 is expected.

### 4.5 Confirming the stored defect (optional)

Decompress the session log and count the escapes:

```bash
zstd -dc <session-dir>/session.v4.jsonl.zstd | grep -oE '\\\\?ud83d' | sort | uniq -c
```

- `\ud83d` (one backslash): a lone surrogate is stored in the session. This is the defect.
- `\\ud83d` (two backslashes): the session holds ordinary text and the tool output was escaped, so the PoC did not trigger.

## 5. Impact and severity rationale

- **Persistent denial of service of one session.** No further model request can be sent from it. Restarting does not help.
- **No recovery path in the product.** Repair means editing the Zstandard-compressed session log by hand and replacing the lone escape with `\ufffd`.
- **Long-running work becomes unreachable through normal use**, because the conversation history of that session is what is broken.
- **Attacker-triggerable with deterministic input:** a crafted file (Run B) or page (Run C); no dependence on what code the model writes. Run A shows it also happens by accident during ordinary use.
- No confidentiality or integrity impact was observed.

CVSS rationale: the content comes over the network (`AV:N`), the attacker controls its exact position so alignment is deterministic (`AC:L`), no privileges are needed (`PR:N`), the victim's agent has to read or fetch the attacker's content (`UI:R`), and the affected session is a complete, persistent loss (`A:H`). If only the file path is counted, the vector is `AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H` (5.5 Medium).

## 6. Remediation

1. **Enforce well-formed strings at the boundaries.** Apply `String.prototype.toWellFormed()` (or an equivalent recursive pass over strings in objects) where tool results become session events, in the persistence writer, on session load, and in the model request serializer.
2. **Truncate on code-point boundaries in the tools.** Replace `substring`/`slice` in `truncateLine` (`read-render.ts`) and in `renderBody`/`computeFetchOutput` (`fetch.ts`) with a code-point-aligned cut, as `truncateJsonStringBytes` already does.
3. **Recover existing sessions.** On load, detect events that are not well-formed and repair them (replace with U+FFFD) or isolate them, and tell the user what happened.
4. **Fail with a diagnosis.** When a request is rejected because of serialization, report which event is malformed instead of a raw HTTP 400.
5. **Test it.** Add regression tests that feed lone surrogates (U+D800–U+DFFF), astral characters at every truncation offset, and a replay after restart.

## 7. References

All line numbers are at tag `dsh-v0.3.0-rc.4`.

- File read tool truncation: https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.4/packages/fs/tool-fs/src/read-render.ts#L69-L71 (constant at L11, use at L86, model-facing output at L172–L183)
- Web fetch truncation: https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.4/packages/web/tool-web/src/fetch.ts#L337-L338 (input cut at L245; default cap in `src/index.ts` L38)
- Session persistence without a well-formedness check: https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.4/packages/session/session-persistence-jsonl/src/generation.ts#L619
- Request serialization: https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.4/packages/llm/llm-deepseek/src/request-extensions.ts#L42-L45
- Raw capture of program output strings: https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.4/packages/ptc-runtime/ptc-runtime-node/src/bootstrap.ts#L188 (and L229)
- Code-point-aligned truncation that already exists in the repository: https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.4/packages/ptc-runtime/ptc-runtime-node/src/output-json.ts#L158-L178
- Latest release at the time of writing: https://github.com/deepseek-ai/deepseek-harness/releases/tag/dsh-v0.3.0-rc.4

## 8. Before submitting (notes for the submitter, do not paste)

- Fill the three placeholders in 4.1, and replace the error line in 4.2 Step 3 with the exact text of your run if it differs.
- Send the report to security@deepseek.com first and put the date and outcome in the "Vendor contact" row. VulDB's policy makes approaching the vendor the submitter's task.
- Everything pasted into the form becomes public once the entry is accepted. Keep personal paths, session IDs and request IDs out of it; none are in this document.
- VulDB may split this into separate entries, one per tool, because its policy splits submissions that contain several vulnerabilities.
