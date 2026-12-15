# 01 · MatrixSSL → MITRE（CNA-LR）发送说明

**状态：未发送。** 本环境没有能登录后提交的通道，所以这份只做到“只差发送”。

本目录只有一条：伪造证书的 signatureValue 与受信 CA 证书的逐字节相同，就跳过验签、被判为受信。MatrixSSL 另有一条“空信任库 + TLS 1.3”，根因和触发条件都不同，单独放在 `../06-matrixssl-empty-trust-store/`，和这份互不依赖。

## 发什么

- **表单里的 Vulnerability Description 用 `description.txt`**：127 词，一段话把触发方式、根本原因、安全影响说完，不带函数名和行号。
- **技术细节不进表单，进仓库**：`repo/` 是要推到公开仓库的内容，`repo/README.md` 是完整分析（触发路径、代码位置、实测输出、复现方法），`repo/poc/` 是复现包。仓库目录的地址填 References URL。
- `gist.txt`：项目惯用格式，[DESCRIPTION] 与表单里的一致。
- `cna.json`：可导入 Vulnogram 的字段。
- 其余五条（IPv6 SAN、全局 CRL 缓存毒化、`psCRL_RemoveAll` 空指针、ECC 分支不看声明算法、RSA 验签改写签名字节）在 `annex.md`，只作附带说明，不申请。
- `matrixssl-signaturevalue-copy-poc.tar.gz`、`matrixssl-evidence.tar.gz`：表单能带附件时再用；后者是附件条目的内部证据，里面有 `/tmp` 路径。

## 渠道与步骤

1. 打开 <https://cveform.mitre.org/>，进 CVE ID 申请表，用 Google 或 GitLab.com 账号登录。
2. 点 “Reserve One CAN”，打开分配到的 CAN 链接。
3. 逐字段填（见下表），需要时把 `cna.json` 的内容贴进 JSON 编辑区（Vulnogram 界面的 JSON 页签，对应 cna 容器）。
4. “Submit Request”。

表单最少要有的六项：Problem types、Vendor or project、Product name、Version、Vulnerability Description、References URL。CVSS 可省（省略就点 Metrics 区右上角的红叉）。

## 表单字段

| 字段 | 填什么 |
|---|---|
| Title | `MatrixSSL: authentication bypass via signatureValue copy in certificate validation` |
| Problem type | CWE-347 Improper Verification of Cryptographic Signature |
| Vendor or project | Rambus（MatrixSSL 的所有者） |
| Product name | MatrixSSL |
| Version | 4.7.0-open（描述里带 “also 4.6.0-open”） |
| Vulnerability Description | `description.txt` 全文，一段，不要再加细节 |
| References URL | 仓库目录的地址，见下面“仓库目录怎么放” |
| CVSS | 3.1 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`（9.1，Critical），自评，可删 |
| 是否已报给厂商 | 没有。开源版 2023-07 终止、仓库被删，没有安全联系点；商业版 Rambus TLS Toolkit 是否同源未知 |

EOL 规则要求有发现方式和存在性证明：`repo/README.md` 里的 Proof 和 Discovery 两节就是，随 References URL 一并可见。

## 仓库目录怎么放

把 `repo/` 里的内容推成公开仓库里的一个目录：

    CVE-YYYY-NNNN/
      README.md     技术细节
      poc/          gen.py、证书、poc.c、repro.sh、transcript.txt

MatrixSSL 已终结、没有修复可等，公开仓库不会破坏任何 embargo。

## 要你自己改的

1. **URL 占位**：`gist.txt` 和 `cna.json` 里的 `https://github.com/lkloliver/poc/tree/main/CVE-YYYY-NNNN` 按项目惯例写的。编号下来后建目录、把 `repo/` 推上去、改成真号。
2. **厂商字段**：我写的是 vendor “Rambus”、product “MatrixSSL”。历史上两条 MatrixSSL 的 CVE 写法不一致（CVE-2022-46505 写 “MatrixSSL 4.5.1-open and earlier”，CVE-2023-24609 写 “Matrix SSL 4.x through 4.6.0 and Rambus TLS Toolkit”），可以照后者在描述里带上商业版。
3. **受影响版本**：只实测了 4.6.0-open 与 4.7.0-open，JSON 里就写这两个，`defaultStatus: unknown`。要写 “4.7.0-open and earlier” 得在 README 里加一句“earlier releases not tested”。
4. **AI 辅助**：`repo/README.md` 的 Discovery 一节如实写了“LLM 辅助的代码审查加差分测试”。它在仓库里，不在表单的 description 里。要删要留由你定，但删了也别改成“纯人工”。

## 发出后

- 记下 CAN 号，等 MITRE 的邮件；对方可能会去问 Rambus。现实产出是一条 CVE 记录，不会有修复。
- 拿到 CVE 号后回填 URL，并把结果写回 `out/REVERIFY_LATEST.md` §8 与 `KNOWN.md`。
