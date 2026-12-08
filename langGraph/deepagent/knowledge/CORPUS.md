# corpus/ —— 可选语料与扫描器模板（不入库）

本目录存放**体积大、运行时不需要直读**的第三方语料，仅用于两类用途：

1. **重建向量库**（RAG 检索）：`data/chroma/chroma.sqlite3` 已由这些语料导入生成，运行时的 `knowledge_search` 只查向量库，不读本目录。
2. **nuclei 确定性扫描**：`nuclei-templates/` 被 `deepagent/graph_support.py` 的 `_NUCLEI_TEMPLATES` 直接引用（预扫「确定性漏洞指纹」），**保留可运行**。

已从 `reference/` 迁入：`hacktricks/`、`wstg/`、`PayloadsAllTheThings/`、`HowToHunt/`、`nuclei-templates/`（合计约 287MB，已加入 `.gitignore`）。

## 重新下载（clone 后放回本目录）

```bash
cd langGraph/deepagent/knowledge/corpus
git clone --depth 1 https://github.com/hacktricks-wiki/hacktricks.git hacktricks
git clone --depth 1 https://github.com/OWASP/wstg.git wstg
git clone --depth 1 https://github.com/swisskyrepo/PayloadsAllTheThings.git PayloadsAllTheThings
git clone --depth 1 https://github.com/0xRadi/OWASP-Web-Checklist.git   # 可选
git clone --depth 1 https://github.com/six2dez/nuclei-templates.git nuclei-templates
```

HackTricks 仓库较大（~160MB），可按需只保留 `src/pentesting-web/`。

## 重建向量库

```bash
cd langGraph
python -m deepagent.knowledge.import_to_chromadb --payloads --howtohunt --wstg --hacktricks
# 或统一入口：python -m deepagent.knowledge.import_knowledge --all
```

向量库路径由 `deepagent/knowledge/paths.py` 的 `default_chroma_path()` 决定（默认 `data/chroma`）。

## 裁剪 nuclei 模板（可选）

预扫只用 `http/` 下的确定性指纹/CVE/暴露面模板，如需缩小体积可仅保留：

```
nuclei-templates/http/technologies/
nuclei-templates/http/cves/
nuclei-templates/http/exposures/
nuclei-templates/http/misconfiguration/
```

裁剪前先跑一轮 `FLOW` 验证 `nuclei` 通道仍可用（日志关键字 `nuclei_scan` / `scanner_seed`）。
