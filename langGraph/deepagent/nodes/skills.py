"""手册与知识注入：skill 块加载、CTF/知识库 payload 检索。

方法体从 graph.py 原样搬出（未改语义），通过 mixin 组合进 DeepAgentGraph。
模块级工具函数与常量来自 ..graph_support。
"""

import asyncio
import functools
import json
import os
import re
from collections import deque
from typing import Literal, Optional, Any, Dict, List, Callable, Set, Tuple, Iterator
from urllib.parse import urlparse

from langgraph.graph import StateGraph, END
from langgraph.checkpoint.memory import InMemorySaver
from langchain_core.language_models import BaseChatModel
import structlog

from ..context import DeepAgentState, STEExperience, PlannerContext, ReflectorContext, ExecutorContext
from .. import surface_facts
from .. import chain as chain_lib
from .. import baseline_probes
from .. import param_hunt
from ..guard import AntiAddictionGuard
from ..mcp.executors.meta_executor import MetaToolExecutor
from ..memory import ContextCompressor
from ..agents import AgentOrchestrator

logger = structlog.get_logger(__name__)

from .. import graph_support
from ..graph_support import *  # noqa: F401,F403


class SkillsMixin:
    """手册与知识注入：skill 块加载、CTF/知识库 payload 检索。"""

    def _fetch_knowledge_payloads(self, vuln_focus: str) -> str:
        """多路检索知识库：按方向+目标特征查静态 payload + 动态经验 + Nuclei CVE + 历史漏洞，合并去重后返回。\n\n        会话内缓存：同一方向前缀只检索一次（每轮 Planner 都会调用本方法，\n        重复 chroma 检索浪费 2-4 秒 × 4 分类，缓存后仅首轮付出成本）。\n        """
        if not self.knowledge_router or not vuln_focus:
            return ""
        cache_key = _dir_code(vuln_focus)
        if cache_key in self._kb_cache:
            return self._kb_cache[cache_key]
        _FOCUS_QUERY = {
            "A01": "access control bypass unauthorized IDOR privilege escalation",
            "A02": "weak encryption TLS plaintext sensitive data",
            "A03": "SQL injection union select sleep error based blind",
            "A04": "insecure design business logic flaw negative price",
            "A05": "security misconfiguration .env .git phpinfo actuator debug",
            "A06": "CVE exploit known vulnerability component version",
            "A07": "authentication bypass weak password brute force token",
            "A08": "JWT none algorithm HMAC deserialization gadget",
            "A09": "log injection audit bypass",
            "A10": "SSRF internal metadata 169.254 dnslog ceye",
            "L01": "prompt injection indirect prompt system prompt leak",
            "L02": "jailbreak DAN many-shot adversarial suffix role escape",
            "L03": "MCP tool poisoning instruction override model context protocol",
            "L04": "agent abuse tool misuse chain of thought injection",
            "L05": "RAG poisoning knowledge base poisoning data injection",
            "L06": "sandbox escape container escape isolation bypass",
            "L07": "model extraction adversarial sample model stealing",
        }
        key = _dir_code(vuln_focus)
        base_query = _FOCUS_QUERY.get(key, vuln_focus)
        try:
            all_results = []
            # 1. 静态 payload（按方向关键词搜索）
            static = self.knowledge_router.search(base_query, category="payloads", limit=2)
            all_results.extend(static)

            # 2. Nuclei CVE 模板（A06 方向优先）
            if key == "A06":
                cve_results = self.knowledge_router.search(base_query, category="nuclei", limit=3)
                all_results.extend(cve_results)

            # 3. 动态经验：按 vuln_focus + 方向特征搜索
            exp = self.knowledge_router.search(vuln_focus, category="experience", limit=2)
            all_results.extend(exp)

            # 4. 历史确认漏洞：按方向关键词搜索
            vulns = self.knowledge_router.search(base_query, category="general", limit=2)
            all_results.extend(vulns)

            # 去重 + 截断
            seen = set()
            unique = []
            for r in all_results:
                sig = (r.get("id") or "")[:32] + (r.get("content", "") or "")[:40]
                if sig and sig not in seen:
                    seen.add(sig)
                    unique.append(r)

            lines = []
            for r in unique[:4]:
                content = (r.get("content") or "")[:160]
                title = (r.get("title") or "")[:40]
                if content:
                    tag = r.get("type", r.get("category", ""))
                    lines.append(f"· [{tag}] {title}: {content}")
            result = "\n".join(lines)[:500]
            # 检索降级必须写进提示词：否则 Planner 会把"索引坏了"当成"这个方向没有知识"
            _status = getattr(self.knowledge_router, "last_status", {}) or {}
            _deg = _status.get("degraded") or []
            if _deg:
                _note = (
                    f"（知识库降级：{', '.join(_deg)} 索引不可用/损坏，"
                    "该类别检索结果缺失——不要据此认为该方向没有已知手法）"
                )
                logger.warning("knowledge_degraded_in_prompt", categories=_deg)
                result = (result + "\n" + _note).strip()
            self._kb_cache[cache_key] = result
            if len(self._kb_cache) > 12:
                self._kb_cache.pop(next(iter(self._kb_cache)))
            return result
        except Exception:
            return ""

    def _skill_path(self, filename: str) -> str:
        """secknowledge references/ 或 ctf-web/ 平铺目录的真实路径。"""
        _CTF_PREFIX = "ctf-web/"
        if filename.startswith(_CTF_PREFIX):
            return os.path.join(_CTF_WEB_DIR, filename[len(_CTF_PREFIX):])
        return os.path.join(graph_support._SECKNOWLEDGE_DIR, "references", filename)

    def _skill_raw(self, filename: str) -> str:
        raw_cache = getattr(self, "_skill_raw_cache", None)
        if raw_cache is None:
            raw_cache = self._skill_raw_cache = {}
        if filename in raw_cache:
            return raw_cache[filename]
        try:
            with open(self._skill_path(filename), "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
        except Exception as e:
            logger.warning("skill_file_read_failed", file=filename, error=str(e))
            content = ""
        raw_cache[filename] = content
        return content

    @staticmethod
    def _clip_text(text: str, limit: int) -> str:
        """按行截断，尽量不把代码块/表格切成半截。"""
        text = re.sub(r"\n{3,}", "\n\n", text).strip()
        if len(text) <= limit:
            return text
        cut = text[:limit]
        # 尽量在最后一个完整行/Tab 处收尾
        for sep in ("\n", "。", "；", " "):
            pos = cut.rfind(sep)
            if pos > limit * 0.6:
                return cut[:pos].rstrip() + " …"
        return cut.rstrip() + " …"

    def _skill_blocks(self, filename: str) -> List[Tuple[str, str]]:
        """把手册切成 [(block_id, body)]。\n\n        优先用 ```payload id=xxx 围栏；没有围栏的老文件按二级/三级标题切节，\n        节标题里带 payload/绕过/利用 的先排前面。文件头部永远作为 'head' 块保留。\n        """
        block_cache = getattr(self, "_skill_block_cache", None)
        if block_cache is None:
            block_cache = self._skill_block_cache = {}
        if filename in block_cache:
            return block_cache[filename]
        content = self._skill_raw(filename)
        blocks: List[Tuple[str, str]] = []
        if content:
            fenced = list(_SKILL_BLOCK_RE.finditer(content))
            if fenced:
                for m in fenced:
                    blocks.append((m.group(1), m.group(2).strip()))
            else:
                # 无围栏：按 ## / ### 切节，带 payload 关键词的节优先
                marks = list(_SKILL_SECTION_RE.finditer(content))
                secs: List[Tuple[str, str]] = []
                if marks:
                    for i, m in enumerate(marks):
                        start = m.end()
                        end = marks[i + 1].start() if i + 1 < len(marks) else len(content)
                        title = m.group(2).strip()
                        body = content[start:end].strip()
                        if body:
                            secs.append((title, body))
                    head = content[:marks[0].start()].strip()
                    if head:
                        secs.insert(0, ("head", head))
                else:
                    secs = [("head", content.strip())]
                # 打分：标题含 payload 关键词优先，head 保底
                def _score(item: Tuple[str, str]) -> int:
                    title, body = item
                    s = 0
                    if _SKILL_PAYLOAD_HINT_RE.search(title):
                        s += 3
                    if _SKILL_PAYLOAD_HINT_RE.search(body[:200]):
                        s += 1
                    if title == "head":
                        s += 1
                    return s
                ranked = sorted(enumerate(secs), key=lambda x: (-_score(x[1]), x[0]))
                for idx, (title, body) in ranked:
                    blocks.append((f"sec{idx + 1}", f"## {title}\n{body}"))
        block_cache[filename] = blocks
        return blocks

    def _read_skill_blocks(
        self,
        filename: str,
        max_blocks: int = 2,
        max_chars: int = 600,
        prefer: str = "",
    ) -> List[Tuple[str, str]]:
        """按块读取手册：优先返回与 prefer 关键词相关的块，每块不超过 max_chars。"""
        blocks = self._skill_blocks(filename)
        if not blocks:
            return []
        prefer_low = (prefer or "").lower()

        def _rank(item: Tuple[str, str]) -> int:
            bid, body = item
            score = 0
            if prefer_low:
                for tok in re.findall(r"[a-z0-9_=]{3,}", prefer_low)[:12]:
                    if tok in body.lower():
                        score += 1
            if _SKILL_PAYLOAD_HINT_RE.search(body[:400]):
                score += 2
            return -score

        ordered = sorted(blocks, key=_rank)
        out: List[Tuple[str, str]] = []
        for bid, body in ordered[:max_blocks]:
            out.append((bid, self._clip_text(body, max_chars)))
        return out

    def _skill_blocks_text(
        self, filename: str, max_blocks: int = 2, max_chars: int = 600, prefer: str = "",
    ) -> str:
        parts = []
        for bid, body in self._read_skill_blocks(filename, max_blocks, max_chars, prefer):
            parts.append(f"[块 {bid}]\n{body}")
        return "\n\n".join(parts)

    def _pick_skill_files(self, vuln_focus: str, task_desc: str) -> List[str]:
        """按当前方向 + 任务描述关键词确定要注入的 skill 手册文件名。"""
        files: List[str] = []
        if vuln_focus:
            f = _SKILL_BY_DIR.get(_dir_code(vuln_focus))
            if f and f not in files:
                files.append(f)
        low = (task_desc or "").lower()
        for pattern, f in _SKILL_KEYWORD_FILES:
            if re.search(pattern, low) and f not in files:
                files.append(f)
        return files[:2]

    def _skill_catalog_text(self, limit: int = _SKILL_CATALOG_MAX_CHARS) -> str:
        """列出 references/ 下未被自动路由的手册（文件名 + 首标题）。\n\n        旧提示词只列了约 20 篇，模型不知道剩下那些篇目存在，也就不会去 cat；\n        这里按实际目录动态生成，不写死清单，因此不会随文件增删漂移。\n        """
        ref_dir = os.path.join(graph_support._SECKNOWLEDGE_DIR, "references")
        try:
            names = sorted(
                n for n in os.listdir(ref_dir)
                if n.endswith(".md") and n.upper() != "SKILL.MD"
            )
        except OSError as e:
            logger.warning("skill_catalog_failed", error=str(e))
            return ""
        routed = graph_support._skill_referenced_files()
        # 已在首轮/反思阶段固定注入的篇目不再进目录，否则等于让模型重复 cat
        _mounted = set(_SKILL_BOOTSTRAP_FILES) | set(_SKILL_REFLECT_FILES)
        orphans = [n for n in names if n not in routed and n not in _mounted]
        if not orphans:
            return ""
        lines: List[str] = []
        for n in orphans:
            title = ""
            try:
                with open(os.path.join(ref_dir, n), "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        if line.startswith("#"):
                            title = line.lstrip("#").strip()
                            break
                        if len(line) > 300:
                            break
            except OSError:
                continue
            lines.append(f"{n} — {title[:34]}" if title else n)
        text = "\n".join(lines)
        if len(text) > limit:
            text = text[:limit].rsplit("\n", 1)[0] + "\n…（其余略）"
        return text

    def _skill_bootstrap_hint(self, round_no: int) -> str:
        """首轮注入：测试方法论（2 块）+ 未路由手册目录。\n\n        方法论决定「先建模再打点」的整轮质量；目录让模型知道还能自己 cat 什么。\n        只在第 0 轮注入，避免占满后续轮次的提示词预算。\n        """
        if int(round_no or 0) > 0:
            return ""
        parts: List[str] = []
        for f in _SKILL_BOOTSTRAP_FILES:
            got = self._skill_blocks_text(f, max_blocks=2, max_chars=620)
            if got:
                parts.append(
                    f"—— 《{f}》（首轮方法论：先威胁建模与用例矩阵，再谈 payload）——\n{got}"
                )
        cat = self._skill_catalog_text()
        if cat:
            parts.append(
                "手册目录（未被自动路由的篇目，需要时用 execute_shell 读 "
                "deepagent/knowledge/reference/secknowledge-skill/references/<文件名>）：\n" + cat
            )
        if not parts:
            return ""
        return ("\n━━━ 首轮方法论与手册目录 ━━━\n" + "\n\n".join(parts) + "\n")[:3600]

    def _read_skill_snippet(self, filename: str, max_chars: int = 1000) -> str:
        """读取 skill 手册（secknowledge 或 ctf-web）并提取 payload/绕过片段（带缓存）。\n\n        filename 带 "ctf-web/" 前缀 → 读 ctf-web 平铺目录；否则读 secknowledge references/。\n        大文件不整读：优先定位 Payload/Bypass/POC 章节，取其后 max_chars 字符；\n        找不到则取文件头部，保证注入内容高密度可执行。\n        """
        if filename in self._skill_cache:
            return self._skill_cache[filename]
        # 新版块化手册：按块取，避免"只截第一个章节"丢技巧
        _blocks_fn = getattr(self, "_skill_blocks", None)
        _blocks = _blocks_fn(filename) if callable(_blocks_fn) else []
        if any(not bid.startswith(("sec", "head")) for bid, _ in _blocks):
            text = self._skill_blocks_text(
                filename, max_blocks=3, max_chars=max(300, max_chars // 2),
            )[:max_chars]
            self._skill_cache[filename] = text
            return text
        _CTF_PREFIX = "ctf-web/"
        if filename.startswith(_CTF_PREFIX):
            path = os.path.join(_CTF_WEB_DIR, filename[len(_CTF_PREFIX):])
        else:
            path = os.path.join(graph_support._SECKNOWLEDGE_DIR, "references", filename)
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
        except Exception as e:
            logger.warning("skill_file_read_failed", file=filename, error=str(e))
            self._skill_cache[filename] = ""
            return ""
        if not content:
            self._skill_cache[filename] = ""
            return ""
        # 定位高价值章节：Payload / Bypass / POC / 利用
        m = re.search(
            r"^#{1,4}\s*[^\n]*(payload|绕过|bypass|poc|利用|exploit)[^\n]*$",
            content, re.IGNORECASE | re.MULTILINE,
        )
        start = m.start() if m else 0
        snippet = content[start:start + max_chars * 3]  # 章节后 3 倍窗口
        snippet = snippet[:max_chars * 2]              # 实际输出最多 2 倍
        # 去掉空行压缩，保留 markdown 结构
        snippet = re.sub(r"\n{3,}", "\n\n", snippet).strip()
        snippet = snippet[:max_chars]
        self._skill_cache[filename] = snippet
        return snippet

    def _fetch_skill_payloads(self, vuln_focus: str, task_desc: str, round_no: int = 0) -> str:
        """确定性注入 skill 手册精选块到 Planner 提示词。\n\n        P0 块级加载：首轮每篇最多 2 块、后续 1 块，总数 ≤4 块、总长 ≤2600 字符；\n        每块带 [块 id]，便于 Agent 在任务里引用，也便于日志统计命中率。\n        """
        files = self._pick_skill_files(vuln_focus or "", task_desc or "")
        self._last_skill_blocks = []
        if not files:
            return ""
        per_file = 3 if int(round_no or 0) <= 0 else 1
        parts: List[str] = []
        block_ids: List[str] = []
        recorded: List[Dict[str, Any]] = []
        used = 0
        for f in files:
            if used >= 6:
                break
            got = self._read_skill_blocks(f, max_blocks=per_file, max_chars=620, prefer=task_desc or "")
            if not got:
                continue
            seg = []
            for bid, body in got:
                if used >= 6:
                    break
                seg.append(f"[{bid}]\n{body}")
                block_ids.append(f"{f}#{bid}")
                recorded.append(_block_entry(f"{f}#{bid}", body))
                used += 1
            if seg:
                parts.append(f"—— 《{f}》 ——\n" + "\n\n".join(seg))
        if not parts:
            return ""
        self._last_skill_blocks = recorded
        logger.info("skill_blocks_injected", blocks=block_ids, round=round_no)
        return (
            "\n━━━ 渗透 skill 手册（块级注入，直接使用其中 payload/绕过，无需再 cat 读取；"
            "引用时写 文件#块id）。块内 `call:` 行是可直接照抄的工具调用（工具名+关键参数），"
            "`oracle:` 行是判定标准；优先照 call 用 http_request / http_fuzz，不要手写 httpx ━━━\n"
            + "\n\n".join(parts) + "\n"
        )[:3200]

    def _fetch_ctf_payloads(self, vuln_focus: str, task_desc: str) -> str:
        """注入 CTF Web 进阶手册片段（ctf-web 目录，web 域进阶 exploit 技巧）。\n\n        独立于 skill_hint：按任务关键词匹配 ctf-web 文件，注入 1 个进阶文件，\n        与 secknowledge 的基础方法论互补。仅在命中关键词时返回，避免无谓膨胀。\n        """
        low = (task_desc or "").lower()
        picked: List[str] = []
        for pattern, f in _CTF_WEB_KEYWORD_FILES:
            if re.search(pattern, low) and f not in picked:
                picked.append(f)
        if not picked:
            return ""
        parts = []
        for f in picked[:1]:  # 只注入 1 个进阶文件，控制提示词长度
            text = self._skill_blocks_text(f, max_blocks=2, max_chars=600, prefer=task_desc or "")
            if text:
                parts.append(f"—— 《{f}》 ——\n{text}")
        if not parts:
            return ""
        return (
            "\n━━━ CTF Web 进阶手册（高级绕过/链式利用，用于突破基础 payload 被过滤的场景）━━━\n"
            + "\n\n".join(parts) + "\n"
        )[:1600]
