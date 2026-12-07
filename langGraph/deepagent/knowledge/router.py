from __future__ import annotations

import json
import os
import re
import uuid
from datetime import datetime
from typing import Optional, List, Dict, Any

import chromadb
import logging
import structlog
from chromadb.config import Settings
from chromadb.utils import embedding_functions

# posthog 版本与 chromadb 不兼容时会产生噪音日志，直接静默
logging.getLogger("chromadb.telemetry.product.posthog").setLevel(logging.CRITICAL)

from .viking import VikingKnowledgeBackend, VikingKnowledgeResult

logger = structlog.get_logger(__name__)

# ChromaDB 动态集合
_DYNAMIC_COLLECTIONS = ("experience", "general", "task_memory")

# 检索最低相似度：低于此值的命中视为噪声（实测 hacktricks 全库 similarity≈0.00）。
# 这是"降级可见"的一部分——宁可返回空并标注，也不要把随机结果当知识喂给 Planner。
_KB_MIN_SIMILARITY = float(os.environ.get("KB_MIN_SIMILARITY", "0.15"))

# ChromaDB 1.5 的 hnsw 默认 sync_threshold=1000：集合一旦写到 1000 条以上就会触发
# 一次 spann/backfill 落盘，而当前 hnswlib 组合下这段落盘在**新进程**里重新打开会报
# "Error loading hnsw index"（count/query 全失败，表现为知识库降级）。
# 实测：1200 条集合必现，237 条正常；把阈值抬到远高于单集合规模即可规避。
_CHROMA_COLLECTION_METADATA = {"hnsw:batch_size": 1000, "hnsw:sync_threshold": 100000}

# ── 中文查询改写 ─────────────────────────────────────────────────────
# 默认 embedding 是英文模型（all-MiniLM 系），中文 query 的相似度长期 <0.05，
# 表现为 knowledge_search 恒空。这里做确定性改写：把中文术语映射成英文安全
# 关键词，再与原 query 一起检索、按相似度合并——宁可多召回几条候选，也不要
# 让 Agent 把"检索不到"误判成"世界上没有这个手法"。
_CJK_RE = re.compile(r"[\u4e00-\u9fff]")

_REWRITE_RULES = (
    (r"sql\s*注入|注入点|布尔注入|时间注入|报错注入|盲注", "sql injection"),
    (r"命令执行|命令注入|代码执行|远程代码执行", "command injection remote code execution"),
    (r"文件上传|上传漏洞|任意上传", "unrestricted file upload"),
    (r"文件包含|路径穿越|目录穿越|任意文件读取|任意文件下载|目录遍历", "path traversal local file inclusion"),
    (r"反序列化|序列化漏洞", "deserialization"),
    (r"越权|未授权访问|水平越权|垂直越权|权限绕过", "broken access control idor unauthorized"),
    (r"验证码|登录绕过|认证绕过|身份认证|会话固定|单点登录|统一登录", "authentication bypass captcha login"),
    (r"弱口令|默认口令|默认密码|暴力破解|密码爆破|口令爆破", "weak password default credentials brute force"),
    (r"业务逻辑|逻辑漏洞|支付|订单|金额篡改|并发漏洞|竞态", "business logic flaw payment race condition"),
    (r"信息泄露|敏感信息|备份文件|源码泄露|配置文件泄露", "information disclosure backup file source code"),
    (r"跨站脚本|存储型|反射型", "cross site scripting xss"),
    (r"跨站请求伪造", "cross site request forgery csrf"),
    (r"服务端请求伪造|内网探测|内网访问", "server side request forgery ssrf internal network"),
    (r"外部实体|xml实体", "xxe xml external entity"),
    (r"模板注入|表达式注入", "ssti template injection"),
    (r"权限提升|提权", "privilege escalation"),
    (r"加密|密码学|填充|密钥泄露", "cryptography padding oracle key"),
    (r"富文本|编辑器|上传组件", "rich text editor upload component"),
    (r"内容管理系统|建站系统|门户系统", "cms content management system exploit"),
    (r"已知漏洞|版本漏洞|组件漏洞|中间件漏洞", "known vulnerable component cve"),
    (r"端口|服务识别|指纹识别", "service fingerprint port scan"),
    (r"目录扫描|路径枚举|隐藏路由|路由规则", "route enumeration hidden path directory"),
    (r"waf|防护绕过", "waf bypass"),
)

_REWRITE_PATTERNS = tuple(
    (re.compile(pat, re.IGNORECASE), eng)
    for pat, eng in sorted(_REWRITE_RULES, key=lambda x: len(x[0]), reverse=True)
)


def _rewrite_parts(query: str) -> tuple:
    """拆出 (英文短语列表, 保留的英文/URL 残留)；无中文时返回 ([], "")。"""
    text = str(query or "")
    if not text or not _CJK_RE.search(text):
        return [], ""

    phrases: List[str] = []

    def _record(english: str):
        if english not in phrases:
            phrases.append(english)
        return " "

    for pattern, english in _REWRITE_PATTERNS:
        text = pattern.sub(lambda _m, eng=english: _record(eng), text)

    leftovers = _CJK_RE.sub(" ", text)
    leftovers = re.sub(r"\s+", " ", leftovers).strip()
    return phrases, leftovers


def rewrite_query(query: str) -> str:
    """把含中文的检索词改写成英文安全关键词；无中文或无可映射项时原样返回。

    同一英文短语只保留一次（"SQL注入 报错注入" 不应变成
    "sql injection sql injection"）；短语最多保留 3 个，避免多个术语拼成
    超长 query 把 embedding 稀释掉（实测 8 词以上几乎不再命中）。
    """
    phrases, leftovers = _rewrite_parts(query)
    if not phrases and not leftovers:
        return str(query or "").strip()
    parts = list(phrases[:3])
    if leftovers:
        parts.append(leftovers)
    return " ".join(parts).strip() or str(query or "").strip()


def expand_queries(query: str) -> List[str]:
    """返回检索用的 query 列表。

    中文 query 先按术语拆成多条英文短 query（短 query 的相似度明显更高），
    再补一条拼合 query 与原始 query 兜底；英文 query 原样单条返回。
    """
    original = str(query or "").strip()
    if not original:
        return [original]
    phrases, leftovers = _rewrite_parts(original)
    if not phrases and not leftovers:
        return [original]

    out: List[str] = []
    for p in phrases[:2]:
        if p and p not in out:
            out.append(p)
    full = " ".join(list(phrases[:3]) + ([leftovers] if leftovers else [])).strip()
    if full and full not in out:
        out.append(full)
    if original not in out:
        out.append(original)
    return out or [original]



# 静态知识类别 → OpenViking URI map（保持一致）
_STATIC_CATEGORY_URI = {    "PayloadsAllTheThings": "viking://resources/PayloadsAllTheThings/",
    "HowToHunt": "viking://resources/HowToHunt/",
    "wstg": "viking://resources/wstg/",
    "hacktricks": "viking://resources/hacktricks/",
    "nuclei": "viking://resources/nuclei/",
}

# 静态类别 → ChromaDB 集合名（OpenViking 不可用时的降级映射）
_STATIC_TO_CHROMA = {
    "PayloadsAllTheThings": "payloads",
    "HowToHunt": "howtohunt",
    "wstg": "wstg",
    "hacktricks": "hacktricks",
    "nuclei": "nuclei",
}

# 用户友好别名 → 标准 key
_CATEGORY_ALIASES = {
    "payloads":   "PayloadsAllTheThings",
    "howtohunt":  "HowToHunt",
    "payload":    "PayloadsAllTheThings",
    "hunt":       "HowToHunt",
    "wstg":       "wstg",
    "owasp":      "wstg",
    "testing":    "wstg",
    "hacktricks": "hacktricks",
    "hack":       "hacktricks",
    "nuclei":     "nuclei",
    "cve":        "nuclei",
    "templates":  "nuclei",
}


def _build_embedding_fn(model: str):
    """构建嵌入函数，按优先级自动选择：local → sentence-transformers → OpenAI。"""
    if not model or model == "default":
        # ChromaDB 内置的 ONNX 模型，无需 API key
        return embedding_functions.DefaultEmbeddingFunction()
    if model.startswith("text-embedding"):
        return embedding_functions.OpenAIEmbeddingFunction(model_name=model)
    # 尝试 sentence-transformers
    try:
        return embedding_functions.SentenceTransformerEmbeddingFunction(model_name=model)
    except Exception:
        logger.warning("sentence_transformer_unavailable", model=model, fallback="default")
        return embedding_functions.DefaultEmbeddingFunction()


def _onnx_embedding_available() -> bool:
    """默认 embedding（all-MiniLM ONNX）是否真的能用。

    2026-11-27 实测：环境里 onnxruntime 1.18.0 是 numpy1.x 编译的，numpy 2.5.4
    下 import 直接崩 → chroma 抛 "The onnxruntime python package is not installed"，
    知识库全类别降级、STE 每轮白提取。沙箱内 PyPI 不可达装不了新 onnxruntime，
    所以这里探测一次，不可用就走关键词检索 + JSONL 落盘的降级路径。
    """
    try:
        import onnxruntime  # noqa: F401
    except Exception:
        return False
    return True


def _embeddings_usable(model: str) -> bool:
    """非 default 模型由用户显式配置，按可用处理；default 走 onnx 探测。"""
    if not model or model == "default":
        return _onnx_embedding_available()
    return True


_WORD_RE = re.compile(r"[a-zA-Z0-9_\-\.]{2,}")
_CJK_RE_2 = re.compile(r"[\u4e00-\u9fff]{2,}")


def _keyword_tokens(query: str) -> List[str]:
    """把 query 切成检索词：英文/数字词 + 中文二元组（无 embedding 时用）。"""
    q = str(query or "").lower()
    tokens = [w for w in _WORD_RE.findall(q) if w not in _KEYWORD_STOPWORDS]
    for chunk in _CJK_RE_2.findall(q):
        tokens.extend(chunk[i:i + 2] for i in range(len(chunk) - 1))
    seen: List[str] = []
    for t in tokens:
        if t not in seen:
            seen.append(t)
    return seen[:8]


_KEYWORD_STOPWORDS = {
    "the", "and", "for", "with", "this", "that", "from", "into", "using",
    "target", "test", "http", "https", "www", "com", "php", "html",
}


class KnowledgeRouter:
    """双后端知识路由器 - OpenViking（静态）+ ChromaDB（动态）"""

    def __init__(
            self,
            viking_backend: Optional[VikingKnowledgeBackend] = None,
            chroma_path: Optional[str] = None,
            embedding_model: str = "default",
    ):
        self.viking = viking_backend
        self.chroma_client: Optional[chromadb.Client] = None
        self.chroma_collections: Dict[str, Any] = {}
        # 最近一次检索的健康状态：degraded=索引不可用的类别，empty=查了但没命中
        self.last_status: Dict[str, List[str]] = {"degraded": [], "empty": []}
        # 中文查询改写后的英文 query（未改写时为空），供上层展示与排查
        self.last_query_rewrite = ""

        embedding_fn = _build_embedding_fn(embedding_model)
        # embedding 不可用（缺 onnxruntime 等）时退化为关键词检索 + JSONL 落盘，
        # 至少让静态手册与历史经验能被读到，而不是整类降级。
        self._keyword_only = not _embeddings_usable(embedding_model)
        self._fallback_file = os.path.join(chroma_path or "./data/chroma",
                                           "_keyword_fallback.jsonl")
        self._fallback_rows: List[Dict[str, Any]] = self._load_fallback_rows()
        if self._keyword_only:
            logger.warning("knowledge_embedding_unavailable",
                           mode="keyword_fallback", file=self._fallback_file)

        # 初始化 ChromaDB（关闭匿名遥测，避免 posthog 版本不兼容的噪音日志）
        _settings = Settings(anonymized_telemetry=False)
        if chroma_path:
            self.chroma_client = chromadb.PersistentClient(path=chroma_path, settings=_settings)
        else:
            self.chroma_client = chromadb.EphemeralClient(settings=_settings)

        self._init_chroma_collections(embedding_fn)

        logger.info(
            "knowledge_router_initialized",
            viking_available=self.viking.is_available if self.viking else False,
            chroma_collections=list(self.chroma_collections.keys()),
        )

    # ------------------------------------------------------------------
    # 初始化
    # ------------------------------------------------------------------

    def _init_chroma_collections(self, embedding_fn) -> None:
        for name in _DYNAMIC_COLLECTIONS:
            try:
                self.chroma_collections[name] = self.chroma_client.get_or_create_collection(
                    name=name,
                    embedding_function=embedding_fn,
                    metadata=dict(_CHROMA_COLLECTION_METADATA),
                )
            except Exception as e:
                logger.warning("chroma_collection_init_failed", name=name, error=str(e))
        # 静态知识 ChromaDB 集合（OpenViking 不可用时的降级方案）
        for name in _STATIC_TO_CHROMA.values():
            if name not in self.chroma_collections:
                try:
                    self.chroma_collections[name] = self.chroma_client.get_or_create_collection(
                        name=name,
                        embedding_function=embedding_fn,
                        metadata=dict(_CHROMA_COLLECTION_METADATA),
                    )
                except Exception as e:
                    logger.warning("chroma_collection_init_failed", name=name, error=str(e))

    # ------------------------------------------------------------------
    # 搜索
    # ------------------------------------------------------------------

    def search(
            self,
            query: str,
            category: Optional[str] = None,
            limit: int = 5,
            min_similarity: Optional[float] = None,
    ) -> List[Dict[str, Any]]:
        """按类别路由搜索，支持别名。

        category 可选值:
          静态: PayloadsAllTheThings | payloads | HowToHunt | howtohunt
          动态: experience | general | task_memory
          空值: 同时搜索静态 + 动态，按相似度合并
        """
        # 别名统一
        normalized = _CATEGORY_ALIASES.get(category, category) if category else None
        self.last_status = {"degraded": [], "empty": []}
        threshold = _KB_MIN_SIMILARITY if min_similarity is None else float(min_similarity)

        # 中文 query 先改写成英文再检索（英文 embedding 对中文相似度≈0），
        # 改写结果与原 query 合并去重，避免改写丢词导致漏召回。
        queries = expand_queries(query)
        self.last_query_rewrite = queries[0] if len(queries) > 1 else ""

        merged: Dict[str, Dict[str, Any]] = {}
        for q in queries:
            for item in self._dispatch_search(q, normalized, limit, threshold):
                key = f"{item.get('category', '')}|{item.get('id') or item.get('title', '')}"
                prev = merged.get(key)
                sim = float((item.get("metadata") or {}).get("similarity") or 0.0)
                prev_sim = float(((prev or {}).get("metadata") or {}).get("similarity") or 0.0)
                if prev is None or sim > prev_sim:
                    merged[key] = item
        out = list(merged.values())
        out.sort(key=lambda x: float((x.get("metadata") or {}).get("similarity") or 0.0), reverse=True)
        return out[:limit]

    def _dispatch_search(
            self,
            query: str,
            normalized: Optional[str],
            limit: int,
            threshold: Optional[float],
    ) -> List[Dict[str, Any]]:
        """按类别路由到对应后端（单条 query）。"""
        # 静态知识 → OpenViking
        if normalized in _STATIC_CATEGORY_URI:
            return self._search_static(query, normalized, limit, threshold)

        # 动态知识 → ChromaDB
        if normalized in _DYNAMIC_COLLECTIONS:
            return self._search_chroma(query, normalized, limit, threshold)

        # 无类别 → 合并搜索
        return self._search_combined(query, limit, threshold)

    def _search_static(self, query: str, category: str, limit: int,
                       threshold: Optional[float] = None) -> List[Dict[str, Any]]:
        if self.viking and self.viking.is_available:
            results = self.viking.search(query, limit, category)
            return [r.to_dict() for r in results]
        # Viking 不可用时降级到对应的 ChromaDB 集合
        chroma_coll = _STATIC_TO_CHROMA.get(category, "general")
        logger.debug("viking_unavailable_fallback_chroma", category=category, collection=chroma_coll)
        return self._search_chroma(query, chroma_coll, limit, threshold)

    def _search_combined(self, query: str, limit: int,
                         threshold: Optional[float] = None) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []

        # 动态集合各取 limit//3
        per_dynamic = max(1, limit // 3)
        for name in _DYNAMIC_COLLECTIONS:
            results.extend(self._search_chroma(query, name, per_dynamic, threshold))

        # 静态集合取一半：按优先级 wstg > hacktricks > nuclei > payloads > howtohunt
        static_categories = ["wstg", "hacktricks", "nuclei", "PayloadsAllTheThings", "HowToHunt"]
        per_static = max(1, limit // len(static_categories))
        if self.viking and self.viking.is_available:
            for cat in static_categories:
                static = self.viking.search(query, per_static, cat)
                results.extend(r.to_dict() for r in static)
        else:
            # Viking 不可用时从对应的 ChromaDB 集合搜索
            for cat in static_categories:
                chroma_coll = _STATIC_TO_CHROMA.get(cat, "general")
                results.extend(self._search_chroma(query, chroma_coll, per_static, threshold))

        results.sort(key=lambda x: x.get("metadata", {}).get("similarity", 0.0), reverse=True)
        return results[:limit]

    def _search_chroma(self, query: str, category: str, limit: int,
                       threshold: Optional[float] = None) -> List[Dict[str, Any]]:
        threshold = _KB_MIN_SIMILARITY if threshold is None else float(threshold)
        collection = self.chroma_collections.get(category)
        if not collection:
            self._mark_degraded(category, "collection_missing")
            return []
        if getattr(self, "_keyword_only", False):
            return self._search_chroma_keyword(query, category, limit, threshold)
        try:
            total = collection.count()
        except Exception as e:
            self._mark_degraded(category, f"count_failed: {e}")
            return []
        if total == 0:
            self._mark_empty(category, "empty_collection")
            return []
        try:
            n = max(1, limit)
            raw = collection.query(query_texts=[query], n_results=n)

            ids       = (raw.get("ids")       or [[]])[0]
            metadatas = (raw.get("metadatas") or [[]])[0]
            documents = (raw.get("documents") or [[]])[0]
            distances = (raw.get("distances") or [[]])[0]

            results = []
            dropped = 0
            for i, doc_id in enumerate(ids):
                meta     = metadatas[i] if i < len(metadatas) else {}
                content  = documents[i] if i < len(documents) else ""
                distance = distances[i] if i < len(distances) else 1.0
                # ChromaDB L2 distance → 近似相似度
                similarity = round(max(0.0, 1.0 - distance), 4)
                if similarity < threshold:
                    dropped += 1
                    continue

                results.append({
                    "id":       doc_id,
                    "title":    meta.get("title", "Unknown"),
                    "content":  content,
                    "category": category,
                    "type":     "dynamic",
                    "metadata": {
                        "similarity": similarity,
                        "source":     meta.get("source", "chromadb"),
                        "tags":       meta.get("tags", ""),
                        "timestamp":  meta.get("timestamp", ""),
                    },
                })
            if not results and dropped:
                self._mark_empty(category, f"below_min_similarity({threshold})")
            elif not results:
                self._mark_empty(category, "no_hit")
            return results
        except Exception as e:
            logger.error("chroma_search_failed", category=category, error=str(e))
            self._mark_degraded(category, str(e)[:120])
            # embedding 侧失败（如 onnxruntime 缺失）时仍尽量给点东西：
            # 用关键词检索兜底，别让整类知识变成"不可用"。
            try:
                return self._search_chroma_keyword(query, category, limit, threshold)
            except Exception as e2:
                logger.warning("keyword_fallback_failed", category=category, error=str(e2))
                return []

    # ------------------------------------------------------------------
    # 关键词降级（无 embedding 时）
    # ------------------------------------------------------------------

    def _load_fallback_rows(self) -> List[Dict[str, Any]]:
        """读取 JSONL 降级知识库（无 embedding 时写入的经验/通用知识）。"""
        rows: List[Dict[str, Any]] = []
        path = getattr(self, "_fallback_file", "")
        if not path or not os.path.exists(path):
            return rows
        try:
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rows.append(json.loads(line))
                    except Exception:
                        continue
        except Exception as e:
            logger.warning("keyword_fallback_load_failed", error=str(e))
        return rows

    def _append_fallback_row(self, row: Dict[str, Any]) -> None:
        path = getattr(self, "_fallback_file", "")
        if not path:
            return
        try:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            with open(path, "a", encoding="utf-8") as f:
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
            getattr(self, "_fallback_rows", []).append(row)
        except Exception as e:
            logger.warning("keyword_fallback_write_failed", error=str(e))

    def _search_chroma_keyword(self, query: str, category: str, limit: int,
                               threshold: Optional[float] = None) -> List[Dict[str, Any]]:
        """无 embedding 时的检索：ChromaDB 文档子串匹配 + JSONL 行，按词覆盖率排序。"""
        tokens = _keyword_tokens(query)
        if not tokens:
            return []
        hits: Dict[str, Dict[str, Any]] = {}

        def _put(doc_id: str, doc: str, meta: Dict[str, Any], source: str,
                 tags: str = "", ts: str = "") -> None:
            if not doc_id or doc_id in hits:
                return
            hits[doc_id] = {
                "id": doc_id,
                "title": meta.get("title", "Unknown") if meta else "Unknown",
                "content": doc or "",
                "category": category,
                "type": "dynamic",
                "metadata": {
                    "similarity": 0.0,
                    "source": source,
                    "tags": tags,
                    "timestamp": ts,
                },
            }

        # 短语优先：多词查询先用整串做子串匹配，召回高精度候选；再逐词扩召回
        # （同义词、语序不同也能命中），最后按覆盖率 + 短语命中排序。
        phrase = " ".join(_WORD_RE.findall(str(query or "").lower())).strip()
        need = 1 if len(tokens) <= 1 else 2
        collection = self.chroma_collections.get(category)
        if collection is not None:
            if len(phrase.split()) >= 2:
                try:
                    raw = collection.get(where_document={"$contains": phrase}, limit=30)
                    for i, did in enumerate(raw.get("ids") or []):
                        docs = raw.get("documents") or []
                        metas = raw.get("metadatas") or []
                        meta = metas[i] if i < len(metas) else {}
                        _put(did, docs[i] if i < len(docs) else "", meta,
                             meta.get("source", "chromadb"), meta.get("tags", ""),
                             meta.get("timestamp", ""))
                except Exception:
                    pass
            for token in tokens[:5]:
                try:
                    raw = collection.get(where_document={"$contains": token}, limit=120)
                except Exception:
                    continue
                ids = raw.get("ids") or []
                docs = raw.get("documents") or []
                metas = raw.get("metadatas") or []
                for i, did in enumerate(ids):
                    doc = docs[i] if i < len(docs) else ""
                    if sum(1 for t in tokens if t in doc.lower()) < need:
                        continue
                    meta = metas[i] if i < len(metas) else {}
                    _put(did, doc, meta, meta.get("source", "chromadb"),
                         meta.get("tags", ""), meta.get("timestamp", ""))

        for row in getattr(self, "_fallback_rows", []):
            if row.get("category") != category:
                continue
            _put(row.get("id") or "", row.get("content", ""),
                 {"title": row.get("title", "Unknown")}, "keyword_fallback",
                 row.get("tags", ""), row.get("timestamp", ""))

        if not hits:
            self._mark_empty(category, "keyword_no_hit")
            return []

        scored: List[Dict[str, Any]] = []
        for item in hits.values():
            title = str(item.get("title") or "").lower()
            blob = f"{title} {str(item.get('content') or '').lower()}"
            matched = sum(1 for t in tokens if t in blob)
            if matched == 0:
                continue
            score = 0.30 + 0.45 * matched / len(tokens)
            if phrase and len(phrase.split()) >= 2 and phrase in blob:
                score += 0.20
            if phrase and len(phrase.split()) >= 2 and phrase in title:
                score += 0.10
            # 单词查询容易并列：标题命中与出现频次作为二级区分度
            occ = sum(blob.count(t) for t in tokens if t in blob)
            score += min(0.10, 0.02 * occ)
            if any(t in title for t in tokens):
                score += 0.08
            item["metadata"]["similarity"] = round(min(0.99, score), 4)
            scored.append(item)

        threshold = _KB_MIN_SIMILARITY if threshold is None else float(threshold)
        scored = [x for x in scored if x["metadata"]["similarity"] >= threshold]
        scored.sort(key=lambda x: (x["metadata"]["similarity"], len(x.get("content") or "")),
                    reverse=True)
        if not scored:
            self._mark_empty(category, "keyword_below_threshold")
        return scored[:max(1, limit)]

    def _mark_degraded(self, category: str, reason: str) -> None:
        """记录类别不可用（索引损坏/集合缺失），供上层显式告知 Agent。"""
        if category not in self.last_status["degraded"]:
            self.last_status["degraded"].append(category)
        logger.warning("knowledge_category_degraded", category=category, reason=reason)

    def _mark_empty(self, category: str, reason: str) -> None:
        if category not in self.last_status["empty"]:
            self.last_status["empty"].append(category)
        logger.debug("knowledge_category_empty", category=category, reason=reason)

    # ------------------------------------------------------------------
    # 详情
    # ------------------------------------------------------------------

    def get_detail(self, entry_id: str) -> Optional[Dict[str, Any]]:
        if entry_id.startswith("viking://"):
            if self.viking and self.viking.is_available:
                result = self.viking.get_detail(entry_id)
                return result.to_dict() if result else None
            return {"error": "OpenViking backend unavailable"}
        return self._get_chroma_detail(entry_id)

    def _get_chroma_detail(self, entry_id: str) -> Optional[Dict[str, Any]]:
        for name, collection in self.chroma_collections.items():
            try:
                raw = collection.get(ids=[entry_id])
                ids = (raw.get("ids") or [])
                if ids and ids[0]:
                    docs = (raw.get("documents") or [[]])[0]
                    metas = (raw.get("metadatas") or [[]])[0]
                    return {
                        "id":       entry_id,
                        "title":    metas[0].get("title", "Unknown") if metas else "Unknown",
                        "content":  docs[0] if docs else "",
                        "category": name,
                        "type":     "dynamic",
                    }
            except Exception:
                continue
        return None

    # ------------------------------------------------------------------
    # 写入
    # ------------------------------------------------------------------

    def save(
            self,
            content: str,
            title: str = "",
            category: str = "general",
            tags: Optional[List[str]] = None,
            extra_meta: Optional[Dict[str, Any]] = None,
    ) -> str:
        """统一写入接口，将知识持久化到 ChromaDB。

        Returns:
            doc_id（成功）或空字符串（失败）
        """
        # 别名统一后确认是动态集合
        target = _CATEGORY_ALIASES.get(category, category)
        if target not in _DYNAMIC_COLLECTIONS:
            target = "general"

        collection = self.chroma_collections.get(target)
        if not collection and not getattr(self, "_keyword_only", False):
            logger.warning("chroma_collection_missing", target=target)
            return ""

        doc_id = str(uuid.uuid4())
        meta: Dict[str, Any] = {
            "title":      title or "Untitled",
            "source":     "agent",
            "timestamp":  datetime.now().isoformat(),
            "tags":       ",".join(tags) if tags else "",
        }
        if extra_meta:
            # ChromaDB metadata 只接受 str/int/float/bool
            for k, v in extra_meta.items():
                meta[k] = str(v) if isinstance(v, (list, dict)) else v

        if getattr(self, "_keyword_only", False):
            self._append_fallback_row({
                "id": doc_id,
                "category": target,
                "title": meta.get("title", "Untitled"),
                "content": content,
                "tags": meta.get("tags", ""),
                "timestamp": meta.get("timestamp", ""),
            })
            logger.info("knowledge_saved_fallback", doc_id=doc_id, title=title, category=target)
            return doc_id

        try:
            collection.add(ids=[doc_id], documents=[content], metadatas=[meta])
            logger.info("knowledge_saved", doc_id=doc_id, title=title, category=target)
            return doc_id
        except Exception as e:
            logger.error("knowledge_save_failed", error=str(e))
            # 索引侧写不进去（embedding 缺失/集合损坏）时，至少落到 JSONL，
            # 让本轮提取的经验在后续会话里还能被关键词检索到。
            self._append_fallback_row({
                "id": doc_id,
                "category": target,
                "title": meta.get("title", "Untitled"),
                "content": content,
                "tags": meta.get("tags", ""),
                "timestamp": meta.get("timestamp", ""),
            })
            return doc_id

    def save_ste_experience(self, ste) -> str:
        """将 STEExperience 对象持久化到 experience 集合。"""
        content = f"""策略: {ste.strategy}

战术:
{chr(10).join(f"  - {t}" for t in ste.tactics)}

示例:
{ste.example}

适用场景: {", ".join(ste.applicable_scenarios)}"""

        return self.save(
            content=content,
            title=ste.strategy[:80],
            category="experience",
            tags=ste.applicable_scenarios[:5],
            extra_meta={"strategy": ste.strategy},
        )

    # ------------------------------------------------------------------
    # 跨会话加载
    # ------------------------------------------------------------------

    def load_experience_for_target(self, target_url: str = "", limit: int = 5) -> List[Dict[str, Any]]:
        """为新目标加载历史经验，用于首次 planner 启动时注入上下文。"""
        query = target_url or "penetration testing"
        return self._search_chroma(query, "experience", limit)

    def load_vulns_for_target(self, query: str = "", limit: int = 5) -> List[Dict[str, Any]]:
        """从 general 集合加载历史确认漏洞记录。"""
        if not query:
            query = "confirmed vulnerability"
        return self._search_chroma(query, "general", limit)

    def get_experience_count(self) -> int:
        """获取 experience 集合的文档总数。"""
        collection = self.chroma_collections.get("experience")
        if collection:
            try:
                return collection.count()
            except Exception:
                return 0
        return 0

    def get_vuln_count(self) -> int:
        """获取 general 集合的文档总数。"""
        collection = self.chroma_collections.get("general")
        if collection:
            try:
                return collection.count()
            except Exception:
                return 0
        return 0

    # ------------------------------------------------------------------
    # 旧接口兼容（保留 add_experience / add_runtime_knowledge）
    # ------------------------------------------------------------------

    def add_experience(self, experience: Dict[str, Any], collection: str = "experience") -> str:
        return self.save(
            content=experience.get("content", ""),
            title=experience.get("title", ""),
            category=collection,
            extra_meta={k: experience[k] for k in ("strategy", "tactics", "timestamp") if k in experience},
        )

    def add_runtime_knowledge(self, knowledge: Dict[str, Any], category: str = "general") -> str:
        return self.save(
            content=knowledge.get("content", ""),
            title=knowledge.get("title", ""),
            category=category,
            extra_meta={k: knowledge[k] for k in ("source", "severity", "applicable_scenarios") if k in knowledge},
        )

    def batch_add_runtime_knowledge(self, knowledge_list: List[Dict[str, Any]], category: str = "general") -> int:
        return sum(1 for k in knowledge_list if self.add_runtime_knowledge(k, category))

    def get_overview(self, entry_id: str) -> Optional[str]:
        if entry_id.startswith("viking://") and self.viking and self.viking.is_available:
            return self.viking.get_overview(entry_id)
        return None
