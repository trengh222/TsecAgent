"""只读读取 Caido 工程库（不需要 GraphQL / token）。

Caido 把流量落在 ``<data>/projects/<uuid>/database.caido``（元数据）与
``database_raw.caido``（原始报文）里。运行中的 Caido 独占这两个库，所以这里
先把文件快照到临时目录再查询，避免抢锁。

给 Agent 的用法（execute_python 内）::

    caido.recent(limit=10, host="example.com")
    caido.get(12)            # 取原始请求/响应报文
    caido.stats()

也可以用工具 ``http_history`` / ``http_history_detail``。
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

import structlog

logger = structlog.get_logger(__name__)

_MAX_TEXT = 20000


def _caido_data_dir() -> Path:
    env = os.environ.get("CAIDO_DATA_DIR")
    if env:
        return Path(env)
    appdata = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
    return Path(appdata) / "caido" / "Caido" / "data"


def find_project_db() -> Optional[Path]:
    """定位 Caido 工程库；``CAIDO_PROJECT_DB`` 可直接指定。"""
    env = os.environ.get("CAIDO_PROJECT_DB")
    if env:
        p = Path(env)
        return p if p.exists() else None

    projects = _caido_data_dir() / "projects"
    if not projects.is_dir():
        return None
    candidates = [p / "database.caido" for p in projects.iterdir() if (p / "database.caido").is_file()]
    if not candidates:
        return None
    return max(candidates, key=lambda p: p.stat().st_mtime)


def _decode(data: Any, limit: int = _MAX_TEXT) -> str:
    if data is None:
        return ""
    if isinstance(data, str):
        text = data
    else:
        text = bytes(data).decode("utf-8", "replace")
    if len(text) > limit:
        text = text[:limit] + f"\n…[已截断，原始 {len(text)} 字符]"
    return text


def _ms_to_iso(ms: Any) -> str:
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(ms) / 1000))
    except Exception:
        return ""


class CaidoHistory:
    """Caido 历史流量的只读视图。"""

    def __init__(self, db_path: Optional[str] = None, max_rows: int = 200):
        self.db_path = Path(db_path) if db_path else None
        self.max_rows = int(max_rows or 200)

    # -- 内部 ---------------------------------------------------------------
    def _resolve_db(self) -> Optional[Path]:
        if self.db_path:
            # 显式指定路径时不回退到自动发现：路径不存在就是"没有库"。
            return self.db_path if self.db_path.exists() else None
        found = find_project_db()
        if found:
            self.db_path = found
        return found

    def _snapshot(self, filename: str = "database.caido") -> Optional[Path]:
        """把 Caido 库（含 WAL）复制到临时目录后返回副本路径。"""
        src = self._resolve_db()
        if not src:
            return None
        if filename != "database.caido":
            src = src.parent / filename
            if not src.exists():
                return None
        folder = Path(tempfile.gettempdir()) / f"caido_hist_{uuid.uuid4().hex[:8]}"
        folder.mkdir(parents=True, exist_ok=True)
        dst = folder / filename
        for suffix in ("", "-wal", "-shm"):
            part = Path(str(src) + suffix)
            if part.exists():
                try:
                    shutil.copyfile(part, Path(str(dst) + suffix))
                except Exception:
                    pass
        return dst

    def _connect(self) -> Optional[sqlite3.Connection]:
        snapshot = self._snapshot()
        if not snapshot:
            return None
        try:
            con = sqlite3.connect(f"file:{snapshot}?mode=ro", uri=True)
            con.row_factory = sqlite3.Row
            return con
        except Exception as e:  # pragma: no cover - 快照异常
            logger.warning("caido_history_open_failed", error=str(e))
            return None

    # -- 公开 API -----------------------------------------------------------
    def recent(self, limit: int = 20, host: str = "", method: str = "",
               status: Optional[int] = None, path_contains: str = "",
               since_minutes: Optional[int] = None) -> List[Dict[str, Any]]:
        """最近流量摘要（按时间倒序）。"""
        con = self._connect()
        if con is None:
            return []
        limit = max(1, min(int(limit or 20), self.max_rows))
        sql = (
            "SELECT r.id, r.host, r.method, r.path, r.query, r.port, r.is_tls,"
            " r.created_at, s.status_code, s.length AS resp_len, s.roundtrip_time"
            " FROM requests r LEFT JOIN responses s ON r.response_id = s.id WHERE 1=1"
        )
        args: List[Any] = []
        if host:
            sql += " AND r.host LIKE ?"
            args.append(f"%{host}%")
        if method:
            sql += " AND upper(r.method) = ?"
            args.append(method.upper())
        if status:
            sql += " AND s.status_code = ?"
            args.append(int(status))
        if path_contains:
            sql += " AND r.path LIKE ?"
            args.append(f"%{path_contains}%")
        if since_minutes:
            sql += " AND r.created_at >= ?"
            args.append(int((time.time() - int(since_minutes) * 60) * 1000))
        sql += " ORDER BY r.created_at DESC LIMIT ?"
        args.append(limit)
        try:
            rows = con.execute(sql, args).fetchall()
        finally:
            con.close()
        out = []
        for row in rows:
            scheme = "https" if row["is_tls"] else "http"
            port = row["port"] or (443 if row["is_tls"] else 80)
            url = f"{scheme}://{row['host']}:{port}{row['path']}"
            if row["query"]:
                url += f"?{row['query']}"
            out.append({
                "id": row["id"],
                "time": _ms_to_iso(row["created_at"]),
                "method": row["method"],
                "url": url,
                "status": row["status_code"],
                "length": row["resp_len"],
                "roundtrip_ms": row["roundtrip_time"],
            })
        return out

    def get(self, request_id: int, include_body: bool = True) -> Dict[str, Any]:
        """按 request id 取原始报文。"""
        con = self._connect()
        if con is None:
            return {"error": "找不到 Caido 工程库（可用 Caido 打开一次后重试，或设置 CAIDO_PROJECT_DB）"}
        try:
            row = con.execute(
                "SELECT r.*, s.id AS response_id2, s.status_code, s.raw_id AS response_raw_id"
                " FROM requests r LEFT JOIN responses s ON r.response_id = s.id WHERE r.id = ?",
                (int(request_id),),
            ).fetchone()
            if row is None:
                return {"error": f"没有 id={request_id} 的请求"}
            raw_snap = self._snapshot("database_raw.caido")
            raw_conn = None
            if raw_snap is not None:
                try:
                    raw_conn = sqlite3.connect(f"file:{raw_snap}?mode=ro", uri=True)
                    raw_conn.row_factory = sqlite3.Row
                except Exception:
                    raw_conn = None
            req_raw = resp_raw = ""
            if raw_conn is not None:
                if row["raw_id"] is not None:
                    r = raw_conn.execute("SELECT data FROM requests_raw WHERE id = ?", (row["raw_id"],)).fetchone()
                    if r:
                        req_raw = _decode(r["data"])
                if row["response_raw_id"] is not None:
                    r = raw_conn.execute("SELECT data FROM responses_raw WHERE id = ?", (row["response_raw_id"],)).fetchone()
                    if r:
                        resp_raw = _decode(r["data"])
                raw_conn.close()
            result = {
                "id": row["id"],
                "host": row["host"],
                "method": row["method"],
                "path": row["path"],
                "status": row["status_code"],
                "request": req_raw,
                "response": resp_raw if include_body else "",
            }
            return result
        except Exception as e:
            return {"error": str(e)[:300]}
        finally:
            con.close()

    def stats(self) -> Dict[str, Any]:
        """概览：总量、状态分布、主机分布。"""
        con = self._connect()
        if con is None:
            return {"error": "找不到 Caido 工程库（可用 Caido 打开一次后重试，或设置 CAIDO_PROJECT_DB）"}
        try:
            total = con.execute("SELECT count(*) FROM requests").fetchone()[0]
            hosts = con.execute(
                "SELECT host, count(*) c FROM requests GROUP BY host ORDER BY c DESC LIMIT 10"
            ).fetchall()
            status = con.execute(
                "SELECT status_code, count(*) c FROM responses GROUP BY status_code ORDER BY c DESC LIMIT 10"
            ).fetchall()
            return {
                "total_requests": total,
                "db": str(self.db_path or ""),
                "top_hosts": [{"host": h["host"], "count": h["c"]} for h in hosts],
                "status": [{"status": s["status_code"], "count": s["c"]} for s in status],
            }
        finally:
            con.close()


class CaidoHistoryModule:
    """沙箱里的 ``caido`` 对象：只暴露只读方法。"""

    def __init__(self, history: CaidoHistory):
        self._h = history

    def recent(self, limit: int = 20, host: str = "", method: str = "",
               status: Optional[int] = None, path_contains: str = "",
               since_minutes: Optional[int] = None) -> List[Dict[str, Any]]:
        return self._h.recent(limit=limit, host=host, method=method, status=status,
                              path_contains=path_contains, since_minutes=since_minutes)

    def get(self, request_id: int, include_body: bool = True) -> Dict[str, Any]:
        return self._h.get(request_id, include_body=include_body)

    def stats(self) -> Dict[str, Any]:
        return self._h.stats()
