# -*- coding: utf-8 -*-
"""源码包审计（沙箱内 source_audit 助手）。

下载到源码包（zip 或已解压目录）后，一次调用返回：
- 框架版本、控制器清单、路由文件清单；
- 高危 sink 列表（unserialize / call_user_func / eval / system / include / file_get_contents …）；
- 候选链提示（sink → 文件:行 → 片段）。
只读，不修改目标；供 planner 据此生成候选链任务，不向用户要源码。
"""
from __future__ import annotations

import io
import os
import re
import zipfile

def _sink_param(text: str) -> str:
    """从 sink 代码片段里推断参数名（通用正则，不针对具体靶场）。"""
    for pat in (
        r"param\(\s*['\"]([A-Za-z_]\w{0,30})['\"]",
        r"->get\(\s*['\"]([A-Za-z_]\w{0,30})['\"]",
        r"->post\(\s*['\"]([A-Za-z_]\w{0,30})['\"]",
        r"\$_GET\[\s*['\"]([A-Za-z_]\w{0,30})['\"]",
        r"\$_POST\[\s*['\"]([A-Za-z_]\w{0,30})['\"]",
        r"\$(?:data|post|input)\[\s*['\"]([A-Za-z_]\w{0,30})['\"]",
    ):
        m = re.search(pat, text)
        if m:
            return m.group(1)
    return ""


def _sink_guard(text: str) -> str:
    low = text.lower()
    for token in ("islogin", "session::get", "checkauth", "is_admin", "admin"):
        if token in low:
            return "snippet 含鉴权/会话检查"
    return ""


SINKS = [
    ("unserialize", r"unserialize\s*\("),
    ("call_user_func", r"call_user_func(?:_array)?\s*\("),
    ("eval", r"(?<![A-Za-z0-9_])eval\s*\("),
    ("assert", r"(?<![A-Za-z0-9_])assert\s*\("),
    ("command_exec", r"(?<![A-Za-z0-9_])(system|exec|shell_exec|passthru|popen|proc_open)\s*\("),
    ("include", r"(?<![A-Za-z0-9_])(include|require)(_once)?\s*[\(\s'\"]"),
    ("file_read", r"(?<![A-Za-z0-9_])(file_get_contents|fopen|readfile|show_source|highlight_file)\s*\("),
    ("extract", r"(?<![A-Za-z0-9_])extract\s*\("),
    ("preg_replace_e", r"preg_replace\s*\([^;]*?/e['\"]"),
    ("dynamic_call", r"\$\{?[\w$]+\}?->\$?[\w]+\s*\(|call_user_method"),
]

_ROUTE_PAT = re.compile(r"(^|/)(route|routes)(/|\.php)|route\.php$", re.I)
# 动作名 → HTTP 方法（app 层通用约定；只用于推导可复放入口，不承诺一定正确）
_ACTION_POST_PAT = re.compile(
    r"(add|save|edit|update|create|del|delete|remove|upload|login|register|set|put|post|submit|import|exec|run|send|write|logout)",
    re.I)
_CTRL_SUFFIX = ("controller", "action", "handler", "service", "api")


def _controller_slug(rel: str) -> str:
    """controller/Api.php → api；UserController.php → user。"""
    base = rel.rsplit("/", 1)[-1]
    stem = base.split(".")[0].lower()
    for suf in _CTRL_SUFFIX:
        if stem.endswith(suf) and len(stem) > len(suf):
            stem = stem[: -len(suf)]
            break
    return re.sub(r"[^a-z0-9_]+", "", stem)


def _action_method(action: str) -> str:
    a = (action or "").lower()
    if a.startswith(("get", "list", "show", "index", "users", "info", "view", "query", "search")):
        return "GET"
    return "POST" if _ACTION_POST_PAT.search(a) else "GET"


def _action_path(ctl: str, action: str) -> str:
    a = (action or "").lower()
    if not ctl or not a:
        return ""
    if a in ("index", "main", "home") or a.startswith("__"):
        return f"/{ctl}"
    return f"/{ctl}/{action}"


def audit_zip(path: str, max_files: int = 5000, max_hits: int = 400) -> dict:
    """审计 zip 文件或目录；返回 sink/控制器/路由/版本。"""
    hits: list = []
    gadgets: list = []
    actions: list = []
    route_lines: list = []
    routes: list = []
    controllers: list = []
    version = ""
    is_dir = os.path.isdir(path)
    if is_dir:
        names = []
        for r, _, fs in os.walk(path):
            for f in fs:
                if f.endswith((".php", ".inc")):
                    names.append(os.path.join(r, f))
        opener = lambda n: open(n, "rb")  # noqa: E731
    else:
        z = zipfile.ZipFile(path)
        names = [n for n in z.namelist() if n.endswith((".php", ".inc"))]
        opener = lambda n: io.BytesIO(z.read(n))  # noqa: E731

    # 版本号预扫：先看 think/App.php / base.php，避免被 max_hits 提前截断
    for n in names:
        low = n.replace("\\", "/").lower()
        if low.endswith("think/app.php") or low.endswith("thinkphp/base.php") or "framework/src/think/app.php" in low:
            try:
                vtxt = opener(n).read().decode("utf-8", "ignore")
            except Exception:  # noqa: BLE001
                continue
            m = re.search(r"THINK_VERSION\s*=\s*['\"]([^'\"]+)", vtxt) or \
                re.search(r"const\s+VERSION\s*=\s*['\"]([^'\"]+)", vtxt)
            if m:
                version = m.group(1)
                break

    for n in names[:max_files]:
        try:
            data = opener(n).read()
        except Exception:  # noqa: BLE001
            continue
        txt = data.decode("utf-8", "ignore")
        rel = (n.replace(path, "").lstrip("/\\") if is_dir else n).replace("\\", "/")
        if _ROUTE_PAT.search(rel):
            routes.append(rel)
            for ln in txt.splitlines():
                if "Route::" in ln:
                    route_lines.append(rel + ": " + ln.strip()[:160])
        if "/controller/" in rel:
            controllers.append(rel)
        if not version and ("THINK_VERSION" in txt or "const VERSION" in txt):
            m = re.search(r"THINK_VERSION\s*=\s*['\"]([^'\"]+)", txt) or \
                re.search(r"const\s+VERSION\s*=\s*['\"]([^'\"]+)", txt)
            version = (m.group(1) if m else "") or version
        if "/controller/" in rel:
            # 控制器公开动作 + 是否检查了 Session（未检查 = 未授权可打）
            for m in re.finditer(r"public\s+function\s+(\w+)\s*\(", txt):
                start = m.start()
                nxt = txt.find("public function", start + 10)
                body = txt[start:nxt if nxt > 0 else len(txt)]
                _ctl = _controller_slug(rel)
                actions.append({
                    "file": rel,
                    "action": m.group(1),
                    "auth": "Session::get" in body,
                    "line": txt.count("\n", 0, start) + 1,
                    "controller": _ctl,
                    "method": _action_method(m.group(1)),
                    "path": _action_path(_ctl, m.group(1)),
                })
        for name, pat in SINKS:
            for m in re.finditer(pat, txt, re.I):
                line = txt.count("\n", 0, m.start()) + 1
                snippet = re.sub(r"\s+", " ", txt[max(0, m.start() - 60):m.start() + 120])[:200]
                _pname = _sink_param(snippet)
                hits.append({"file": f"{rel}:{line}", "line": line, "sink": name,
                             "kind": name, "param": _pname,
                             "param_source": (f"{rel}:{line}" if _pname else ""),
                             "guard": _sink_guard(snippet), "snippet": snippet})
                if len(hits) >= max_hits:
                    break
            if len(hits) >= max_hits:
                break
        if len(hits) >= max_hits:
            break

        # POP gadget 候选：魔术方法体内有危险调用（反序列化链的常见落点）
        if len(gadgets) < 30:
            for gm in re.finditer(r"function\s+__(destruct|wakeup|toString|call|invoke|get|set)\s*\(", txt):
                _line = txt.count("\n", 0, gm.start()) + 1
                _seg = txt[gm.start(): gm.start() + 1500]
                _call = ""
                for _cn, _cp in (
                    ("call_user_func", r"call_user_func"),
                    ("system", r"system\s*\("),
                    ("file_put_contents", r"file_put_contents\s*\("),
                    ("include", r"(include|require)(_once)?\s*[\(\s'\"]"),
                    ("eval", r"eval\s*\("),
                ):
                    if re.search(_cp, _seg):
                        _call = _cn
                        break
                if _call:
                    gadgets.append({"file": rel, "line": _line, "method": gm.group(1), "call": _call})

    counts: dict = {}
    for h in hits:
        counts[h["sink"]] = counts.get(h["sink"], 0) + 1
    # 可达入口（方法+路径）：供强制未鉴权复放 / planner 直接打，不依赖它去猜路径
    endpoints: list = []
    _seen_ep: set = set()
    for a in actions:
        _ep_key = (a.get("method"), a.get("path"))
        if a.get("path") and _ep_key not in _seen_ep:
            _seen_ep.add(_ep_key)
            endpoints.append({"method": a.get("method") or "GET", "path": a["path"],
                              "auth": bool(a.get("auth")), "action": a.get("action"),
                              "file": a.get("file")})
    # 反序列化入口：sink 所在控制器 + 同文件里的写入口（落库/落缓存）与列表触发器。
    # 作为事实喂给 planner（哪个参数进了 unserialize），不预置任何 payload。
    deser: list = []
    _acts_by_file: dict = {}
    for a in actions:
        _acts_by_file.setdefault(a.get("file") or "", []).append(a)
    _trig_re = re.compile(r"(list|index|show|detail|query|search|get|read|view|info|all|page)", re.I)
    for h in hits:
        if h.get("sink") != "unserialize":
            continue
        _file = str(h.get("file") or "")
        _acts = _acts_by_file.get(_file) or []
        _writes = [a for a in _acts if str(a.get("method") or "GET").upper() == "POST"]
        # 入库写接口优先（add/save/update…），登录/登出这类放最后，避免先把凭据接口打一遍。
        _wr_re = re.compile(r"(add|save|update|edit|create|put|set|write|import|submit|post|insert)", re.I)
        _skip_re = re.compile(r"(login|logout|register|signin|signup|auth|token|captcha|ping)", re.I)
        _writes.sort(key=lambda a: (0 if _wr_re.search(str(a.get("action") or "")) else
                                    (2 if _skip_re.search(str(a.get("action") or "")) else 1)))
        _trigs = [a for a in _acts
                  if str(a.get("method") or "GET").upper() == "GET"
                  and _trig_re.search(str(a.get("action") or ""))]
        deser.append({
            "file": _file,
            "line": h.get("line"),
            "snippet": str(h.get("snippet") or "")[:160],
            "controller": _controller_slug(_file),
            "writes": [{"method": "POST", "path": a.get("path"), "action": a.get("action")}
                       for a in _writes][:3],
            "triggers": [{"method": "GET", "path": a.get("path"), "action": a.get("action")}
                         for a in _trigs][:3],
        })
    return {
        "ok": True,
        "target": path,
        "version": version,
        "php_files": len(names),
        "controllers": controllers[:40],
        "routes": routes[:20],
        "route_lines": route_lines[:60],
        "actions": actions[:80],
        "endpoints": endpoints[:80],
        "deser": deser[:6],
        "gadgets": gadgets[:30],
        "sink_counts": counts,
        "sinks": hits,
        "next": ("按 sink 优先级读文件上下文（unserialize/command_exec 先看），"
                 "再用 route→controller 推出可达入口；gadgets 是 POP 链候选："
                 "用 source_snippet(path,file,line) 读上下文，按 __destruct/__wakeup 钩子构造链。"),
    }


def read_snippet(path: str, file: str, line: int, ctx: int = 8) -> str:
    """读取 zip/目录内某个文件的行号上下文（供审计跟进）。"""
    is_dir = os.path.isdir(path)
    if is_dir:
        full = os.path.join(path, file.replace("/", os.sep))
        txt = io.open(full, encoding="utf-8", errors="ignore").read()
    else:
        with zipfile.ZipFile(path) as z:
            txt = z.read(file).decode("utf-8", "ignore")
    lines = txt.splitlines()
    lo, hi = max(0, line - ctx - 1), min(len(lines), line + ctx)
    return "\n".join(f"{i + 1}: {lines[i]}" for i in range(lo, hi))
