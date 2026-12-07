# -*- coding: utf-8 -*-
"""统一的服务生命周期入口（Layer 0）：启动 / 重启 / 状态，并校验代码指纹。

背景：2026-12-05 事故——8012 端口被 12-04 20:33 启动的旧进程占着，
改完代码直接 Start-Process 起新进程，新进程绑不上端口静默失败，
跑了两轮才发现跑的是旧代码。此后只允许用本脚本启服务：

    python scripts/serve.py --port 8012            # 启动（已在跑则复用，不重复起）
    python scripts/serve.py --port 8012 --restart  # 杀掉监听者 → 等端口 → 启动 → 校验指纹
    python scripts/serve.py --port 8012 --status   # 只打印健康信息与指纹比对

校验规则：`GET /health.identity.code_fp` 必须等于本地 `runtime_info.code_fingerprint()`，
不一致直接退出码 2（说明服务端跑的不是这份代码）。
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional

ROOT = Path(__file__).resolve().parents[1]          # langGraph/
DATA = ROOT / "deepagent" / "data"
SERVER_JSON = DATA / "server.json"
SERVER_LOG = DATA / "serve.log"
sys.path.insert(0, str(ROOT))


def _http_json(url: str, timeout: float = 3.0) -> Optional[Dict]:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8") or "{}")
    except Exception:  # noqa: BLE001
        return None


def _local_fp() -> str:
    from deepagent import runtime_info  # noqa: WPS433  （延迟导入，避免启动前路径问题）
    return runtime_info.code_fingerprint()


def _health(host: str, port: int) -> Optional[Dict]:
    # 指纹扫描首次可能 1-2 秒；给足超时，避免 --status 误报"未监听"
    return _http_json(f"http://{host}:{port}/health", timeout=15.0)


def _parse_netstat(out: str, port: int) -> List[int]:
    """从 netstat -ano 文本里解析监听 port 的 PID（纯函数，便于单测）。"""
    pids: List[int] = []
    for line in (out or "").splitlines():
        parts = line.split()
        if len(parts) < 5 or "LISTENING" not in line.upper():
            continue
        local, pid = parts[1], parts[-1]
        if local.rsplit(":", 1)[-1] == str(port) and pid.isdigit():
            if int(pid) not in pids:
                pids.append(int(pid))
    return pids


def listener_pids(port: int) -> List[int]:
    """Windows：netstat -ano 找 LISTENING 的 PID；其他平台尽量从 /proc 读。"""
    pids: List[int] = []
    if os.name == "nt":
        try:
            out = subprocess.run(["netstat", "-ano"], capture_output=True, text=True,
                                 timeout=10, encoding="mbcs", errors="replace").stdout
        except Exception:  # noqa: BLE001
            return pids
        return _parse_netstat(out or "", port)


def port_open(host: str, port: int, timeout: float = 0.5) -> bool:
    import socket
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def kill_pid(pid: int) -> bool:
    """结束进程：taskkill → psutil → os.kill 三级回退。

    实测：从另一个 shell/作业里启动的服务，taskkill /F 会 Access denied（还是
    同一用户，但进程在别的作业对象里）；psutil 的 terminate/kill 往往能成功。
    """
    try:
        if os.name == "nt":
            r = subprocess.run(["taskkill", "/PID", str(pid), "/F", "/T"],
                               capture_output=True, timeout=10)
            if r.returncode == 0:
                return True
            try:
                import psutil
                p = psutil.Process(pid)
                p.kill()
                p.wait(timeout=5)
                return True
            except Exception:  # noqa: BLE001
                pass
            # 最后再试一次普通 taskkill（无 /F 时走 WM_CLOSE）
            r = subprocess.run(["taskkill", "/PID", str(pid)], capture_output=True, timeout=10)
            return r.returncode == 0
        os.kill(pid, 15)
        return True
    except Exception:  # noqa: BLE001
        return False


def _wait(fn, timeout: float, interval: float = 0.4) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if fn():
            return True
        time.sleep(interval)
    return False


def start_server(host: str, port: int, python: str) -> subprocess.Popen:
    DATA.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env.setdefault("PYTHONIOENCODING", "utf-8")
    flags = 0
    if os.name == "nt":
        flags = 0x00000008 | 0x00000200  # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
    log = open(SERVER_LOG, "ab")
    proc = subprocess.Popen(
        [python, "-m", "deepagent.chat_server", "--host", host, "--port", str(port)],
        cwd=str(ROOT), env=env, stdout=log, stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL, creationflags=flags, close_fds=True,
    )
    try:
        SERVER_JSON.write_text(json.dumps(
            {"pid": proc.pid, "port": port, "host": host, "started_at": time.time()},
            ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    return proc


def cmd_status(host: str, port: int) -> int:
    h = _health(host, port)
    fp = _local_fp()
    if not h:
        print(f"[serve] {host}:{port} 未监听")
        return 1
    ident = h.get("identity") or {}
    same = str(ident.get("code_fp") or "") == fp
    print(f"[serve] {host}:{port} status={h.get('status')} pid={ident.get('pid')} "
          f"started_at={ident.get('started_at_text')}")
    print(f"[serve] local_fp={fp} remote_fp={ident.get('code_fp')} match={same}")
    return 0 if same else 2


def cmd_start(host: str, port: int, restart: bool, python: str, timeout: float) -> int:
    pids = listener_pids(port)
    if pids and restart:
        for pid in pids:
            print(f"[serve] 停止监听 {host}:{port} 的进程 pid={pid}")
            if not kill_pid(pid):
                print(f"[serve] 停止失败 pid={pid}（可能需要管理员权限）")
                return 3
        if not _wait(lambda: not port_open(host, port), 15):
            print("[serve] 端口释放超时")
            return 3
        pids = []
    if pids:
        print(f"[serve] {host}:{port} 已在监听（pid={pids}），如需换新代码请加 --restart")
        return cmd_status(host, port)
    if port_open(host, port):
        print(f"[serve] {host}:{port} 被其他非 Python 进程占用，拒绝启动")
        return 3

    proc = start_server(host, port, python)
    if not _wait(lambda: _health(host, port) is not None, timeout):
        print(f"[serve] 启动超时（{timeout}s），见 {SERVER_LOG}")
        return 4

    h = _health(host, port) or {}
    ident = h.get("identity") or {}
    fp = _local_fp()
    rfp = str(ident.get("code_fp") or "")
    listeners = listener_pids(port)
    print(f"[serve] started pid={proc.pid} health_pid={ident.get('pid')} fp={rfp}")
    if len(listeners) != 1 or (ident.get("pid") and listeners and int(ident["pid"]) not in listeners):
        print(f"[serve] 异常：监听者 {listeners} 与子进程 {proc.pid} 不一致")
        return 5
    if rfp != fp:
        print(f"[serve] 代码指纹不一致：local={fp} remote={rfp}（服务端跑的是旧代码或启动竞态）")
        return 2
    print(f"[serve] 校验通过：{host}:{port} 运行的是当前代码（fp={fp}）")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="DeepAgent 服务启动/重启/状态（带代码指纹校验）")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8012)
    ap.add_argument("--python", default=sys.executable)
    ap.add_argument("--restart", action="store_true", help="杀掉当前监听者再启动")
    ap.add_argument("--status", action="store_true", help="只打印健康信息与指纹比对")
    ap.add_argument("--timeout", type=float, default=40.0, help="等待 /health 的超时秒数")
    args = ap.parse_args()
    if args.status:
        return cmd_status(args.host, args.port)
    return cmd_start(args.host, args.port, args.restart, args.python, args.timeout)


if __name__ == "__main__":
    raise SystemExit(main())
