"""场景基础测试矩阵：每个已识别场景"最少要测什么"（事实层清单）。

设计口径（方案 v2 附录 C）：服务端只提供确定性清单，不为 LLM 决定测点；
LLM 按攻击面把清单落成具体任务，并在 test_plan 里把场景标 tested/blocked。
矩阵条目刻意短，不写 payload 细节（细节由 secknowledge 手册提供）。
"""
from typing import Any, Dict, Iterable, List


# 场景名 → 必测基线（每场景 2-3 条，一次只做低成本、无破坏的观测）
_MATRIX: Dict[str, List[str]] = {
    "登录/认证": [
        "错误口令 + 空口令各一次，记录响应长度/跳转/token 差异作为基线（不做批量爆破）",
        "默认口令一组（admin/admin、admin/admin888、test/test），失败即停",
        "登录后访问个人中心，确认会话可用；再访问后台入口确认权限边界",
    ],
    "API 接口": [
        "匿名/低权限调用一次，记录 401/403/200 语义",
        "资源 ID 做 ±1 偏移一次，看是否越权返回他人数据",
        "GET/POST/PUT 方法替换一次，看方法级授权是否缺失",
    ],
    "文件上传": [
        "上传合法小文件一次，确认响应与存储路径",
        "扩展名大小写/双后缀/尾部点各一次，观察是否被拒",
        "上传后目录是否可直读（返回 200 且内容为上传体）",
    ],
    "搜索/查询": [
        "单引号、双引号、括号各一次，比较响应差异（报错/长度/时间）",
        "布尔对照：真条件与假条件各一次，长度差是否稳定",
        "通配符 %/_ 一次，判断是否存在 LIKE 通配注入面",
    ],
    "支付/订单": [
        "下单后改价/改数量一次，看服务端是否重算",
        "订单 ID 越权访问一次（他人订单是否可读）",
        "支付回调签名/金额校验缺失一次（沙箱环境只观察不付款）",
    ],
    "密码重置/找回": [
        "申请重置一次，观察 token 是否出现在响应/邮件链接可预测",
        "重置 token 复用一次（同一 token 二次提交）",
        "重置目标账号枚举一次（不存在账号与存在账号的响应差异）",
    ],
    "注册流程": [
        "注册一个测试账号，走通注册→登录→个人中心",
        "注册时提交额外字段（role/is_admin），看是否被接收",
        "重复注册同名账号一次，观察错误信息是否泄露",
    ],
    "评论/留言": [
        "提交含 HTML/脚本的留言一次，看是否转义（反射即记录，不追求弹窗）",
        "留言 ID 越权删除/编辑一次",
        "提交后是否需审核，未审核内容是否对外可见",
    ],
    "个人中心/用户信息": [
        "改自己的资料一次，看是否可改他人（uid 替换）",
        "头像/附件上传一次，确认类型与大小限制",
        "越权访问他人个人中心一次（纵向/横向）",
    ],
    "文件下载/读取": [
        "正常文件下载一次，记录响应头与文件名处理",
        "文件名追加 ../ 与绝对路径各一次，观察是否读系统文件",
        "不存在文件一次，看错误信息是否泄露绝对路径",
    ],
    "短信/验证码": [
        "验证码错误一次，看是否返回明确错误与剩余次数",
        "同一验证码复用一次，看是否一次性失效",
        "请求频率一次（连发 3 次），看是否有频控",
    ],
    "后台管理": [
        "未登录访问后台首页一次（200/302/403 语义）",
        "默认口令一组（admin/admin、admin/chanzhi），失败即停",
        "后台静态资源/接口匿名访问一次（js/css/api 是否有未授权面）",
    ],
    "SSRF/URL 跳转": [
        "参数填外部可控 URL 一次，看是否回显/发起请求",
        "填 127.0.0.1 与内网段各一次，观察响应差异与耗时",
        "跳转参数填 //evil.com 一次，看是否 302 外跳",
    ],
    "文件包含": [
        "参数填 ../ 与绝对路径各一次，观察报错/内容变化",
        "填 php://filter 一次（只读 base64），观察是否回显源码",
        "填远程 URL 一次，看 allow_url_include 是否开启",
    ],
}

# LLM 给的场景名常与矩阵名不完全一致（如"登录认证""认证面"），做子串匹配
_ALIASES = {
    "登录": "登录/认证", "认证": "登录/认证", "auth": "登录/认证",
    "api": "API 接口", "接口": "API 接口",
    "上传": "文件上传", "upload": "文件上传",
    "搜索": "搜索/查询", "查询": "搜索/查询",
    "支付": "支付/订单", "订单": "支付/订单",
    "重置": "密码重置/找回", "找回": "密码重置/找回",
    "注册": "注册流程",
    "评论": "评论/留言", "留言": "评论/留言",
    "个人中心": "个人中心/用户信息", "用户信息": "个人中心/用户信息",
    "下载": "文件下载/读取", "读取": "文件下载/读取",
    "短信": "短信/验证码", "验证码": "短信/验证码",
    "后台": "后台管理", "管理后台": "后台管理",
    "ssrf": "SSRF/URL 跳转", "跳转": "SSRF/URL 跳转",
    "包含": "文件包含", "lfi": "文件包含",
}


def _canonical(name: str) -> str:
    text = str(name or "").strip()
    if not text:
        return ""
    if text in _MATRIX:
        return text
    low = text.lower()
    for key, full in _ALIASES.items():
        if key.lower() in low:
            return full
    for full in _MATRIX:
        if full in text:
            return full
    return ""


def probes_for(name: str) -> List[str]:
    """返回该场景的必测基线；未知场景返回空列表。"""
    full = _canonical(name)
    return list(_MATRIX.get(full) or [])


def render_hint(scenarios: Iterable[Dict[str, Any]], max_chars: int = 2000) -> str:
    """把已识别场景的必测基线渲染成 Planner 提示词块；无场景返回空串。"""
    seen = set()
    lines: List[str] = []
    for scn in scenarios or []:
        if not isinstance(scn, dict):
            continue
        name = str(scn.get("name") or "")
        probes = probes_for(name)
        if not probes or name in seen:
            continue
        seen.add(name)
        lines.append(f"◆ {name}")
        for probe in probes:
            lines.append(f"  - {probe}")
    if not lines:
        return ""
    body = "\n".join(lines)
    head = ("基础测试矩阵（每个已识别场景至少落地 1 条；做完在 test_plan 把场景标 tested，"
            "缺前提标 blocked；表格类观测只做一次，不重复）")
    out = f"━━━ {head} ━━━\n{body}"
    return out[:max_chars]


def stats(scenarios: Iterable[Dict[str, Any]]) -> Dict[str, int]:
    """矩阵覆盖统计：识别场景数 / 有基线的场景数。"""
    names = {str(s.get("name") or "") for s in (scenarios or []) if isinstance(s, dict)}
    covered = {n for n in names if probes_for(n)}
    return {"scenarios": len(names), "with_matrix": len(covered)}
