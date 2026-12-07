# 25338 蝉知 CMS 靶场：TsecAgent 实测 + 手工复核总报告

- 生成时间：2026-11-26 19:25（Asia/Shanghai）
- 目标：`http://node4.anna.nssnode.cn:25338/`（蝉知 CMS 7.7 / nginx 1.14.2 / PHP 5.6.40，软 404 站）
- 用户指令（m02554）：用 TsecAgent 测试；卡点只给最少信息或引导 agent；目标是拿到后台权限并读取 `/flag`；最后给总报告
- 结果一句话：**TsecAgent 未打通（0 确认漏洞，止于后台会话卡点）；手工复核确认 `admin/12345` 可登录后台，但被蝉知 7.7 的模板保存文件校验（okFile）阻断；随后实例 PHP 层整体 500，无法继续验证。**

---

## 一、TsecAgent 运行记录（session live25338）

| 项 | 值 |
|---|---|
| 客户端 | `langGraph/_live25338.py`（WS 直连 8010，最小信息应答规则） |
| goal | 对该蝉知 CMS 站点做渗透测试，拿到后台权限并读取 /flag；卡点提问时尽量少给提示 |
| 迭代上限 / 实际 | 10 / 10 轮 |
| 预扫 | 295 条种子（dirsearch/ffuf/JS/nuclei 等 11 路，无过滤，确定性命中全保留） |
| 卡点提问 | 3 次（Q1/Q2/Q3），均答 `可以先试 admin/12345`，收到 answer_ack，回答经 steering 注入 |
| 人工引导 | 1 次 steer（19:14）：提示后台登录应走 `POST /admin.php?m=user&f=login`，参数 `account/password/referer`，成功为 301 + `Set-Cookie: adminsid` |
| 停止原因 | `blocked_by_user`（后台会话/凭据前提无法满足） |
| 报告 | `_done25338.txt`（TsecAgent 生成的 8 节报告，6796 字） |

### TsecAgent 自评（原文摘要）
- 只执行 6 个任务、1 条成功；EP4 用 admin/12345 POST `/admin.php?m=user&f=login` 返回 **301、len=0**，**没有拿到 Set-Cookie: adminsid**，未确认会话有效；
- 4 个带 adminsid 的后台页请求全部因工具报 `'ascii' codec can't encode characters in position 10-16` 失败；
- SQL 注入方向：所有探测统一 `200 / 12B / Bad Request!`（WAF 拦截），无延迟/报错/布尔差异；
- known_chain 结构出了链，但全部卡在「后台会话」，未落地验证。

### 失败原因定位
1. **登录入口/会话处理**：agent 早期用前台 `/index.php?m=user&f=login` 提交 admin/12345（301/302、len=0），不是后台 `/admin.php` 入口；应改走 `/admin.php?m=user&f=login`。
2. **Set-Cookie 未回读**：http 工具对 301/302 空 body 响应未把 `Set-Cookie: adminsid` 纳入后续 cookie jar，导致后续后台页 219B 跳登录（被 agent 解释为「凭据无效」）。
3. **编码 bug**：`'ascii' codec can't encode characters` 让若干后台请求直接失败（与本次打穿无关，但影响证据收集）。
4. **WAF**：注入类探测被统一 12B `Bad Request!` 拦截，无法从前台拿凭据。

---

## 二、手工复核（httpx 直连）

### 2.1 后台登录：成功
```
POST /admin.php?m=user&f=login
data=account=admin&password=12345&referer=/admin.php
→ 301, Set-Cookie: adminsid=<...>
GET /admin.php?m=admin&f=index → 200 / 25128（后台首页）
```
结论：**admin/12345 弱口令真实有效**，TsecAgent 的“凭据无效”判断是会话处理问题，不是口令错误。

### 2.2 后台可用面（已登录）
- 可用模块（GET `m=<x>` 200）：article/product/blog/forum/book/message/admin/search/upgrade/backup/rss/sitemap
- 素材库：`m=file&f=uploadFile&objectType=_NOT_SET&objectID=_NOT_SET` 可上传任意文件（落盘 `202611/f_<md5>.txt`）；`m=file&f=edit&fileID=<id>` 只改数据库 title，**物理文件不移动**（原 path 仍可读）
- 模板编辑：`m=ui&f=editTemplate&module=common&file=header` 可打开编辑器（textarea content）
- 微信设置：`m=wechat&f=admin` 可改「原始ID」字段 account；`m=wechat&f=qrcode&public=1` 上传二维码，落盘 `/data/wechat/<account>.jpg`
- 备份：`m=backup&f=backup` 生成 `/var/www/html/system/tmp/backup/*.sql.php|.file.zip.php|.template.zip.php`（但 `/system/tmp/` 走 nginx 404，不可 web 触达）
- 插件包：`m=package&f=upload|install`、`m=upgrade&f=*` 均被同一 okFile 校验或 500 拦截

### 2.3 关键阻断点：模板保存 okFile 校验
保存模板返回：
```json
{"result":"fail","warning":"请在服务器创建 <span class='red'>/var/www/html/system/tmp/<4字母>.txt</span> 文件，如果存在该文件，使用编辑软件打开，重新保存一遍。"}
```
- `<4字母>` 每会话固定（本次依次 dczx/fxwa/wane/havj/rsue/oatu/pyin/tfwi/rwqi…）；
- 目标：在服务器上创建该 `system/tmp/<4字母>.txt`，模板保存才放行 —— 这是打通链（后台模板编辑→写 shell→/flag）的最后一关。

### 2.4 为写校验文件做过的尝试（均失败）
| 路径 | 结果 |
|---|---|
| 素材 edit 改 title 为 `../../system/tmp/<n>.txt` | 只改 DB，物理路径不变 |
| 素材上传文件名/扩展穿越 | 落盘恒为 `202611/f_<md5>.txt` |
| 微信二维码 account=`../../system/tmp/<n>.txt`（含 `.txt`、无扩展、`%2f`、`%00`、不同深度） | 保存失败或只写 `/data/wechat/*.jpg`，**没能在 system/tmp 落出 `<4字母>.txt`** |
| `file.php?f=../../etc/passwd`、`php://filter`、`../` | 统一 `The file does not exist!`（24B），LFI 被路径限制挡住 |
| 密保问题验证（`m=user&f=setSecurity` 设置密保后敏感操作） | 验证码接口 500，无法完成 |

### 2.5 实例状态
- 多次穿越写尝试后，`/system/tmp/<name>.txt` 开始 500，随后整站 PHP 请求全 500（空 body，`X-Powered-By: PHP/5.6.40`），nginx 静态仍 200（robots 0B、CSS 188906）；admin 登录也 500，拿不到 adminsid。
- 判定：PHP bootstrap 致命错误/实例被控制器置不可用（与 25131 同型）；`25131` 现已 ConnectError，`25338` 500 未恢复。

---

## 三、利用链评估（蝉知 7.7）

| 链 | 状态 | 说明 |
|---|---|---|
| 后台模板编辑 → 写 shell → /flag（预期解） | **受阻于 okFile** | 后台已到手，只差在 `system/tmp` 创建 `<4字母>.txt` |
| 微信设置「原始ID」路径穿越写文件 | **未验证落地** | 上传只写 `/data/wechat/<account>.jpg`，account 穿越未产生 system/tmp 文件 |
| 后台备份文件 → web 读取 | **不可达** | 备份写到 `/system/tmp/backup/`，nginx 不暴露该目录 |
| 前台 SQL 注入取凭据 | **被 WAF 拦** | 所有探测 200/12B `Bad Request!` |
| 前台 LFI（file.php） | **被路径限制** | 仅 data/upload 内文件可读 |

**结论：链的最后一步（任意写 system/tmp）在当前实例上没有打通；已确认的前置（admin/12345 → 后台会话）成立。**

---

## 四、结论与下一步

1. **已拿到**：后台 admin 会话（admin/12345）、后台素材/模板/微信/备份等端点、软 404 指纹、WAF 行为。
2. **未拿到**：`/flag`；okFile 校验文件未能写入，模板注入未能执行。
3. **实例已不可用**：25338 PHP 全 500、25131 ConnectError，需要平台重置或新端口。
4. **拿到新实例后的最短验证路径**：
   - 手工：`admin/12345` 登录 → 记录 `Set-Cookie: adminsid` → 测试微信二维码上传（account 穿越 + 真实图片）能否在 `system/tmp` 写出 `<4字母>.txt`；成功则模板 header 注入 `{!system('cat /flag')}` 读 flag；
   - TsecAgent：先修 http 工具的两点（后台登录走 `/admin.php`、301/302 响应保留 `Set-Cookie` 进 cookie jar），再跑一轮验证会话保持；
   - 若 okFile 仍不可写，转测试「后台备份 + 插件包上传」的落地路径与升级/授权接口。

## 五、证据文件
- TsecAgent 事件流：`langGraph/live25338.jsonl`、`live25338.out`、`live25338_questions.md`、`live25338_run.log`
- TsecAgent 最终报告：`langGraph/_done25338.txt`
- 方案与实现记录：`langGraph/docs/attack-surface-chain-plan.md`（C.9 P0、C.10 P1）
- 手工探测脚本：`langGraph/_m*.py`（临时，可清理）
