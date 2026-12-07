## 一、测试结论

本轮对 http://node4.anna.nssnode.cn:22293/ 的渗透测试共执行 6 轮，因**轮数耗尽**而停止，未取得任何达到确认标准的漏洞。目标为蝉知企业门户系统 chanzhi 7.7（指纹已确认），站点存在全站软 404 兜底行为，路径存在性判断不可信，且登录入口受防沉迷机制限制，导致表单字段采集与普通用户会话获取受阻，SQL 注入方向（A03）经多轮测试后停滞。整体测试覆盖不完整，多条已知利用链均卡在"后台/普通用户会话"这一前提上，需甲方提供可用凭据或放开防护限制后方可继续。

## 二、攻击面地图

以下均为服务端预扫与 http_surface 归一后的确定性事实：

- **路由规模**：共 160 条路由，其中 real=98、unknown=25、soft=37；表单 2 个。
- **软 404 基线**：基线长度 len=21033，probe 返回 200/21033，与首页几乎一致。即**该站对任意路径返回兜底页，200 不等于存在，路径存在性需回抓确认**（与基线同形即视为不可信）。
- **代表性路由（GET）**：
  - /index.php?m=user&f=index [200 / 198]
  - /index.php?m=article&f=index [200 / 19914]
  - /index.php?m=book&f=index [200 / -1]
  - /index.php?m=company&f=index [200 / -1]
  - /index.php?m=forum&f=index [200 / -1]
  - /robots.txt [200 / 0]
  - /data [301 / 185]
  - /index.php?m=search&f=index [200 / -1]
  - /index.php?m=product&f=index [302 / -1]
  - /index.php?m=message&f=index [200 / -1]
  - 以及 /node_modules、/vendor、/composer.json、/.git/config、/web、/app、/include、/main、/%20/swagger-ui.html、/Swagger/ui/index、/actuator/./env、/actuator/auditLog、/actuator/auditevents 等，均返回 200/20786（与软 404 基线同形，**存在性不可信**）。
- **表单**：
  - GET /index.php?m=search&f=index，参数 words、m、f
  - GET /index.php/search/，参数 words
- **指纹**：响应头 meta Generator='chanzhi7.7 www.chanzhi.org'；config 中 router='/index.php'、requestType='PATH_INFO'（历史关键发现，标注为[无发现]级别，仅作指纹事实引用）。

## 三、场景与基础测试覆盖

- **登录认证**（testing｜LLM）
  - 已做动作：尝试获取登录表单字段、默认口令 admin/admin 一次、"admin'--" 注入绕过、采集字段名/隐藏 token、PATH_INFO 取表单字段、account 注入绕过等。
  - 结论：登录页基线因防沉迷机制（连续 5 次相似请求相似度≥85%）失败，表单字段名、隐藏 token、验证码字段尚未采集，未取得有效会话。

- **SQL 注入**（testing｜LLM，**已停滞**）
  - 已做动作：X-Forwarded-For / User-Agent 的 SLEEP(5) 时间盲注、pageID 布尔对比、XFF/UA SLEEP(5) 等。
  - 结论：四个 SQL 注入 payload 全部返回 status_code=200 / resp_len=12 / body='Bad Request!'，无 SLEEP 延迟、无 XPATH 报错回显（[疑似]级，证据不足）；A03 方向停滞。

- **后台管理**（blocked｜LLM）
  - 已做动作：探测 /index.php?m=admin&f=index、/admin/ 是否 302；未授权访问、弱口令、隐藏后台枚举、越权、deny 跳转判定、遍历 m=admin 各 f 动作、响应长度对比 deny 199B 基线、deny 反射点 XSS/CRLF 等。
  - 结论：m=admin&f=user 返回 198 字节 JS 跳转至 deny 页；m=admin&f=setting 返回 201 字节 JS 跳转至 deny 页（[疑似]级）。module 注入 <script>alert(1)</script> 与 CRLF %0d%0aSet-Cookie 均返回 'Bad Request!'，反射点未确认。方向被阻塞。

- **敏感文件**（testing｜LLM）
  - 已做动作：/.git/config、/config.php.bak、/.env 长度与软 404 基线对比；nuclei exposures/files 扫描；/data/ 301 跟随看目录列表；../config/my.php 穿越等。
  - 结论：/.git/config、/config.php.bak、/health 均返回 200/20786，与首页字节数完全一致（软 404 陷阱）；/data/ 301 跟随返回 200/len=0/server=nginx/1.14.2，无目录列表、无内容泄露；nuclei 扫描因工具+参数与历史完全一致被跳过，未获新证据（[无发现]级）。

- **文章/产品详情**（testing｜LLM）
  - 已做动作：articleID=1' 注入、productID=1 and 1=1/1=2 布尔对比等。
  - 结论：articleID 无差异；两次 EP5 fuzz 基线长度不同（20786 vs 21655），证明 productID 参数影响响应体长度、存在差异化回显通道，但当前 payload 未命中差异点（[无发现]级，仅作线索）。

- **其他方向（A02/A04/A05/A06/A08/A09/A10）**：均为 pending，未执行；其中 A05 部分探测（/data/ 301 跟随、软 404 对比）已在敏感文件场景中覆盖，但未形成独立结论。

> 说明：本报告场景均来自 LLM 判定并经服务端校验 entries；无"规则兜底识别、未经 LLM 确认"的条目需额外标注。

## 四、利用链与卡点

**chain-1（来源 llm；置信度 medium；状态：受阻）**
- 目标：搜索/文章参数注入 → 管理员凭据 → 后台会话 → 模板编辑 getshell
- 节点：
  - ❌ missing：搜索/文章参数注入（证据：E3 words=test' → 12B Bad Request；E4 articleID 无差异）
  - ❌ missing：管理员凭据
  - ❌ missing：后台会话
  - ❔ unknown：模板编辑 getshell
  - ❔ unknown：productID/orderBy 新注入面
  - ❔ unknown：productID/orderBy 时间盲注
  - ❔ unknown：deny 跳转反射点（证据：E14 module 反射 198B、E15 method 反射 201B）
  - ❔ unknown：反射 XSS/CRLF 验证
- blocked_at：**普通用户会话**（需甲方提供可用普通账号，或放开登录页防沉迷限制以便完成注册/登录）
- next：采集登录/注册表单字段并完成注册

**chain-2：后台模板编辑写文件 → 命令执行（来源 known-chain:蝉知企业门户系统 chanzhi；置信度 medium；状态：已成立）**
- 节点：
  - ❔ unknown：后台 admin 会话（identity=admin）
  - ❔ unknown：/admin.php?m=template&f=edit（或后台"模板/主题"编辑）
  - ❔ unknown：模板文件写入（PHP 内容落盘）→ 访问渲染页触发
- blocked_at：**后台 admin 会话**（需甲方提供管理员凭据）
- next：验证入口是否可达，再从已知链里找到可复用的前提

**chain-3：微信设置原始 ID 路径穿越写文件（来源 known-chain:蝉知企业门户系统 chanzhi；置信度 low；状态：已成立）**
- 节点：
  - ❔ unknown：后台 admin 会话
  - ❔ unknown：后台"微信/公众号设置"里的原始 ID 字段
  - ❔ unknown：拼接进文件路径 → 目录穿越写入
- blocked_at：**后台 admin 会话**（需甲方提供管理员凭据）
- next：验证入口是否可达，再从已知链里找到可复用的前提

> 三条链当前均无 have 节点（"已确认漏洞"区块为"无"），unknown 不得视为已具备前提。

## 五、已确认漏洞

未发现达到确认标准的漏洞。

## 六、疑似风险

1. **SQL 注入（A03）疑似存在但未确认**
   - 已有线索：四个 SQL 注入 payload 全部返回 status_code=200 / resp_len=12 / body='Bad Request!'，无 SLEEP 延迟、无 XPATH 报错；productID 参数影响响应体长度（20786 vs 21655），存在差异化回显通道。
   - 证据不足原因：payload 未命中差异点，无时间延迟、无报错回显、无布尔差异确证；'Bad Request!' 可能为 WAF/输入过滤统一拦截。
   - 建议验证：系统化测试编码（URL/双重编码）、注释（/**/、--、#）、布尔逻辑（and 1=1 / and 1=2）变体；对 productID/orderBy 做时间盲注并以无参请求为基线排除网络抖动；建立可复现基线（状态码、长度、耗时）后再做参数变异对比。

2. **后台 deny 跳转反射点（疑似 XSS/CRLF）**
   - 已有线索：m=admin&f=user 返回 198B JS 跳转、m=admin&f=setting 返回 201B JS 跳转，module/method 参数被反射进跳转 URL。
   - 证据不足原因：module 注入 <script>alert(1)</script> 与 CRLF %0d%0aSet-Cookie 均返回 'Bad Request!'，反射点未确认可利用。
   - 建议验证：对 module/method 参数做最小化 Payload 注入，通过响应内容与长度变化确认反射；尝试不同编码绕过 'Bad Request!' 过滤。

3. **登录入口受防沉迷限制（影响面）**
   - 已有线索：连续 5 次相似请求相似度≥85% 触发拦截。
   - 证据不足原因：无法采集表单字段、隐藏 token、验证码字段，无法完成登录。
   - 建议验证：放慢请求节奏、变换请求特征（IP/UA/间隔）后重试，或由甲方提供测试账号直接进入会话环节。

## 七、未覆盖范围

- **A02 加密失败**（3 用例，全部 pending）：未执行。
- **A04 不安全设计**（3 用例，全部 pending）：未执行。
- **A05 安全配置错误**（5 用例，全部 pending）：仅 /data/ 301 跟随与软 404 对比有零星覆盖，未形成独立结论。
- **A06 已知漏洞组件**（3 用例，全部 pending）：未执行。
- **A08 完整性失败**（3 用例，全部 pending）：未执行。
- **A09 日志缺失**（2 用例，全部 pending）：未执行。
- **A10 SSRF**（2 用例，全部 pending）：未执行。
- **A01 访问控制**：9 用例中 done×3、pending×5、failed×1，后台方向被阻塞。
- **A03 SQL 注入**：13 用例中 failed×6、pending×7，方向停滞。
- **阻塞点**：登录认证场景因防沉迷无法采集表单字段；后台管理与三条利用链均卡在"普通用户会话/后台 admin 会话"前提上，需甲方提供可用凭据或放开防护限制。

## 八、修复建议

**针对[已确认]漏洞**：无（本轮未发现达到确认标准的漏洞）。

**针对[疑似]风险（进一步验证建议）**：
- SQL 注入：建议甲方配合在测试窗口内对 productID/orderBy 做时间盲注与布尔对比的系统化验证，并确认是否存在 WAF 统一拦截（'Bad Request!' 是否为拦截页），以便区分"过滤严格"与"无注入点"。
- deny 跳转反射点：建议对 module/method 参数做编码绕过后的最小化 Payload 注入，确认反射型 XSS/CRLF 是否可利用；若确认可利用，修复方向为对跳转 URL 中的参数做 HTML 实体编码与换行符过滤。
- 登录防沉迷：建议在测试环境放开相似请求限制或提供测试账号，以便完成表单字段采集与会话获取，进而推进 chain-1/2/3 的前提验证。

**通用加固建议（基于已确认的站点事实）**：
- 软 404 兜底页导致路径存在性不可信，建议对不存在的路径返回真实 404，避免掩盖真实路由与敏感文件探测结果。
- 建议对 /data 等 301 目录做访问控制，避免目录遍历风险。
- 蝉知 7.7 属已知存在后台模板编辑写文件、微信原始 ID 路径穿越等利用链的版本，建议升级至官方最新版本，并对后台模板/主题编辑、微信设置等高风险功能做权限与输入双重校验。