# 产品情报：把"识别出是什么"接上"已知怎么打"

> 用途：当 `http_surface` / 响应头 / 静态文件给出产品与版本后，用它把这些信息
> 变成**带前提的链路假设**。这里不存 exploit，只存"怎么查、怎么判断、要什么证据"。

## 1. 版本从哪来（按可靠性排序）

1. 显式声明：`generator` meta、`README.md`/`CHANGELOG.md`、`/version` 接口、静态资源带版本号。
2. 路径与文件名：`/static/<product>/<version>/`、`wp-content/plugins/<slug>/readme.txt`。
3. 行为指纹：登录页字段名、验证码实现、路由风格（`?m=&f=`、`/index.php/a/b`）、404 文案、错误码结构。
4. 报错与注释：`X-Powered-By`、debug 页、HTML 注释里的版本串。

拿到候选版本后做一次**一致性检查**：多个来源是否指向同一版本；只有单来源时把 confidence 记为 low。

## 2. 版本 → 已知链（用 `known_chain` 工具）

```
known_chain(product="chanzhi", version="7.7")
```

返回每条链的 `prereq / entry / sink / evidence / confidence`。用法：

- 先看 `prereq`：缺 admin 就先排"拿身份"的任务，而不是跳过整条链；
- 再看 `entry`：把入口和你测绘到的模块/表单对齐，确认可达；
- `evidence` 是判定标准：照着它设计请求，别用"响应不同"糊过去；
- `confidence=low` 的链只当假设，先花一条请求验证前提是否成立。

## 3. 版本对不上怎么办

- 同大版本的相邻小版本，实现往往一致：**用最小请求验证一次**，不要因为版本号差一位就否定。
- 完全对不上时，把它降级成"通用链"：模板写文件、上传后缀、安装目录、备份泄露、SQL 注入 → 后台。
- 永远优先验证"前提是否满足"（有没有后台、有没有上传、有没有安装锁），而不是先找 payload。

## 4. 白盒加速（能拿到源码时）

- 先 grep sink：`eval|system|exec|include|require|unserialize|file_put_contents|move_uploaded_file`。
- 从 sink 反查入口：谁把用户输入送到这个 sink、有没有过滤、需不需要登录。
- 只有确认"入口可达 + 过滤不足 + sink 可利用"三件事后，才写利用步骤；缺一件就先补那一件。

## 5. 输出格式（写进 target_brief）

```
profile: product=chanzhi version=7.7 framework=php evidence=README.md
known_chains: [后台模板写文件(prereq=admin), 上传后缀绕过(prereq=后台/会员)]
hypothesis: chain=后台模板写文件 prereq=admin status=blocked_by_prereq
```

`hypothesis.prereq` 非空时，本轮 tasks 的第一条必须是补这个前提的动作。
