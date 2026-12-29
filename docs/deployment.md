# 部署

本指南使用示例账号和占位地址。自动验收使用模拟服务；接入真实服务后，按第 8 节核对实际提供方的行为。

## 1. 部署安全边界

Gateway 的全部安全性建立在一条前提上：**Agent 不能读、不能改、不能重启 Gateway 所在的环境。**
部署应满足以下条件：

- Agent 在 Gateway 主机上没有 shell、SSH、root，也不在 `docker` 组；
- Agent 不能通过任何部署通道修改 Gateway 的配置、镜像、Compose 文件或环境变量；
- Agent 读不到 Gateway 的数据目录（`config/`、`secrets/`、`key/`、`state/`），也读不到它们的备份；
- Agent 只能通过网络访问 Gateway 的端口，访问不到上游 Connector 和上游凭据；
- 个人 Token 不存放在其他 Agent 能读到的地方（见 [design.md](design.md) 第 5 节）；
- 审批用的 Passkey 所在的设备（手机、你自己的电脑）不受 Agent 控制，登记 Passkey 的链接不经过 Agent 能读到的渠道。

Docker 容器不是这里的安全边界。Compose 文件里的非 root、只读根文件系统、去掉 capabilities，
限制进程权限，不限制主机管理员。

能改 `gateway.yaml` 或 `state/approvals.sqlite` 的人可以绕过审批，能读 `key/` 和 `secrets/` 的人拿得到全部上游凭据。

## 2. 部署环境

| 位置 | 评价 |
|---|---|
| 独立主机或虚拟机 | Agent 无登录与管理权限，网络只开放网关入口 |
| 共享容器主机 | Agent 无主机、容器运行时或部署管理权限，不能读取数据卷与备份 |
| Agent 可管理的开发环境 | 仅用于模拟账号测试，不放置真实服务凭据 |

## 3. 安装（Docker Compose）

> 容器验收覆盖镜像构建、管理命令、健康检查、非 root 运行、只读挂载、缺失密钥拒绝启动、
> 审批状态跨重启保留和连接器恢复。具体平台结果以对应版本的验收报告为准。

在 Gateway 主机上，由人执行：

```sh
git clone https://github.com/gregwym/agent-gateway && cd agent-gateway/deploy

mkdir -p data/config data/secrets data/key data/state
cp gateway.web.example.yaml data/config/gateway.yaml          # 网页首次设置；主机账号示例见第 5 节
sudo chown -R 10001:10001 data && sudo chmod -R go-rwx data   # Linux 主机；macOS 上的 Colima / Docker Desktop 不需要 chown

# 使用 CI 发布的镜像（见下文），不在本机构建
echo "AGW_IMAGE=ghcr.io/gregwym/agent-gateway:<版本>-<commit>" >> .env
echo "AGW_BROWSER_IMAGE=ghcr.io/gregwym/agent-gateway-browser:<版本>-<commit>" >> .env
docker compose pull
```

**镜像由 CI 构建。** `master` 上每个通过验收的 commit 都会发布一对镜像（amd64 与 arm64），tag 为
`<pyproject 版本>-<commit 前 12 位>`，例如 `0.19.5-e12687a40e83`。tag 和 commit 一一对应，不会被覆盖。
两个固定 tag 都发布后，CI 再把两个镜像的 `latest` 指向它们，所以 `latest` 是最近一次发布成功的 `master` commit；
按需更新的主机可以用它（见第 12 节）。对应 Actions 运行的摘要里列出了这四个镜像名和各自的索引摘要。
`deploy/` 用和镜像同一个 commit 的版本。
用 `docker compose up --no-build` 启动已拉取的镜像。不设这两个变量时 Compose 退回本机构建
（`docker compose build`），只用于开发。

然后按顺序：

1. **编辑 `data/config/gateway.yaml`**：principals、connections、tools、policy。
2. **给每个 Agent 发一个 Token**：`docker compose run --rm admin token`，把哈希填进 `clients[].token_sha256`，
   Token 本身交给对应的 Agent。Gateway 不保存 Token，丢了就重新生成。
3. **创建主密钥**：`docker compose run --rm admin secret init`。立刻把 `data/key/master.key` 的内容抄进密码管理器。
4. **录入上游凭据**：`docker compose run --rm admin secret set <名字>`，值从提示符输入，不经过命令行参数。
5. **审阅工具定义**：`docker compose run --rm admin lock`。它会打印配置里引用的每个上游工具的完整定义。
   工具描述是会被 Agent 当作指令读的文本，要像审代码一样读一遍。确认后 `lock --write`。
6. **检查**：`docker compose run --rm admin check`，输出每个 principal 能调用什么。逐行核对。
7. **启动**：`AGW_BIND=<本机 Tailscale IP> docker compose up -d --no-build`（可以把 `AGW_BIND` 写进 `deploy/.env`）。

不用 Docker 时，在仓库目录里 `pip install '.[connectors]'` 后直接用 `agw` 命令，步骤相同；用一个专用的系统用户运行，
数据目录权限 `0700`。这个项目没有发布到 PyPI，不要按名字从 PyPI 安装。

## 4. 网络

- 端口只发布在 **一个地址** 上：本机的 Tailscale IP，或 `127.0.0.1` 再由 `tailscale serve` 提供 HTTPS。不要发布到 `0.0.0.0`。
- 用 Tailscale ACL 限制谁能连。只放行 Agent 所在节点到 Gateway 端口，不给任何到 Gateway 主机的 SSH：

  ```json
  { "grants": [ { "src": ["tag:agent"], "dst": ["tag:agent-gateway"], "ip": ["tcp:8080"] } ] }
  ```

- Gateway 以主机名被访问时，设置 `server.allowed_hosts`（如 `["agent-gateway.your-tailnet.ts.net:8080"]`），
  开启 `/mcp` 的 Host 头校验并拒绝带 `Origin` 的浏览器请求（防 DNS rebinding）。填的值必须和客户端实际发来的 Host 头一致，
  包括端口；填错的表现是所有 `/mcp` 请求都被拒绝。
- Gateway 不需要入站公网访问。出站只需要到各上游服务（`imap.mail.me.com:993`、`caldav.icloud.com` 及其跳转到的
  `*.icloud.com` 主机、`smtp.mail.me.com:587`、`gmail.googleapis.com`、`oauth2.googleapis.com`）。

**启用审批时需要 HTTPS。** 浏览器只在 HTTPS 页面（或 `http://localhost`）上允许使用 Passkey。Gateway 自己不做 TLS，
由 Tailscale 提供证书是最省事的办法：

```sh
AGW_BIND=127.0.0.1 docker compose up -d
tailscale serve --bg --https=443 http://127.0.0.1:8080     # 以你的 Tailscale 版本的 `tailscale serve --help` 为准
```

这样 Agent 和人都通过 `https://<主机名>.<tailnet>.ts.net` 访问（MCP 地址是 `https://…/mcp`），
`approvals.origin` 和 `server.allowed_hosts` 都填这个主机名（443 端口不带端口号）。需要在 Tailscale 管理后台开启
MagicDNS 和 HTTPS 证书；ACL 里放行的端口相应改成 `tcp:443`。经过 `tailscale serve` 之后，审计日志里的 `remote`
通常是本机地址；部署后应核对实际审计来源字段。

## 5. 接入真实账号

[gateway.household.example.yaml](../deploy/gateway.household.example.yaml) 是多个独立成员账号使用邮件、日历和 Gmail 的示例配置。复制成 `data/config/gateway.yaml`，把所有大写的占位值换掉。它引用 7 个 secret，下面逐个说明怎么得到。
全部录入后才能 `lock`：`lock` 会启动每个 Connector 列出工具，缺 secret 时启动不了。Connector 在第一次被调用时才登录上游，
所以凭据是否正确要到第一次调用才知道。

**只读的真实范围**（详见 [design.md](design.md) 7.3）：Gmail 选择只读时，Token 由 Google 强制只读。iCloud 的 App 专用密码
**没有只读版本**，它能收发邮件、改日历；只读靠 Gateway 仅开放已审阅的读取工具，读取工具使用 `EXAMINE` 和 `BODY.PEEK`，密码只存在 Gateway 主机上。

### 5.1 iCloud 邮件

1. 每个人登录 [account.apple.com](https://account.apple.com) →「登录与安全」→「App 专用密码」，生成一个，命名如
   `agent-gateway mail`。需要账号已开启双重认证。邮件和日历各生成一个，这样可以单独吊销。
2. 录入：`docker compose run --rm admin secret set icloud_mail_password_a`（B 同理）。
3. 配置里的 `IMAP_USERNAME` 填 iCloud 邮箱地址。Apple 的说明是用户名通常为地址中 `@` 之前的部分，
   必要时使用完整地址，以账号实际登录结果为准。登录被拒绝后 Connector 会暂停 60 秒再试，避免连续失败锁账号。

「隐藏邮件地址」和「通过 Apple 登录」转发的邮件应从实际接收邮箱读取，按收件地址搜索用 `to` 参数；
`get_message` 返回 `Delivered-To`、`To`、`Reply-To` 等头，可以看出是哪个中转地址收的。

从 0.5 起，**一个邮箱只有一个 connection**，同时包含 IMAP 收取／整理和 SMTP 发信，保存一次 App 专用密码。
网页服务名称为「Mail / 邮箱 (iCloud, IMAP + SMTP)」。iCloud 默认 IMAP 993，SMTP `smtp.mail.me.com:587` + STARTTLS；
SMTP 使用完整邮箱地址，IMAP 用户名只有本地部分时自动补 `@icloud.com`。可填写 SMTP 用户名覆盖值及发件邮箱。
其他邮件服务填写其 SMTP 服务器；留空可以关闭发信。支持 TLS 465 或 STARTTLS，不支持明文 SMTP。
「验证连接」只列出邮箱并验证已配置的 SMTP 登录，不发邮件。

新建连接会显式保存 SMTP 登录名；编辑已有连接时，即使只改发件地址（From），也保留原来实际使用的
SMTP 登录名。未编辑的旧连接仍沿用原有回退。凭据配置覆盖身份时保留覆盖引用，管理页标为未核实；
发信审批页从实际连接器读取有效 From。

**已发送副本**：每封发出的邮件都会在服务器的「已发送」里保留一份，无需设置。发信时先把邮件原文暂存到
`state/audit/connectors/<连接>/`（目录 `0700`、文件 `0600`），约两分钟后后台在「已发送」里按 Message-ID 查找：
Gmail、Outlook 等会自己存的服务器此时已经存好，网关不再重复；没有才 APPEND 一份（标为已读，带上 Bcc 行，和邮件客户端一样）。
存好后删除暂存文件；失败则每分钟重试，连接器重启后继续。`send_message` 不等这一步，返回 `sent_copy: pending`。
没有标记为 `\Sent` 的文件夹时依次尝试 `Sent`、`Sent Messages`、`Sent Items` 等名称，再不行就新建 `Sent`。
SMTP 在发送正文之前断开为 `failed`（肯定没发出，可以重试）；发送正文时断开为 `unknown`，按已发出处理并保留副本。
删除连接时一并删除它的暂存目录。

已有连接升级：权限或连接器卡片会提示尚未登记的新工具，点击 **审阅新工具 → 应用连接器** 即可保留原服务器设置及凭据引用并补齐工具。
也可使用 **连接器 → 编辑并审阅 → 预览工具 → 应用连接器**。然后在 **权限** 为 Agent 保存连接权限。
原有工具名称、固定参数和权限保留；新增工具默认无权限，读写审批分别可选「每次审批」或「不审批」。
不需要重新输入已保存的密码，也不需要新增第二个 SMTP connection。

新增工具后缀及用法：

| 后缀 | 用法 |
|---|---|
| `_list` | `list_messages`，按邮箱及过滤条件建立 UID 快照；后续只传 `next_cursor`，直到为 null。每页最多 100 条，删除项也返回结果 |
| `_get_batch` | `get_messages`，传 `mailbox`、`uidvalidity` 和最多 50 个 `uids`；每封独立结果，正文分段用 `next_offset` |
| `_set_state` | `set_message_state`，`read: true/false` 标记已读／未读，`starred: true/false` 加星／取消加星；保留其他标志 |
| `_move` / `_archive` / `_trash` | 移动／归档／移入废纸篓，批量输入同上。归档和废纸篓优先用服务端特殊文件夹；无法唯一识别时明确填写 `destination` |
| `_send` | `send_message`，`to` 数组、`subject`、`text`，可选 `cc`、`bcc`、`html`；发件地址来自连接设置 |

`uidvalidity` 从 `_list`、`search_messages` 或 `get_message` 获取；邮箱 UID 世代变化时拒绝操作，需重新列出。
分页快照有效期最多一小时，连接进程重启即失效；遍历起点之后的新邮件需重新列出。
最多 16 份活动快照、合计一百万 UID；超限会明确报错，可用互不重叠的 `since` / `before` 日期范围遍历。
批量读取最多取 40 MB 原始邮件，并限制响应大小；超限项明确提示缩小批次或正文片段，不会悄悄省略。
批量结果逐封为 `success`、`error`、`unknown` 或 `not_attempted`；时间预算耗尽时剩余项标为未执行。
服务器中途断线不会自动重放写入；`unknown` 先核对当前状态再决定重试。移动回退使用 UIDPLUS，绝不清除未选中的已删除邮件。
SMTP 返回每个收件人的 `accepted`／`rejected`／`unknown`，accepted 仅指服务器接收提交。
发信支持文本／HTML 和普通文件附件；SMTP 的「已发送」按上文延迟核对补存，Gmail 由服务商保存。
发信内容和收件人均绑定到一次审批。

#### SMTP 与 Gmail 共用的发信和回复

`attachments` 默认 `[]`，每项必填 `filename` 和 `content_base64`，其中 `filename` 非空；
可选 `content_type` 默认 `application/octet-stream`。空文件使用空 Base64 字符串。
例如 `{"filename":"note.txt","content_base64":"aGVsbG8=","content_type":"text/plain; charset=utf-8"}`。
在发起者本机用代码读取和编码文件，再直接放入 MCP 参数；不要让模型抄写编码，也不要传本机路径或下载 URL。
文件名只作为邮件元数据，不能指定网关路径。没有固定件数、文件名长度或原件大小档位。

合法 MIME 参数保留，`name` 统一使用 `filename`。`message/*` 和 `multipart/*` 声明的文件
以 `application/octet-stream` 附上原字节。所有文件都是 `Content-Disposition: attachment`。
审批页列出声明类型、实际发送类型、字节数和 SHA-256，不显示编码、渲染或下载文件。
完整附件参数仍绑定到原审批与操作键，并暂存在原审批库；拒绝、撤回、领取执行或原过期清理会清空参数。
SMTP 的 Sent 暂存也包含附件，长期补存失败时没有固定最长保留期。

`/mcp` 全部请求的 JSON 请求体上限为 64 MiB，超过返回 HTTP 413，不截断文件。
Gmail 有附件时使用官方 multipart media 上传，最终 MIME 最多 35 MiB；无附件保留原 raw JSON 路径。
SMTP 和账号服务商仍可按自己的整封邮件额度或文件规则拒收。
仅附件发送的上游预算至少 900 秒（原配置更长则沿用），Gmail 数据读写、SMTP DATA 与 Sent APPEND
的空闲超时为 600 秒；连接、认证和其他调用沿用原值。超时后结果未知时不能自动重发。

发新信使用 `to`、`subject`、`text`；回复使用 `reply_source`、`text`，不传 `to` 或 `subject`。
两种模式都可传 `cc`、`bcc`、`html`、`attachments`。合计最多 50 个不同收件人，主题最多 998 字符，
`text` 和 `html` 各最多 200000 字符。正文必须提供，可以为空。

- IMAP 的 `reply_source`：`{"mailbox":"INBOX","uidvalidity":123,"uid":456,"message_id":"<original@example.test>"}`。
  `mailbox` 默认 `INBOX`；其余值从实际原信读取，上述数值仅为示例。
- Gmail 的 `reply_source`：`{"id":"a1","message_id":"<original@example.test>"}`，同样从实际原信读取。
  网关另外读取并绑定 Gmail 原生 `threadId`。

回复收件人优先采用原信的 `Reply-To`，没有该头时采用 `From`。只支持一个合法回复地址；
空值、畸形或多个地址会中止。主题沿用原件，自动加入 `In-Reply-To` 和 `References`；Gmail 同时提交
原生 `threadId`。Agent 必须已有无需审批的原信读取权限，且原件在允许的文件夹或标签内。
带固定或受限 `to` 的工具不能用回复模式绕过限制。

回复默认两个选项：`reply_all=true`（回复全部）和 `quote=true`（引用原信正文），只对带 `reply_source`
的回复生效，新邮件传了也不起作用。回复全部时，To 是回复地址（Reply-To 优先，否则 From）加原信 To，
Cc 是原信 Cc 加调用方另加的 `cc`，Bcc 只来自调用方的 `bcc`。发件地址、邮箱登录地址和连接上配置的
`mailbox_email`、`mailbox_aliases` 不进入自动收件人，地址比较不分大小写；调用方在 `cc`/`bcc` 明写的
自己的地址保留。同一地址只出现一次，按 To、Cc、Bcc 的先后保留。回复自己发出的信时去掉自己；
去掉后 To 空而 Cc 有人就把 Cc 移到 To，两者都空则仍只发原来的回复地址。原信 To/Cc 里解析不出地址的项
跳过，审批页注明跳过了几项。`hide_my_email=true` 始终只回原来的中转地址，不自动加入原信其他收件人。
工具的 `cc` 被管理员固定或限定时不自动加原信的人，照旧只回一人，审批页注明；`to` 固定或受限仍拒绝回复。
自动汇总后总收件人超过 50 个时拒绝，错误提示可用 `reply_all=false`。

引用在准备时读取原信文字版（只有 HTML 时转成文字），放在调用方 `text` 后空一行，接
`On <原信 Date>, <原信 From> wrote:` 和每行加 `> ` 的原文，最多 200,000 字符，超过时截断并在末尾写
`[Quoted message truncated]`，不占调用方正文额度。调用方给了 `html` 时，HTML 版末尾也用转义文字放进
`<blockquote>`；不复制原信 HTML、样式、内嵌图片或附件。原信没有可读文字时照常发送、不加引用，审批页注明。
原信读取沿用现有邮件大小上限；IMAP 只用 `BODY.PEEK` 取文字部分，不标已读，也不下载大附件。读不到正文或
连不上时以 `mail_prepare_failed` 中止，不会悄悄发送没有引用的回复。回复全部、引用段和两个选项的实际取值
都进入准备结果和审批绑定；执行前重读原件，原件、自己的地址清单或算出的结果变化就停止并返回
`reply_source_changed`，不发送。

同一个审批页展示真实 From、最终 To/Cc/Bcc、主题、保留换行的调用方正文，紧接着完整显示标明「引用的原文」
的引用段（超过 2000 字符时可折叠），以及跳过收件人、Hide My Email、受限 Cc 或无正文等说明；HTML 仅显示源码。
引用段属于原信内容，保存期限和清理跟审批里的正文一致，不进入审计日志、错误信息和发送回执。
执行后区分服务器受理、部分拒收、拒绝发送、确认未发送和结果未知。受理不等于送达，
Sent 副本另列状态；结果未知或副本待存时不要自动重发。详细回执复用现有内存结果缓存，
过期或进程重启后可能不可用；固定结果状态仍保留，正文和原始预览按原规则清除。
旧待审请求升级后可能失效，需要重新提交。真实 Apple 中继的投递、别名发件许可仍需在获准样本上实测。

### 5.2 iCloud 日历

1. 同样生成一个 App 专用密码，`secret set icloud_calendar_password_a`。
2. `CALDAV_USERNAME` 填 Apple ID（登录 Apple 账号用的邮箱，可能不是 `@icloud.com` 地址），
   `CALDAV_TIMEZONE` 填你们的 IANA 时区（如 `America/Los_Angeles`），不带时区的时间参数按它解释。
3. **家庭日历**：示例把 A 账号里的家庭日历单独暴露给共享 Agent 和 B，日历 id 是固定参数（`pin`），Agent 改不了。
   id 要启动后才能查到：先带着占位值启动，用 A 的 Token 调一次 `a_calendar_list`（命令见第 8 节），
   把家庭日历的 `id` 填进两处 `FAMILY_CALENDAR_ID`，`check` 后重启。在那之前这两个工具只会回答 `No such calendar.`。

不需要改变现有的 iCloud 账号结构：每个人用自己的 Apple ID 和自己的密码，Gateway 里是两条互不相通的连接。

### 5.3 Gmail

Google 的控制台界面经常改版，下面按要做的事写，不按菜单名写。

1. 在 [Google Cloud Console](https://console.cloud.google.com) 建一个项目，启用 **Gmail API**。
2. 配置 OAuth 同意屏幕：用户类型「外部」。**发布状态要改成「In production」**：停在「Testing」时 Google 会在 7 天后让
   refresh token 失效。`gmail.readonly` 是受限 scope，不提交验证的话授权页会显示「未经验证的应用」警告，对自用的两个账号可以接受。
   （应按当前提供方要求核对应用发布状态；如使用 Testing 模式，需要将授权账号列为测试用户并处理授权到期。）
3. 创建 OAuth 客户端，类型 **「桌面应用」**，下载 JSON（下面叫 `client_secret.json`）。
4. 把 client id 填进配置的 `GMAIL_CLIENT_ID`，把 client secret 存进 secret store：

   ```sh
   python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["installed"]["client_secret"])' client_secret.json \
     | docker compose run --rm -T admin secret set gmail_client_secret
   ```

5. 每个人在一台有浏览器的电脑上各做一次授权。在仓库目录里：

   ```sh
   python3 -m venv .venv && . .venv/bin/activate && pip install '.[gmail-auth]'
   python -m agent_gateway.connectors.gmail_auth client_secret.json \
     | docker compose -f deploy/docker-compose.yml run --rm -T admin secret set gmail_token_a
   ```

   浏览器会打开 Google 的授权页，用**那个人自己的** Google 账号登录并同意。Token 只走管道，不显示在屏幕上；
   Google 给的权限不是恰好 `gmail.readonly` 时不输出任何东西。Gateway 在另一台机器上时，把管道的后半段换成
   `ssh <Gateway 主机> 'cd agent-gateway/deploy && docker compose run --rm -T admin secret set gmail_token_a'`。
6. 用完后删掉 `client_secret.json`。

多个账号可以共用一个 OAuth 客户端，每个账号独立授权并保存 Token（`gmail_token_a`、`gmail_token_b`）。

### 5.4 新邮件通知（可选）

让 Agent 在新邮件到达后不久收到通知，而不是自己定时轮询。设计见 [design.md](design.md) 7.8。只对自带的 Gmail 和 IMAP 连接有效。

**在管理页配置 webhook。** 准备接收方的 HTTPS 地址和签名密钥，然后在网关管理页选择「设置 → 新邮件通知 → 添加 webhook」。
地址可以是公网或网关可达的自托管内网服务，证书须可信；查询参数连同编码按保存的地址发送。
默认 INFO 请求日志在写出前移除 webhook 地址的查询参数，实际发送地址不变。
不支持明文 HTTP、URL 口令或 fragment，也不跟随重定向。
填写地址、签名密钥和事件类型，用管理员 Passkey 确认保存。可先不选邮箱，保存后点目标旁的「测试」，再用 Passkey 确认发送。
测试使用已保存的地址、密钥和事件类型，`data` 为 `{"test": true}`，页面显示 HTTP 状态或连接失败。测试不含真实邮箱或邮件信息，
不进入通知队列，也不自动重试；接收方可能实际执行一次流程。
勾选邮箱并保存后开始新邮件通知。每个 webhook 可以勾选多个邮箱，每个邮箱也可以订阅多个 webhook。
修改密钥时保留同一个地址。更换地址必须录入该地址的签名密钥。取消勾选会取消该邮箱发往这个 webhook 的待发通知。
通知目标、签名密钥和邮箱绑定保存在网页管理的加密状态里。主机 YAML 不再接受 `mail_events`。
游标和待发队列保存在连接状态目录的 `mail-events-web.json`，每个绑定单独重试。

成员和连接都在管理页直接改名。邮件游标、待发通知和待补的已发送副本使用不随名称变化的账号目录，
改名后继续使用；通知中的 `mailbox` 为新连接 ID。接收方如果按连接 ID 过滤通知，需要同步它的匹配名称。
换成另一个邮箱时从换账号时开始，旧邮箱的未发通知作废。
删除连接即停止它的通知，并移除网页上的邮箱绑定。

### 5.5 收尾

```sh
docker compose run --rm admin lock          # 读一遍 24 个工具的定义
docker compose run --rm admin lock --write
docker compose run --rm admin check         # 核对：household 只有 family_calendar_* 两个工具
docker compose up -d
```

启动后按第 8 节验证账号访问。

## 6. 审批

自带邮件连接已经支持写入。读取和写入都可以配置为无需审批或每次审批；本节适用于所有 `approval_required` 工具。
模拟审批流程由 `tests/fixtures/demo_connector.py` 覆盖，不操作真实账号。
产品范围与接入状态见 [requirements.md](requirements.md)。

**启用**：配置里加

```yaml
approvals:
  origin: https://gateway.your-tailnet.ts.net   # 人在浏览器地址栏里看到的那个地址，必须是 https（本机试用可以是 http://localhost:8080）
  store: ../state/approvals.sqlite
```

`origin` 写错的表现是审批页能打开，但点批准时报 `wrong_origin`。Passkey 由浏览器绑定在这个主机名上，
**以后改主机名，所有人都要重新登记。**

**登记 Passkey**（每个人一次，可以登记多个设备，每人最多 8 个）：

已启用网页管理时，添加成员后点「生成通行密钥链接」；已有成员可点「获取通行密钥链接」。管理员用 Passkey 确认后，复制链接私下发给本人。主机侧 CLI 的等价入口：

```sh
docker compose run --rm admin approval enroll person_a
```

链接 15 分钟内有效，只能使用一次。**持有链接的人可以为该成员登记通行密钥**，所以把链接通过私下渠道
（AirDrop、当面、端到端加密的私聊）交给本人，不要贴进任何 Agent 读得到的对话。打开后按浏览器提示创建 Passkey
（需要生物识别或设备密码）。

**一次审批**：调用 `gateway_call_tool` 时，为这次操作生成一个 `idempotency_key`（如 UUID）。审批人核对
`approval_url` 中的参数并用 Passkey 批准，Gateway 自动执行一次。用同一个 key 查询状态和结果。
发起新审批时，可在 `gateway_call_tool` 的顶层传 `approval_ttl_seconds`，单位为秒。
比如 Gmail 或 iCloud 归档可传 `86400`，等候批准 24 小时。省略时沿用 `approvals.request_ttl_seconds`，默认 1 小时。
自选时长至少 60 秒。网关进程用 `AGW_APPROVAL_TTL_MAX_SECONDS` 环境变量设置上限，缺省为 86400 秒。
用 Docker Compose 部署时，在 `services.gateway.environment` 下添加 `AGW_APPROVAL_TTL_MAX_SECONDS: "172800"`，可将上限设为 48 小时。
工具列表公布当前上限。超出上限的新请求会报错。改上限或以原 key 重试时，已有审批沿用原截止时间。
依赖暂存 OAuth 凭据的申请中，如果显式指定时长，候批截止时间最晚为暂存凭据的到期时间。
提交和查询都可用 `wait_seconds` 限制单次等待；默认最多等 20 秒，上限 25 秒。`background: true` 立即返回。
原始结果最多在内存中保留 10 分钟。已执行请求的状态和操作键从执行完成起保留 `audit.retention_days` 天，可跨重启查询。
支持 MCP Tasks 和 URL elicitation 的客户端也可以跟踪原调用。遇到响应超时，继续使用原 key；
如果执行状态未知，先核对上游。

### 本地后台等待

在 Agent 的电脑上安装本仓库的固定发布提交，Python 至少 3.11。无需网关主机的配置文件或数据目录。
使用独立虚拟环境，例如 `~/.local/share/agent-gateway-cli/venv`；从该环境的 `bin/agw` 运行客户端。
项目不在 PyPI 发布，不按同名包安装。

```sh
agw status --wait \
  --url https://gateway.example.ts.net/mcp \
  --token-file '/私密存储返回的文件路径' \
  -- '原 idempotency_key'
```

`--url` 和 `--token-file` 必填。URL 使用网关的 HTTPS MCP 地址，不带用户名、密码、查询参数或片段。
HTTP 仅供 loopback 隔离测试；客户端拒绝重定向且不读取环境代理。原 key 为 1–128 个英文字母、数字或 `._~-` 字符。
所有选项放在 `--` 前，原 key 放在它后面；网关生成的 key 可能以 `-` 开头，`--` 使它按原值读取。
不要把审批链接、别的 Agent 的申请号或新生成的 key 当作原 key。

令牌必须与原 MCP 调用使用的 Agent token 相同，同一成员的其他 Agent token 不能查询。
在 OpenBot 中，先查调用助手已有的安全引用；没有时，由该助手用安全 API Key 卡请求 `AGW_AGENT_TOKEN`，
选择「仅此助手」。只把安全卡返回的私密文件路径传给 `--token-file`，不把 token 放进聊天、命令行或结果日志。
有安全备份时直接填原值，现有 MCP Header 无需修改。
没有备份时，由管理员在原身份在途操作结案后轮换该 Agent 的 token，并在安全入口同步原 MCP Header 与 API Key。
轮换后旧 token 立即失效，新 token 不能读取绑定旧 token 的申请；不要混用其他身份。
本地脚本持有的是该 Agent 的完整 token，仍能使用该身份原有的权限，业务写入审批继续生效。

省略 `--wait` 时只取一次快照。带 `--wait` 时，命令在本地进程中等待排队、候批、获批和执行中状态，
直到成功、拒绝、失败、取消、过期或执行结果不确定。每轮查询最多等 20 秒，单个网络请求上限 30 秒；
没有客户端总时限，网关原审批截止时间仍生效。Google 另需确认时沿用原审批页面完成确认，命令继续等同一申请。
命令退出不会取消或重新提交业务操作。

标准输出是网关响应的 JSON，包含原状态、说明和可用的业务结果。退出码：

| 退出码 | 含义 |
|---|---|
| 0 | 业务成功，或未指定 `--wait` 时成功取得活跃状态快照 |
| 1 | 拒绝、失败、取消、过期或执行结果不确定，具体状态见 JSON |
| 2 | 参数、凭据、归属、网络或协议错误，业务可能仍在继续 |

查询错误后只能用原 key 再查，不能据此重提写入；`execution_unknown` 先核对上游。
业务原输出仍受 10 分钟、总计 16 MiB 的内存缓存限制，也可能因网关重启或配置版本变化而不可用。
客户端保留网关的不可用说明和最终状态，不补跑操作。

OpenBot 已启用本地脚本时，用宿主提供的后台完成通知包装此命令。
先开等待，再启动独立后台进程；成功或失败都调用完成通知，附退出码和私密结果文件路径。
发出审批链接后即可结束助手这一轮，不再用模型循环查询，也不设定时任务等到审批到期才查。
OpenBot 的等待 ID 与回调凭据由宿主管理，不传给网关；结果文件按私密文件保存，避免把业务正文放进通知载荷。

### 审批管理

连接的 `approver` 可选同群组的一位成员或群组内任意成员；未设置时默认 owner。选择群组时，其中任意成员可批准，
无需全员批准；owner 本身不授予其他 Agent 工具权限。
Google Drive、Docs、Sheets 连接即使在网关侧无需审批，Google 要求的逐次确认也由该审批人用 Passkey 处理；
审批人都没有登记 Passkey 时调用不执行，审计原因为 `approval:no_approver_enrolled`。

**管理**：

| 命令（前面加 `docker compose run --rm admin`） | 作用 |
|---|---|
| `approval requests` | 列出近期请求及其状态、谁批的、执行结果 |
| `approval cancel -- <请求 id>` | 撤销一个已批准但还没用掉的请求；`--` 防止以连字符开头的 ID 被当作选项 |
| `approval passkeys` | 列出已登记的 Passkey |
| `approval forget <Passkey id>` | 删除一个 Passkey（设备丢了就做这个） |

没有 `approvals:` 一节，或者没有符合当前审批人设置的已登记 Passkey 时，`approval_required` 的调用不会执行。
待处理请求的参数明文存在 `approvals.sqlite` 里，请求结束（执行、拒绝、撤销、过期）时清除。

## 8. 验收

### 8.1 模拟验收（不需要真实账号）

在仓库的虚拟环境中运行：

```sh
pip install -e '.[dev,browser-tests]'
python -m playwright install chromium
python scripts/acceptance.py --docker
```

所有数据都是一次性的测试数据。邮件对接本地 pymap（TLS），日历对接 Radicale，Gmail 对接仿 Google 的
OAuth/API 服务。审批页面在真实 Chromium 中通过虚拟认证器
完成注册、批准、拒绝、撤回及一次性执行。容器测试使用独立临时卷，验证权限隔离、重启后的审批状态和故障恢复，
结束时删除测试容器与卷，不操作现有部署。

`run/acceptance/report.json` 记录源码指纹、各项退出码和测试统计；同目录保存 JUnit、日志及浏览器截图。
没有 Docker 时去掉 `--docker`，报告会明确该次不包含容器验收。

### 8.2 真实服务的可选验收

下面是以后使用真实账号时的检查清单，不属于模拟验收的通过条件。

自动验收只对本地替身（pymap、Radicale、仿 Google 的本地服务、软件 Passkey）执行。
验证可以在最终主机上做；想先快速试一遍，也可以在你自己的电脑（不是 Agent 所在的机器）上不用 Docker 跑：
`pip install -e '.[connectors,gmail-auth]'`，配置放在 `run/config/`，命令去掉 `docker compose run --rm admin` 前缀换成 `agw`。
试完把 `run/` 整个删掉。

准备一个调用工具的函数（需要 `curl` 和 `jq`）：

```sh
export AGW_URL=http://127.0.0.1:8080/mcp      # 或 https://<主机名>/mcp
call() {  # call <token> <tool> '<JSON 参数>'
  curl -s "$AGW_URL" -H "Authorization: Bearer $1" -H "Content-Type: application/json" \
    -H "Accept: application/json, text/event-stream" \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"$2\",\"arguments\":$3}}" \
    | jq '.result // .error'
}
tools() { curl -s "$AGW_URL" -H "Authorization: Bearer $1" -H "Content-Type: application/json" \
    -H "Accept: application/json, text/event-stream" -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | jq -r '.result.tools[].name'; }
```

`$A`、`$B`、`$H` 是 person_a、person_b、household 三个 client 的 Token。

默认使用三个连接器入口。先搜索工具，再选择有权限的连接，最后调用：

```sh
call "$A" gateway_search_tools '{"query":"mail"}'
call "$A" gateway_search_connections '{"tool":"mail_list_messages"}'
# connection 使用上一步实际返回的 ID；参数采用它的 inputSchema。
call "$A" gateway_call_tool '{"idempotency_key":"af1bcf8c-22af-4721-bf2e-90dcd82d6f3e","tool":"mail_list_messages","connection":"my_mail","arguments":{"limit":25}}'
```

工具搜索支持 connection 筛选，连接搜索支持 tool 筛选；两者都支持 query、offset、limit，跟随 next_offset 完整遍历。
两个邮箱连接会共用 `mail_list_messages` 等工具名，授权和审批仍按实际连接分别检查。
升级后刷新一次 MCP 清单（或新建会话），即可发现审批查询和 Passkey 登记工具。
之后连接器或授权变化通过搜索即可看到。没有业务授权时，搜索结果为空。
下面旧的前缀工具名调用仍兼容；如需复现旧的完整 tools/list 清单，在 YAML 中设置 `server.tool_discovery: all`。

标准内置连接器的能力随网关版本自动同步，无需修数据库或逐个更新连接。新能力默认未授权；
请在 Permissions 中选择 Agent 的连接权限，分别决定读取和写入是否逐次审批。
权限修改不会重启未改变的连接器；请求响应丢失时，网页会读取最新设置确认保存结果，不自动重复提交。

**Phase 2**

| # | 验收项 | 怎么验 | 预期 |
|---|---|---|---|
| 1 | 搜索和读取真实邮件 | `call $A a_mail_search '{"from":"<某个发件人>","since":"2026-10-01"}'`，再 `call $A a_mail_get '{"uid":<上一步的 uid>}'`；Gmail：`call $A a_gmail_search '{"query":"from:<某人> newer_than:30d"}'`，`call $A a_gmail_get '{"id":"<id>"}'` | 结果和你在邮件客户端里看到的一致；中文主题和正文不乱码 |
| 2 | 完整正文及附件 | 找一封很长的邮件，`a_mail_get` 返回的 `body_chars` 是正文总长度，`truncated` 为 `true` 时用 `{"uid":…,"offset":20000}` 取后续部分；找一封带 PDF 和图片附件的，`call $A a_mail_attachment '{"uid":…,"index":0}'` | 分段拼起来是完整正文；附件大小和原件一致（默认上限 5 MB） |
| 2b | 中转地址 | `call $A a_mail_search '{"to":"<你的某个隐藏邮件地址>"}'` | 搜得到，`Delivered-To` / `To` 显示中转地址 |
| 3 | 指定账号的日历 | `call $A a_calendar_list '{}'`；`call $A a_calendar_events '{"start":"2026-11-16","end":"2026-11-23"}'`；对一个重复日程用 `a_calendar_event`（`calendar`、`uid`、`start` 都取自上一步）；`call $A a_calendar_conflicts '{"start":"2026-11-18T09:00","end":"2026-11-18T10:00"}'` | 和「日历」App 一致：全天日程、重复日程的每一次、别人邀请的日程、时区。iCloud 的每次日历调用可能要几秒 |
| 4 | 账号隔离 | 用 B、H 分别调用 `gateway_search_connections`；尝试通过 `gateway_call_tool` 选择未授权连接；尝试传入固定参数 | 搜索仅返回已授权连接；越权调用得到和「工具不存在」一样的回答；固定参数不能被覆盖 |
| 5 | 没有全量索引 | 用一段时间后看 `data/state/` | 仅有审计和管理/审批所需状态（如 `admin.enc`、`approvals.sqlite`），没有邮箱或订单索引；审计行里没有邮件内容和参数值 |
| 6a | 授权失效 | 在 Apple 账号页吊销邮件的 App 专用密码，再 `call $A a_mail_search '{}'` | 回答 `The mail server rejected this account's credentials…`，不是崩溃，也不泄露密码；`secret set` 新密码并重启后恢复 |
| 6b | Gmail 授权失效 | 在 [myaccount.google.com/connections](https://myaccount.google.com/connections) 移除这个应用的访问权，再调用 | 回答 `Google no longer accepts this account's authorisation…`；重新跑 `gmail_auth` 并重启后恢复 |
| 6c | Token 更新 | Gmail 调用一次，隔一个多小时再调用一次 | 两次都成功（access token 一小时过期，Connector 自己换新的） |
| 6d | 连接中断 | 邮件调用一次，放置半小时以上（或断一下网）再调用 | 成功；Connector 发现连接断了会重连一次 |

**Phase 3**

在你的配置里临时加一个 `approval_required` 的工具，并按第 4、6 节启用 HTTPS 和 `approvals:`。

| # | 怎么验 | 预期 |
|---|---|---|
| 1 | `approval enroll person_a`，在手机或电脑上打开链接 | 浏览器要求创建 Passkey；同一个链接第二次打开无效 |
| 2 | 通过 `gateway_call_tool` 调用已配置的写工具，传入新 `idempotency_key` | 没有执行；回答里有审批链接 |
| 3 | 打开链接，核对页面上的 client、账号、工具、参数，批准 | 要求生物识别或设备密码 |
| 4 | 调用 `gateway_call_tool`，只传原操作的 `idempotency_key` | 网关自动执行一次；返回状态和工具结果 |
| 5 | 发起请求，批准后把参数改一个字再调用 | 不执行，生成新的请求 |
| 6 | 发起请求，在页面上拒绝；再原样调用 | 回答已被拒绝，不生成新请求（默认 10 分钟内） |
| 7 | 用 B 的设备打开 A 的请求链接 | 看得到内容，但 B 的 Passkey 批不了 A 账号的请求 |
| 8 | 在请求开始执行前用 `approval cancel -- <id>` 撤回 | 等待工具返回已取消；上游不执行 |
| 9 | `jq -c 'select(.event \| startswith("approval"))' data/state/audit/audit.jsonl` | 每次请求、批准、拒绝、撤销各有一行，没有参数值 |

问题报告应包含失败步骤、时间和对应审计事件，避免附带凭据或业务内容。

## 网页 onboarding（可选）

使用 `deploy/gateway.web.example.yaml` 可以从空网关开始；也可以在已启用 `approvals` 和 `secrets` 的配置里加：

```yaml
admin:
  state: ../state/admin.enc
  session_seconds: 34560000
```

`admin.session_seconds` 默认和上限均为 34560000 秒（400 天），下限 60 秒；固定到期，不随访问续期。已有 YAML 显式值继续生效。
查看和退出登录无需通行密钥；更改成员、Agent、连接、授权、权限、网站操作规则和系统设置时须再次用管理员通行密钥确认。
已确认流程的 OAuth 回调和网站登录后续步骤，以及界面语言变更不重复确认。
右上角「退出」只撤销当前会话；「设置 → 退出所有设备」撤销全部管理会话。撤销通行密钥会立即使使用该密钥的管理会话失效。

`approvals.origin` 填最终 HTTPS 域名，`server.allowed_hosts`
填对应的主机名。以 Tailscale Services 发布时，两处都用 Service 的域名。主机端发布 Service 和控制台批准主机后，
还需要一条允许客户端访问 `svc:<服务名>` 的 `tcp:443` grant；主机批准不会自动授予客户端访问权限。

部署者初始化一次主密钥（`docker compose run --rm admin secret init`），启动后首次设置链接会写在
`data/state/admin-setup-link`。也可运行 `docker compose run --rm admin admin setup` 查看；链接丢失或过期用
`docker compose run --rm admin admin setup --rotate` 更新。链接 24 小时有效，只能成功初始化一次；注册后文件删除。
把此链接私下交给管理员。旧安装升级后直接打开 `/admin/`，用原 Passkey 登录。

管理员随后全部在网页操作：

1. 打开设置链接，填写管理员名称，用 Touch ID、设备密码或安全密钥创建 Passkey。
2. 在「群组成员」添加个人，选择所属群组；使用网页生成的 15 分钟邀请链接注册审批 Passkey。
3. 在「连接器」添加 IMAP、CalDAV、Gmail、Stdio MCP 或远程 MCP，审阅工具定义后应用。
4. 点「验证连接」执行一次真正的只读请求。只启动了工具进程不表示上游账号凭据有效。
5. 在「Agent 接入」创建独立 Token，选择所属群组，复制一次显示的值及 MCP 地址到客户端。新 Agent 默认没有工具。
6. 点击该 Agent 的「配置权限」，按连接选择「禁止访问」「只读」或「读写」。
   「读取审批」和「写入审批」可分别配置。内置邮件连接把「邮箱整理审批」和「发信审批」分开：
   发信可以禁止、逐次审批或明确允许免审批。升级后旧版的免审批发信规则按逐次审批执行。
   YAML 如需免审批发信，在仅包含内置发信工具的 `effect: allow` 规则中显式设置 `mail_send_direct: true`。
   需要审批时核对具体内容，通过 Passkey 批准一次。审批人可选某位成员或「群组内任意成员」，与 owner 独立。
   同一连接的审批人设置适用于所有 Agent。没有写入工具的连接器只显示只读选项；现有自定义工具规则不会自动改写。
   逐工具权限和参数限制收在「高级设置」；参数限制适用于该暴露工具的所有 Agent。加入群组不会自动获得工具权限。
   邮箱可按 Agent 限定文件夹或标签。选「仅所选文件夹／标签」后，网关从当前邮箱读取可选项；子文件夹须单独勾选。
   IMAP 移动的源和目标都必须在范围内。Gmail 邮件须带有至少一个所选标签，搜索多个标签范围时每次指定一个标签；
   受限 Agent 无法将 Gmail 邮件移入或移出废纸篓。发信由独立的发信权限控制。

在「设置 → 个人偏好」可以切换界面语言。管理页面按管理员保存；同一浏览器中的审批页面也使用所选语言。

「Agent 接入 → 改名」可修正名称中的拼写错误，同时更新该 Agent 的授权引用。原 Token、MCP 地址和群组归属不变，
客户端无需重新配置；未完成的审批需重新发起。重用旧名称不会继承权限，历史审计记录保留当时的名称。

「群组成员」和连接器的所有者选项显示现有 ID。添加成员时填 1–48 个小写字母、数字、连字符或下划线，并以字母开头。
在群组或普通成员卡上改名时，网关会同步连接归属、审批人和群组关系，成员的原通行密钥仍可审批。
管理员也可在成员卡上改自己的名字。用 Passkey 确认后，页面会退出会话，再用原 Passkey 登录。
在 `gateway_search_connections` 返回中复制 `owner`，可直接填入 `gateway_config_provision` 的同名字段。
连接器预览会显示加载状态；校验或网络错误直接显示在当前弹窗中，已填写内容会保留。
预览只读取工具定义。内置连接器的「验证连接」检查实际账号访问；通用远程 MCP 只验证初始化和工具定义，不执行上游业务工具。
验证失败会在连接器卡片上保留原因，区分用户名/密码被拒、TLS/DNS/网络失败、权限不足和工具定义变化。
其他表单错误保留在当前页面或弹窗；服务器故障提供错误编号，可在审计日志中关联定位，不显示密码或上游原始响应。
Google 回调失败也会显示管理页面。iCloud Mail 登录用户名通常是 `@icloud.com` 前的部分，也可尝试完整邮箱地址；
密码须为 [Apple App 专用密码](https://support.apple.com/en-us/102654)，设置参见 [Apple 的 IMAP 说明](https://support.apple.com/en-us/102525)。

在「设置 → 系统 OAuth 客户端」添加 Google 客户端。可从已连接的 Gmail 导入，或[在 Google Cloud](https://console.cloud.google.com/auth/clients) 启用 Gmail API、创建 **Web 应用**客户端、登记网关显示的重定向 URI，再导入客户端 JSON。
在「连接器 → 添加连接器」选择 **Gmail (Google OAuth)**，选好权限后点「通过 Google 授权」。每个邮箱独立授权；更换系统客户端后，已连接的邮箱可通过「重新授权」切换：
- 只读：`gmail.readonly`。
- 读取和发送：`gmail.readonly` + `gmail.send`。
- 读取和整理／读取、整理和发送：`gmail.modify`。Gmail 的此 scope 也允许发信，网关仅在所选档位包含发送时开放发送工具。

到「权限」为各 Agent 单独授权。取消某项能力会移除相应工具，也清除已有授权。
Gmail 的移动在一封邮件上添加目标标签、移除来源标签，并保留其他标签；归档只移除 `INBOX`。
刷新令牌由网关加密保存。手动录入和 Desktop OAuth CLI 仍可用于已有凭据。

无法使用 OAuth 时，可选择「邮箱 (IMAP + SMTP) → Gmail」，填写完整邮箱和 [Google App 专用密码](https://support.google.com/mail/answer/185833)。
Google 账号需要开启两步验证，部分账号不提供 App 专用密码。

<a id="remote-mcp"></a>

### 远程 MCP 与 OAuth

在「连接器 → 添加连接器」选择「远程 MCP」，填写 HTTPS MCP 地址。相同服务的不同账号使用相同服务标识，
各自创建独立连接。认证可选无需认证、Bearer Token、API Key Header 或 OAuth。
更换地址时必须重新提供凭据；原地址的凭据不会自动发送给新地址。

OAuth 会发现服务的授权服务器并打开授权页。服务商支持动态注册时，客户端字段可以留空；
否则填写已注册的 client ID、issuer 和客户端认证方式。保密客户端还需 client secret。
把 `https://<网关域名>/admin/oauth/mcp/callback` 登记为回调地址。
支持客户端元数据 URL 的服务商也可使用该方式，不能同时填写 client ID。

要在多个远程 MCP 连接间共用 OAuth 客户端，在「设置 → 系统 OAuth 客户端」登记一个客户端，
然后在各连接中选择它。使用前向授权服务器登记同一个网关回调。每条连接仍分别完成用户同意，并保留自己的 scope
和令牌。系统客户端只能用于声明同一 issuer 的服务，其密钥存于加密管理员状态。此前保存的 Gmail 系统客户端会自动出现在同一列表。
Gmail REST 与 HTTP MCP 可以选择同一客户端，并分别完成授权。Google 需登记各自的回调地址。
降级到不支持系统客户端的版本前，先移除引用系统客户端的新建连接，保留旧版已支持的连接与状态。
Scope 留空时使用 MCP 服务要求的范围，填写时用空格分隔；授权页和工具审阅页会显示范围。
授权服务器必须支持 PKCE S256。

授权完成后选择开放的工具，审阅 schema 并确认读写分类。网关按名称为 get、list、search、query 等操作建议读取，
含义不明确或可能修改数据的操作建议写入。保存后在「权限」为 Agent 授权；新增工具默认拒绝。
「审阅当前工具」重新发现工具和定义；未审阅的定义变化会阻止调用。
取消选择的工具，以及从读取改为写入的工具，会移除原有授权。

OAuth 的 access token、refresh token、客户端信息及发现的元数据保存在 `admin.enc.oauth`（与管理员状态文件相邻），
使用现有主密钥加密。刷新令牌轮换和绝对过期时间会持久化；刷新不修改权限版本。
未返回刷新令牌的服务在访问过期后需要重新授权，界面会提示。
「撤销授权」立即清除本地 Token，再尝试服务商的撤销接口；界面区分服务商已确认、未支持或未确认的结果。
删除连接会删除网关保存的授权；如需在服务商侧撤销，请先使用「撤销授权」或其账号管理页面。

网页新增凭据和配置保存在 `admin.enc`，主密钥、原有 YAML/lock/secret 挂载继续只读。备份需包含 `admin.enc`、存在时的 `admin.enc.oauth`、`admin.enc.web-sessions` 和
`approvals.sqlite`，主密钥单独保存。第一次网页保存后，五个账号配置段由加密状态覆盖 YAML；主机设置仍来自 YAML。
网页不支持任意命令/自定义连接器部署。停用 `admin` 会停用这些覆盖，迁回 YAML 前需由部署者整理出有效配置。

管理会话默认 30 分钟；请在 Agent 无法控制的设备或浏览器中登录。授予权限、更换审批人、签发或轮换 Token、
管理 Passkey 以及应用连接器设置时，需要再次用管理员 Passkey 确认本次操作。
接入或权限配置变更会等待正在执行的调用结束，最多 30 秒；这类修改会使旧审批失效。
最后一个管理员 Passkey 不能从网页删除；所有设备都丢失时，由主机管理员用 `agw approval enroll <当前管理员名称>`
生成恢复注册链接，再从网页撤销丢失的 Passkey。

### 让 Agent 申请接入

网关自动登记管理员持有的「网关配置」连接器。已有配置连接器及其授权会沿用；首次登记时所有 Agent 默认无权访问。
在「权限」给相应 Agent 开通读取或提交申请，然后用 `gateway_search_tools` 搜索 `gateway_config`。通过 `gateway_call_tool` 调用返回的
`gateway_config_read` 或 `gateway_config_provision`。读工具列出可选 OAuth client 引用、
该 Agent 已获准的远程连接和自己的申请状态。结果不含凭据。

在新申请中设置 `"prepared": true`。对预注册 OAuth 客户端，先用 `kind: oauth_client`、`id` 和 `issuer` 登记草稿。
对 `http_mcp`，提交端点和认证方式。需要授权 Agent 时，加入 `grants`，每项给出 `client`、上游工具名 `tool` 和 `access`。
可用权限是 `read`、`write`（调用时需审批）、`write_direct`（调用时无需审批）。

需要凭据时，由获授权的程序通过 `agw stage` 投递。OAuth 客户端的凭据 JSON 使用 `client_id`、`client_secret` 和可选的 `auth_method`。Bearer 或 Header 认证使用 `token`。

1. 投递程序在内存中为本次申请生成一次性值 `"agw_intake_" + secrets.token_urlsafe(32)`。将完整值的 SHA-256 小写十六进制摘要交给有申请权限的 Agent。
2. Agent 在 `gateway_config_provision` 的 `prepared` 申请中将该摘要填入 `intake_sha256`，然后把回包里的申请 `id` 交给投递程序。
3. 同一个投递程序运行 `agw stage <网关 HTTPS 地址> <申请 ID> --intake-token-stdin`。用私有标准输入管道写入一次性值和换行，再写入凭据 JSON。只有摘要与申请信息经过 MCP。投递程序保留原值和凭据，避免写进日志、命令行参数或聊天。

已有调用方可以继续从安全配置读取申请者的 `AGW_AGENT_TOKEN`，运行 `agw stage <网关 HTTPS 地址> <申请 ID>`，并且仅将凭据 JSON 写入标准输入。
投递授权有效期为 15 分钟，且不会超过申请有效期。

投递预注册 OAuth 客户端后，原 Agent 再调用 `gateway_config_provision`，填写相同的 `kind`、`id`、`issuer` 和
`prepared: true`，再填 `proposal`（草稿 ID）和 `staged_version`（`agw stage` 回执的 `version`）。这次调用沿用
提交工具的现有审批策略。需要审批时，指定审批人在审批页核对名称、发行方、客户端 ID、认证方法和暂存版本。
批准后网关直接安装。管理员在「设置 → OAuth 客户端」可查看待投递、待提交、待审批和已安装客户端的 ID。
已安装客户端可直接改名。Gmail 默认值和活跃远程连接的引用一起更新，连接继续使用原授权。

对于 `http_mcp` 申请，管理员在「连接器 → 待审接入申请」核对配置和权限。
需要 OAuth 同意时，先完成上游授权，再审阅工具及其读写类型并应用。申请者用 `gateway_config_read` 确认当前状态。

未设置 `prepared` 的申请沿用原表单。预注册 OAuth client 缺失时，先提交 `{"kind":"oauth_client","id":"example","issuer":"https://auth.example.test"}`。
管理员在「设置 → OAuth 客户端」打开表单，用 Passkey 保存已在提供商处登记的 client。再提交 `http_mcp` 类型的
申请，填写 `id`、`url`、`auth`，需要时填写 `oauth_client` 和 `scope`。使用自动注册时留空
`oauth_client`。审批前网关只保存待审记录，操作队列和待审列表中的申请字段均加密。管理员确认预览并保存连接后，继续在「权限」按现有规则授予服务工具。

降级到 0.29.2 时，已安装的客户端和现有连接继续使用原内部 ID。新版待提交的 OAuth 草稿和仍有效的暂存凭据保留在加密的 `admin.enc.prepared`，恢复新版后继续。
降级到 0.27.0 时，已应用的连接、客户端和权限保留。新版待审申请保存在 `admin.enc.prepared`，旧版只显示旧格式的申请。
`admin.enc.staged` 仍保存其他申请的短时凭据。恢复新版后，过期的暂存凭据需要重新投递。

降级到有「网关配置」连接器的 0.25.0 或 0.26.0 时，可沿用当前连接和授权。降级到更早的版本时，先切回支持移除此连接器的 0.26.0 并在管理页移除。让队列中仍待 Passkey 审批的配置提交过期，或使用
`agw approval cancel <id>` 取消。备份申请记录时包含 `approvals.sqlite` 与 `admin.enc.proposals`。

<a id="connector-plugins"></a>

### 连接器扩展

主机管理员在 Gateway 配置文件旁的 `plugins/` 放置 JSON 清单（可通过 `admin.plugins_dir` 改路径）。
文件名为 `<id>.json`，`version` 默认为 1。打开或刷新「连接器 → 添加连接器」，从「Stdio MCP」或「网站」
选择扩展，填写凭据，审阅工具，再在「权限」里授权。安装新清单无需重启。已保存连接保留其创建时的清单；
更新或移除清单不会悄悄改变现有连接，可新增连接来评估新版本，再移除旧连接。

stdio MCP 示例：

```json
{
  "id": "inventory-mcp",
  "label": "Inventory MCP",
  "kind": "stdio",
  "command": ["/opt/connectors/inventory-mcp", "--stdio"],
  "credentials": {"INVENTORY_TOKEN": "Inventory token"}
}
```

有 CLI、没有 MCP 的服务，可定义固定操作：

```json
{
  "id": "inventory-cli",
  "label": "Inventory CLI",
  "kind": "cli",
  "command": ["/opt/connectors/inventory"],
  "tools": {
    "list_items": {
      "description": "List inventory items in a warehouse.",
      "argv": ["list"],
      "access": "read",
      "output": "json",
      "options": {"warehouse": {"flag": "--warehouse", "type": "string", "required": true}}
    }
  }
}
```

在容器部署中，程序需位于容器内的绝对路径；用派生镜像安装，或配合只读挂载。仅安装信任的代码。
避免给 CLI 工具开放可执行脚本、任意文件路径或重新配置程序的选项。网页管理员不能提交命令；CLI 参数
按清单传递，网关不调用 Shell。CLI 预览只检查工具定义。stdio 预览会启动 MCP 程序并列出工具。

派生镜像也可以把清单放进镜像，用 `AGW_IMAGE_PLUGINS_DIR` 指向所在目录；主机 `plugins/` 里同 ID 的清单优先。

#### 在独立容器里运行 stdio 连接器

本地 stdio 连接器是网关的子进程，与网关同权（见设计文档第 6 节）。不想给第三方连接器这种信任时，
在清单里加 `socket`（容器内的绝对路径），这个连接器就改在另一个容器（sidecar）里运行：

```json
{
  "id": "inventory-mcp",
  "label": "Inventory MCP",
  "kind": "stdio",
  "socket": "/sidecars/inventory/control.sock",
  "command": ["/opt/connectors/inventory-mcp", "--stdio"],
  "credentials": {"INVENTORY_TOKEN": "Inventory token"}
}
```

网关连到这个 Unix socket，把命令、参数和这条连接的环境变量（含它的凭据）发给 sidecar。sidecar 按网关启动 Stdio MCP 的方式启动程序：
同样的最小环境，同样的退出流程。之后双方转发 MCP 消息。一次 socket 连接对应一个进程，任一端断开，进程就结束。
sidecar 不挂载 `/config`、`/secrets`、`/key`、`/state`，连接器只拿到自己这一份凭据。
socket 文件存在时，这个扩展才出现在「Stdio MCP」里。

能连上 socket 的进程可以在 sidecar 里运行任意命令，所以 socket 卷只挂给网关和这个 sidecar。
命名卷第一次挂载时沿用镜像里同一路径的属主，派生镜像要先建好目录（写在 `USER` 之前）：
`RUN install -d -o agw -g agw -m 0700 /sidecars/inventory`。Compose 示例：

```yaml
services:
  gateway:
    volumes:
      - inventory-socket:/sidecars/inventory   # 加在原有挂载之后
  inventory:
    image: ${AGW_INVENTORY_IMAGE}              # 安装了连接器的派生镜像
    user: "10001:10001"
    restart: unless-stopped
    init: true
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    tmpfs: ["/tmp"]
    networks: [inventory]                      # 需要出网时用自己的网络，不与网关共用
    entrypoint: ["python", "-m", "agent_gateway.sidecar", "/sidecars/inventory/control.sock"]
    volumes: ["inventory-socket:/sidecars/inventory"]
volumes:
  inventory-socket:
networks:
  inventory:
```

不需要出网的连接器把 `networks` 换成 `network_mode: none`。连接器要保存的文件放在 sidecar 自己的卷里。

#### Amazon 订单

镜像带了 Amazon Orders 连接器（amazon-orders-mcp 3.0.1，依赖的版本和哈希锁在 `connectors/amazon-orders/requirements.txt`），
在 Compose 的 `amazon-orders` sidecar 里运行。它不用账号密码登录，只用你从自己浏览器导出的会话。

1. 启动 sidecar：`docker compose --profile amazon-orders up -d --no-build`。网关多挂了一个套接字卷，会重建一次。
2. 在装有 uv 和 Chrome 的 Mac 上运行下面这条命令。把 `GATEWAY_COMMIT` 换成部署对应的完整 GitHub 提交号。
   uv 会自动准备 Python 环境。在弹出的 Chrome 中手动登录，如有「保持登录」选项就勾选，然后按 `Cmd+Q` 完全退出 Chrome。
   导出器确认文件包含未过期的 Amazon 美国站登录数据后，写入当前目录的 `amazon-session.json`，只有当前用户能读写。

   ```sh
   uvx --python 3.12 --from "agent-gateway[session-export] @ https://github.com/gregwym/agent-gateway/archive/GATEWAY_COMMIT.tar.gz" agw-export-session amazon-orders ./amazon-session.json
   ```

3. 「连接器 → 添加连接器 → Stdio MCP」选「Amazon Orders」，在「浏览器会话 JSON」选择文件，点「预览工具」。
4. 在「审阅工具」中只勾选 `get_orders`、`get_order`、`get_tracking` 和 `check_session`。
   网关默认把 `check_session` 标为「写入」。将它的「操作类型」改成「读取」，确认四项都是「读取」后应用。
   用管理员 Passkey 应用后删除本地文件。在「权限」中给 Agent 设为「只读」。

工具返回「There's no saved Amazon session.」或登录失败时，重新导出会话，在「编辑设置」里选择新文件。
网关会拒绝缺少有效登录数据的文件并保留已保存的会话。留空也会保留已保存的会话。
用管理员 Passkey 保存后删除本地文件。详情页的「验证连接」检查能否列出工具，实际登录状态请用已授权的订单查询确认。
sidecar 在 `amazon-orders-state` 卷里给每个连接单独存一份 `cookies.json`（0600），包括 Amazon 中途更新的 Cookie。
工具审阅使用临时文件。应用新凭据后，下次启动会覆盖对应连接的 Cookie。这个卷不用备份，丢了就重新导出。

侧车使用独立 Docker 网络。启用网关的宿主端口映射时，侧车可能经宿主地址访问网关。需要阻断这条路径时，保持网关的 8080 端口不对宿主发布。

这份会话就是完整的 Amazon 登录。连接器的代码现在只读，但被投毒的版本可以用它下单，或者把它发到别处；
所以版本锁定，升级只走审过的 PR。

### 网站会话

在手机或电脑打开「连接器 → 添加连接器 → 网站」，选择站点预设或用「其他网站」输入登录地址，再点「登录网站」。在登录页点选输入框，
再用下方的输入框输入账号、密码或验证码。可用「− / +」调整网页大小。登录后点「保存会话」。
网关加密保存会话。旧会话失效时，在「编辑设置」中点「重新登录」。「验证网站连通性」只检查
网站能否响应，不判断是否已登录。新连接默认不向 Agent 开放。

Compose 的 `browser` 服务提供管理员专用的临时登录窗口，可加载公网 HTTPS 资源并跟随登录跳转。
它不挂载网关数据，也不能访问内网。保存时只保留连接站点和已批准 API 来源范围内的 Cookie，
关闭窗口后清除临时浏览器数据。依赖手机本机通行密钥的站点登录方式无法在此窗口使用。

服务器上的登录窗口是无头 Chromium，带自动化标记，输入以整段文本送入。Amazon 等使用风控脚本的站点
可能因此拒绝登录或反复回到登录页；这类站点改用下面的会话文件。

「高级：导入会话文件」支持 Cookie JSON 数组或 Playwright `storageState`。在自己的电脑上运行
`python -m examples.export_web_session amazon-us ./browser-session.json`（Weee 用 `weee-orders`）：
它用本机 Chrome 和一个新的临时 profile 打开站点，不带任何自动化或调试参数；登录时勾选「保持登录」，
然后退出这个 Chrome 窗口。脚本再以无头方式打开同一 profile，只读取该站点的 Cookie，随后删除 profile。
不会读取日常使用的 Chrome profile。只在浏览器关闭前有效的会话无法导出。
导入后删除文件。备份包括 `admin.enc` 和存在时的 `admin.enc.web-sessions`。

所有网站连接共用 `web_http_request` 和 `web_graphql_request`。Agent 指定连接与相对路径，读取
HTTP 状态和文本响应。默认请求登录网站；也可以显式传入发现结果中的 `origin` 或 `api_origins` 地址。管理员在连接器详情的
「API 描述 → API 域名」批准额外的 HTTPS 来源。只发送作用域与该来源及路径相符的 Cookie，不返回
Cookie 请求头或响应头。旧会话的 Cookie 已绑定到原登录主机，新增来源后可能需要重新登录。请求不跟随
跨来源跳转，也不会返回此类跳转目标。当首个跳转地址因 Cookie 脱敏被隐藏时，HTTP GET、HEAD 会在网关内跟随最多
四次同源跳转。`follow_redirects: true` 也会跟随可见地址，`false` 只检查单次响应。有限制参数的
工具仍须逐次提交请求。跟随跳转后会返回脱敏的 `final_path`，可用于区分登录页和请求的页面。
长文本以字符分页；读操作可把 `next_offset` 作为下一次的 `offset`，同时传回 `body_version`，
避免拼接不同时刻的响应。每页重新向网站读取；写操作没有续页。网站若在普通页面中展示额外的敏感
信息，该页面也属于获授权 Agent 可读取的数据范围。响应正文会遮盖已知的长 Cookie 值；
短值只在对应 Cookie 字段或明确的凭据上下文中遮盖，以保留数量、价格等普通数据。

默认将 HTTP 的 GET、HEAD、OPTIONS 和 GraphQL query 按读处理，将 HTTP 的 POST、PUT、PATCH、DELETE
和 GraphQL mutation 按写处理。同一连接可分别设置审批，HTTP 接口可以用下文的规则覆盖默认分类。只读依赖网站遵循
协议对读写的约定；对提供权限范围的服务，优先使用站点自身的最小权限账号。升级后，旧订单工具的
授权不会转给通用工具；已保存的会话可继续使用。

远程登录窗口沿用当前管理页的 User-Agent 和视口大小；网页由服务器上的 Chromium 渲染。
如果旧窗口仍然占用登录浏览器，可在冲突提示里用通行密钥确认「强制终止」，然后重新登录。

也可用 `kind: "web"` 的主机清单部署预设，`web` 只需指定 `origin`。Amazon US 和 Weee! 是实验性的登录预设。

API 描述是可选的。把接口路径、参数和结构记录在 OpenAPI 3.1 文档或 GraphQL SDL 中，只用模拟示例。
Gateway 不从请求或响应生成描述，也不根据描述放宽访问或审批。OpenAPI 只检查支持的文档结构，不解析外部引用。

在连接器详情的「API 描述」中，可以选一个已经拥有此网站访问权限的 Agent 作为维护者。
能访问网站的 Agent 可以读取描述；只有维护者可以发布。用 `gateway_search_tools` 搜索 `API description`，
或查 `gateway_search_connections` 返回的 `api_catalog`：

| `gateway_call_tool` 的 `tool` | `arguments` | 返回 |
| --- | --- | --- |
| `web_get_api_description` | `{}`，或指定正整数 `revision` | `revision`、`format`、`document`。未发布时版本为 0、文档为 null |
| `web_publish_api_description` | `base_revision`、`format`、完整 `document` | 新版本及改动；基于旧版本更新时返回 `catalog_revision_conflict` 和 `current_revision` |

两个操作都传 `connection` 和 `idempotency_key`。发布时 `format` 是 `openapi`（JSON 对象，
YAML 文件需要先转 JSON）或 `graphql`（SDL 文本）。描述每份最多约 192 KB，保留最近五个版本。
后台显示版本、改动和文档，并将 OpenAPI 中的 HTTPS 域名作为待选项。保存域名和更换维护者需管理员
通行密钥确认；描述发布无需逐次确认。备份时保留 `admin.enc.web-catalogs`（如存在）。

网站维护者可以用 `gateway_call_tool` 调用 `web_propose_operation_rules`，提交接口的读写分类。
传入 `connection`、`idempotency_key` 和以下 `arguments`：

```json
{
  "rules": [
    {"origin": "https://api.example.com", "method": "POST", "path": "/orders/query", "access": "read"},
    {"origin": "https://api.example.com", "method": "GET", "path": "/orders/cancel", "access": "write"}
  ],
  "reason": "POST lists orders; GET cancels an order."
}
```

Agent 将返回的 `review_url` 交给管理员。管理员用通行密钥批准，或在「连接器 → 详情 → HTTP 操作规则」
查看及移除规则。每个连接可有一条待审提案，24 小时内有效。生效规则可通过
`gateway_search_connections` 的 `operation_rules` 查看。

规则按已批准的域名、HTTP 方法和路径匹配，再应用 Agent 现有的读写权限。读取规则只匹配精确路径，
且不能带查询参数；只有接口对任意请求体都不会写入时才应批准。写入规则覆盖该路径上的查询参数和
常见路径变体；标为写入的 GET 也会保护同一路径的 HEAD。重定向到写入接口时，需另发请求。
GraphQL mutation 始终按写入处理；HTTP 读取规则不会改变 GraphQL 分类。

## 9. 日常操作

启用网页管理时，优先使用 `/admin/` 完成成员、Token、连接器和权限操作；`agw check` 会显示包含网页覆盖的有效配置。
以下命令流程用于未启用网页管理的 YAML 模式。

**改权限**：改 `gateway.yaml` → `check` → `docker compose restart gateway`。

**上游工具定义变了**：Gateway 会自动下线该工具，并在审计日志里写一条 `tool_blocked`（`definition_changed` /
`missing_upstream`）。处理方式：`lock` 看 diff → 确认无害后 `lock --write` → 重启。升级 Connector 版本后必然要走一遍。

**轮换客户端 Token**：`token` 生成新的 → 替换配置里的哈希 → 重启 → 更新 Agent 侧配置。旧 Token 立即失效。
怀疑泄露时也是这个流程。

**轮换上游凭据**：先在服务方吊销旧的（Apple 账号页的 App 专用密码、Google 账号的第三方应用访问权）→ `secret set` 录入新的 → 重启。

**撤销一个 Agent**：删除它的 `clients` 条目 → 重启。

**Agent 说某个工具用不了**：Agent 收到的都是固定文字，对应关系如下。

| Agent 收到 | 原因 | 处理 |
|---|---|---|
| `…rejected this account's credentials…` | App 专用密码被吊销或录错；之后 60 秒内的调用直接得到同一句话 | 生成新密码 → `secret set` → 重启 |
| `Google no longer accepts this account's authorisation…` | refresh token 过期或被撤销（「Testing」状态下每 7 天一次） | 重新跑 `gmail_auth` → 重启 |
| `The stored Google token allows more than reading mail…` | 存进去的 Token 不是只读 scope | 用 `gmail_auth` 重新授权，不要用别处得到的 Token |
| `…could not be reached…` | 网络或上游服务故障 | 通常自己恢复 |
| `The upstream service is currently unavailable.` | Connector 进程没起来或刚被重启 | 看容器日志；Gateway 会自动重连 |
| `This tool is disabled until an administrator reviews its definition.` | 上游工具定义和锁文件不一致 | `lock` |
| `This action needs human approval and was not executed.`（没有链接） | 没有配置 `approvals:`，或当前指定审批人没有已登记 Passkey | 第 6 节 |

## 10. 备份与恢复

| 文件 | 内容 | 备份方式 |
|---|---|---|
| `key/master.key` | 解密 `secrets.enc` 的密钥 | **只**放密码管理器，不进入任何自动备份 |
| `secrets/secrets.enc` | 加密后的上游凭据 | 可以随常规备份；没有密钥时无法解开 |
| `state/admin.enc` | 网页管理的配置、Token 哈希、工具定义和加密凭据（启用网页时） | 与配置一起备份，主密钥仍单独保存 |
| `config/gateway.yaml`、`config/tools.lock.json` | 配置和已审阅的工具定义；只含 Token 的哈希 | 常规备份，或放私有仓库 |
| `state/approvals.sqlite` | 已登记 Passkey 的公钥、近期审批请求 | 可以备份，也可以不备份：丢了的后果是每个人重新登记一次。它不含私钥，但含待处理请求的参数 |
| `state/audit/` | 审计日志；`connectors/` 下是待存进「已发送」的邮件，以及新邮件通知的游标和待发事件（`mail-events.json`，只有邮件标识） | 按需；`connectors/` 含邮件原文，与邮箱同等保护 |

密钥和密文分开放，是这份加密唯一的意义：密文单独泄露不等于凭据泄露。把两者放进同一个备份就失去了这个意义。

**恢复**：把文件放回原位（密钥从密码管理器取回，权限 `0600`、属主 10001）→ `check` → 启动。
从备份恢复 `approvals.sqlite` 会把当时已登记的 Passkey 一起恢复，包括之后被你 `forget` 掉的；恢复后用 `approval passkeys` 核对一遍。

**密钥丢了**：`secrets.enc` 无法恢复。删掉它和旧密钥，重新 `secret init`，到各服务方重新生成凭据后逐个 `secret set`。
这些凭据都是可以重新签发的，所以丢密钥是麻烦，不是灾难。

**主机被入侵或怀疑被入侵**：按「全部凭据已泄露」处理：在各服务方吊销所有上游凭据，换新主机，
重新生成主密钥、所有上游凭据和所有客户端 Token，删掉 `approvals.sqlite` 让所有人重新登记 Passkey。

## 11. 审计日志

管理员可在网关管理台的「审计历史」查看近期事件，按 Agent 标识、连接器标识或结果筛选。
列表从最新记录开始，受读取文件、字节和记录数上限约束。页面只显示审计元数据中的必要字段。

`state/audit/audit.jsonl`，每行一个 JSON，每个 UTC 日切一个文件，保留 `audit.retention_days` 个。

事件：`tool_call`、`auth_failed`、`tool_blocked`、`startup`，以及审批相关的 `approval_requested`、`approval_decided`、
`passkey_enrolled`、`passkey_removed`。

记录的字段：时间、事件、client、principal、tool、connection、service、account、上游工具名、decision、reason、
耗时、结果字节数、参数**名**、来源地址、审批请求 id、批准者。

不记录：参数值、结果内容（邮件、日程的任何文字）、Token、凭据、上游错误原文。

`remote` 是 Gateway 进程看到的对端地址。容器部署下它取决于 Docker 网络：从外部网卡进来的连接通常保留源地址，
经 Docker 本机转发或 `tailscale serve` 的连接会显示成网桥或本机地址。部署后先看一眼实际记录到的值，再决定能不能靠它判断调用来自哪台机器。

```sh
jq -c 'select(.decision != "allow")' data/state/audit/audit.jsonl      # 所有被拒绝和出错的调用
jq -c 'select(.event == "auth_failed")' data/state/audit/audit.jsonl   # 无效 Token 的尝试
jq -r 'select(.event == "tool_call") | [.principal, .tool] | @tsv' data/state/audit/audit.jsonl | sort | uniq -c
```

审计日志由 Gateway 自己写，能控制 Gateway 主机的人也能改它。它用于发现 Agent 的异常行为，不是防篡改的证据。

## 12. 升级

先确认目标 commit 的 CI 已通过并发布了镜像，然后：

```sh
git fetch && git checkout --detach <commit>   # deploy/ 与镜像同一版本
# 把 deploy/.env 里的 AGW_IMAGE / AGW_BROWSER_IMAGE 改成 <版本>-<commit 前 12 位>
docker compose pull
docker compose run --rm admin check
docker compose run --rm admin lock      # Connector 版本变了就会有 diff
docker compose up -d --no-build
```

回滚：把两个变量改回上一版的 tag，再 `docker compose up -d --no-build`。旧 tag 一直保留在 ghcr.io 上。
0.21.0 以前的版本读不了含 sidecar 连接（清单带 `socket`）的 `admin.enc`：回滚到这些版本前，先在网页删除这类连接，
或者换回升级前备份的 `admin.enc`。

### 按需更新（`latest`）

不想每次换版都改 tag 的主机，把两个镜像设成 `latest`：

```sh
echo "AGW_IMAGE=ghcr.io/gregwym/agent-gateway:latest" >> .env
echo "AGW_BROWSER_IMAGE=ghcr.io/gregwym/agent-gateway-browser:latest" >> .env
```

合并到 `master` 不会让主机自动换版。要换版时执行一次 `docker compose pull && docker compose up -d --no-build`
（或部署工具里等价的 update），网关、浏览器和同一镜像的 Amazon Orders 侧车一起换到最近一次发布。
侧车靠 `--profile amazon-orders` 启动的主机，`pull` 和 `up` 都要带上这个 profile，否则侧车留在旧版。

两个 `latest` 是先后写入的，不是同时切换。换版前后各核对一次：

```sh
# 换版前：两行的 revision 相同，是要上线的 commit；摘要等于该 commit 运行摘要里的固定 tag
for image in ghcr.io/gregwym/agent-gateway ghcr.io/gregwym/agent-gateway-browser; do
  echo "$image $(docker buildx imagetools inspect "$image:latest" --format \
    '{{.Manifest.Digest}} {{index (index .Image "linux/amd64").Config.Labels "org.opencontainers.image.revision"}}')"
done
# 换版后：每个容器所用镜像的 RepoDigests 含上面的摘要
for c in $(docker compose ps -aq); do
  echo "$(docker inspect --format '{{.Name}}' "$c")" \
    "$(docker image inspect --format '{{.RepoDigests}}' "$(docker inspect --format '{{.Image}}' "$c")")"
done
```

revision 不同或摘要对不上，说明这次发布还没跑完：等该 commit 的 Actions 运行结束，再更新一次。
换版后某个容器的 RepoDigests 为空或仍是旧摘要，说明它还在用旧镜像（例如漏了 profile）。
换版前先跑第二段，记下运行中的摘要作为回退点。两个 commit 之间 `deploy/` 有改动或 Connector 版本变了时，
只 pull 和 up 不够，按第 12 节开头的步骤处理 Compose、`check` 和 `lock`。

回退有两种办法，回退到的版本都要能读当前数据（同上面的回滚说明）：

- 合并一个回退 commit，等它发布后再按需更新一次；
- 等不及时，把两个镜像临时改成回退点的 `<镜像>@<摘要>`（或对应的固定 tag），再 `docker compose up -d --no-build`，
  修好后改回 `latest`。

依赖版本锁在 `requirements.txt`（带哈希）。升级依赖 = 重新生成该文件并跑完整测试，不要在镜像里放开版本。
