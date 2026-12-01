# server-dash

服务器监控面板：服务、端口、UFW、fail2ban，一个页面全看到，还能直接改。Node.js 零依赖，单文件。

## 功能

- 系统概览：uptime、load、内存、磁盘
- 服务：Docker 容器 + systemd 服务状态
- 端口占用：TCP/UDP 监听，标注对外 / 仅本地
- UFW：状态 + 加规则、删规则、启用/禁用
- fail2ban：封/解封 IP、改 maxretry/findtime/bantime（持久化）、重载
- 每 30 秒自动刷新；单管理员密码登录；所有修改记审计日志

## 安装

需要 Node.js，以 root 运行（要读 ufw、fail2ban、docker、ss）。

```bash
git clone https://github.com/MechanicF/server-dash.git /opt/server-dash
cd /opt/server-dash
cp config.example.json config.json
# 把 config.json 里的密码改掉
chmod 600 config.json
cp server-dash.service /etc/systemd/system/
systemctl enable --now server-dash
```

默认只绑 `127.0.0.1:8899`，请放在反代（Nginx Proxy Manager 等）后面用，不要直接暴露到公网。

## 配置

`config.json` 只有一个字段：

```json
{ "password": "你的管理员密码" }
```

fail2ban 阈值持久化写到 `/etc/fail2ban/jail.d/server-dash.local`（可用 `DASH_FAIL2BAN_LOCAL` 环境变量改路径）。

## 安全

- 修改接口全部要求登录；命令用 `execFile` + 参数数组，不拼 shell 字符串。
- 输入严格校验；拒绝删放行 22 端口的规则、拒绝加 deny 22 的规则、拒绝封 loopback 和服务器自己的公网 IP。
- 服务器公网 IP 和显示名称写在 `app.js` 的 `SERVER_PUBLIC_IP` 和页面标题里，换机器用请改掉。
