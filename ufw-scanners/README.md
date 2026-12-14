# UFW 扫描来源自动更新

为使用双栈 UFW 的 Linux 服务器维护入站来源拒绝清单，覆盖 IPv4 和 IPv6。新连接在普通 UFW 用户放行规则前匹配，命中后 DROP。保留已建立的连接。此工具处理本机 INPUT，不管理容器转发、上游云防火墙或代理背后的原始客户端地址。

## 一键安装

适合使用 systemd 和标准 UFW 规则的 Debian / Ubuntu 服务器。需要 curl、bash、sha256sum、Python 3.9+，普通用户还需要 sudo。请先保留当前 SSH 会话，准备好云控制台。**首次启用 UFW 可能阻断网站、面板等其他入站服务，请预先规划需要开放的业务端口。**

- 安装模式会通过 APT 自动补装缺少的 UFW、iptables 和 iproute2。若需要移除已有软件（例如部分系统上的 iptables-persistent），安装会停止，避免破坏现有防火墙规则。
- 检查 OpenSSH、Dropbear 和 systemd SSH 套接字的实际 TCP 监听，支持非 22 和多端口。找不到可确认的外部监听或发现当前 SSH 连接端口不匹配时停止。不会修改 SSH 自身配置。
- 仅首次启用时，先为识别到的端口建立双栈放行规则，再启动 UFW。正常安装会对这些端口开放所有来源。已存在复杂规则且 UFW 未启用时需先人工检查。已开启 UFW 时保留自定义来源限制，简单规则缺少 SSH 放行时自动补充。定时刷新不会更改 SSH 策略。
- 首次启用前安排 5 分钟恢复任务。启用后检查端口和规则，失败时尝试立即停用 UFW，安装意外中断时由恢复任务执行。成功后立即取消恢复任务。此机制不能验证远端实际可达性，不覆盖重启、上游安全组或其他防火墙。请保持原会话并另开一个 SSH 连接确认。
- 要求 /etc/default/ufw 中 IPV6=yes。check 模式不安装或开启 UFW，仅适用于已有双栈 UFW 的机器。remove 不关闭 UFW 或删除 SSH 放行项。

```bash
curl -fsSL https://raw.githubusercontent.com/neeko8/config/main/ufw-scanners/install.sh | bash
```

以上命令会执行该仓库 main 分支的 [安装入口](./install.sh)。入口下载固定提交的 Python 脚本，核对 SHA-256 后再请求管理员权限。想先审阅或测试可用下面的命令。只有最后一行执行安装。

```bash
curl -fsSL https://raw.githubusercontent.com/neeko8/config/a06fcd282ff655b13da32289204669e4279f321b/ufw-scanners/ufw-scanners.py -o ufw-scanners.py
echo 'c07cb5e379faf9bba58130f9fabd14b19e7b039a4880942d21b1293df78528d2  ufw-scanners.py' | sha256sum -c -
sudo python3 -I ufw-scanners.py check
sudo python3 -I ufw-scanners.py install
```

如哈希不匹配，请停止。安装后立即同步，每天北京时间 **03:30 至 03:50** 随机运行一次，关机错过的任务可在恢复后补跑。定时任务只下载文本名单，不自动更新程序，不执行上游脚本。重新运行安装命令可以更新程序。使用 `ufw show raw` 查看框架规则，普通 `ufw status` 仅列出用户规则。

## 清单来源

| 平台 | 来源 | 支持情况 |
| --- | --- | --- |
| Censys | [官方退出说明](https://docs.censys.com/docs/opt-out-of-data-collection) | IPv4 和 IPv6 |
| ONYPHE | [官方清单](https://www.onyphe.com/ip-ranges.txt) | IPv4 和 IPv6 |
| Shodan | [OpenFilters](https://github.com/OpenFilters/internet-scanners/blob/main/shodan.nft) | IPv4 和 IPv6 |
| FOFA | [OpenFilters](https://github.com/OpenFilters/internet-scanners/blob/main/fofa.nft) | 当前清单只有 IPv4 |
| ZoomEye | [OpenFilters](https://github.com/OpenFilters/internet-scanners/blob/main/zoomeye.nft) | 当前清单只有 IPv4 |

FOFA 与 ZoomEye 后续出现同格式 IPv6 条目时也会检查并纳入。社区清单可能有延迟和误报，来源地址可能被重新分配。此工具不能保证覆盖所有扫描，也不能移除已收录的数据。不要用它替代对管理端口的来源限制。

## 检查与维护

```bash
sudo /usr/local/sbin/ufw-scanners status
sudo /usr/local/sbin/ufw-scanners check
sudo systemctl start ufw-scanners.service
systemctl list-timers ufw-scanners.timer
sudo journalctl -u ufw-scanners.service -n 30 --no-pager
sudo ufw show raw | grep -c 'scanner:'
```

- `status` 核对两套内核规则与持久配置，显示上次成功同步时间。服务执行完显示 inactive 是正常的，请查看 timer 和执行结果。
- `check` 下载清单并测试候选规则，不提交防火墙变更。首次安装前可以用 `curl -fsSL https://raw.githubusercontent.com/neeko8/config/main/ufw-scanners/install.sh | bash -s -- check`。
- 可选保护文件 `/etc/ufw/ufw-scanners.protect` 每行一个管理来源 IP 或 CIDR，支持 # 注释。与候选清单重叠时整批停止。该文件不会添加放行规则，也不会主动解除已有封禁。
- 任一来源不可用、格式异常、与当前已连接的 TCP 对端冲突，或清单变化超出阈值时，整批停止。检查日志和差异后，可运行 `sudo /usr/local/sbin/ufw-scanners update --accept-change` 放宽变化量检查。地址格式、范围和连接保护依然有效。上游页面结构变化时可能需要手动更新脚本。
- 持久文件为 `/etc/ufw/before.rules` 与 `/etc/ufw/before6.rules`。脚本管理独立的 `ufw-scan-deny` 和 `ufw6-scan-deny` 链，通过 iptables-restore --noflush 增量加载。遇到排在 UFW 前的旧 INPUT 放行规则时会加一个运行时入口。若其他防火墙管理器随后重排了规则，需再次检查。请勿并发修改防火墙。
- 两个地址族依次更新，正常异常处理会尝试回退已提交的部分。断电、强制终止等情况请用 `status` 复查。首次变更前的文件保存在 `/var/lib/ufw-scanners/initial/`。非空清单发生变化时会保存上一版。

## 暂停、回退与移除

暂停自动同步并恢复上一次保存的非空名单。首次安装尚无旧名单时不可用。

```bash
sudo systemctl disable --now ufw-scanners.timer
sudo /usr/local/sbin/ufw-scanners rollback
```

恢复定时同步使用 `sudo systemctl enable --now ufw-scanners.timer`。要停用定时器并移除本工具的规则，用以下命令。程序、已禁用的单元文件和备份会保留，便于重新安装。

```bash
sudo /usr/local/sbin/ufw-scanners remove
```
