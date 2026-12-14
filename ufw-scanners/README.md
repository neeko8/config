# UFW 扫描来源自动更新

为已经启用双栈 UFW 的 Linux 服务器维护入站来源拒绝清单，覆盖 IPv4 和 IPv6。新连接在普通 UFW 用户放行规则前匹配，命中后 DROP。保留已建立的连接。此工具处理本机 INPUT，不管理容器转发、上游云防火墙或代理背后的原始客户端地址。

## 一键安装

适用于使用 systemd、标准 UFW before 链的 Debian / Ubuntu 类系统。需要 Python 3.9+、curl、sha256sum、iproute2、iptables、ip6tables、UFW，普通用户还需要 sudo。已在 Ubuntu ARM64 测试。安装前请确保 `sudo ufw status` 显示 active，`/etc/default/ufw` 已设置 `IPV6=yes`，且你的管理端口已放行。脚本不会自行开启防火墙、安装软件包或改 SSH 端口。远程管理时保留一个可用会话和控制台恢复途径。

```bash
curl -fsSL https://raw.githubusercontent.com/neeko8/config/main/ufw-scanners/install.sh | bash
```

以上命令会执行该仓库 main 分支的 [安装入口](./install.sh)。入口下载固定提交的 Python 脚本，核对 SHA-256 后再请求管理员权限。想先审阅或测试可用下面的命令。只有最后一行执行安装。

```bash
curl -fsSL https://raw.githubusercontent.com/neeko8/config/8718a78233215a1a6884fd8e88b7f296e855aef4/ufw-scanners/ufw-scanners.py -o ufw-scanners.py
echo '79362ac07e0eea7479c0e240fe9b0bd7907f7a29f3fd3d5cbe541cbab3aa5512  ufw-scanners.py' | sha256sum -c -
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
