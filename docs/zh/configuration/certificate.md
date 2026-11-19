# 本地 CA 与客户端证书

dae 由守护进程统一管理本地 CA，API HTTPS 与透明 MITM 共用同一份证书身份。API 不依赖 MITM：只配置 `api.listen`，同一端口就会同时提供 HTTP、HTTPS 页面与完整 API。

## 自动初始化与持久化

默认无需填写任何证书路径。准备配置时，如果未显式指定 CA 且托管目录不存在，dae 会自动生成自签名根 CA。此过程不依赖 TCP API 或 `mitm.enabled`，因此通过 Unix API 也能直接导出公开证书。

| 项目 | 默认值 |
| --- | --- |
| 托管目录 | `/var/lib/dae/pki`（权限 `0700`） |
| 公开证书 | `ca.pem`（权限 `0644`） |
| 私钥 | `ca.key`（权限 `0600`） |
| 名称与有效期 | `dae Local CA`，3650 天 |

存储与生命周期规则：

- **基目录与复用**：`DAE_LOCATION_CACHE` 可修改基目录，托管 CA 始终位于其 `pki` 子目录。启动、重载和切换 MITM 开关都会复用同一 CA；关闭 TCP API 或 MITM 不会删除或重新生成它。初始化会以完整目录原子发布，并发启动也只保留一份身份。
- **拒绝静默换证**：如果已有托管目录中的文件缺失、损坏、过期、密钥不匹配或权限不安全，启动或重载会直接报错，而不会自动换发新 CA（重载失败时保留正在运行的配置）。请恢复原文件或显式配置新 CA。务必备份整个 `pki` 目录（含 `ca.key`），不要把它当成临时缓存清理。启动日志会打印已接受 CA 的 SHA-256 指纹。
- **客户端信任**：自动生成只解决服务端证书来源，客户端仍需安装并信任 `ca.pem`。私钥始终留在 dae 宿主机上。
- **API 管理叶证书**：按 `(CA 指纹, 路由器 IP)` 另存于 `$DAE_LOCATION_CACHE/api-tls`（默认 `/var/lib/dae/api-tls`），以权限 `0600` 的 PEM 文件原子写入。有效期为 90 天（不超过 CA 到期时间），有效期内跨重启和重载复用，仅在缺失或过期时重新签发。遇到损坏、密钥不匹配或权限不安全的文件会拒绝加载，不静默替换。
- **临时测试与 MITM 证书**：证书信任测试会另行在内存中签发临时叶证书和新密钥，挑战有效期 1 分钟（证书本身额外预留 5 分钟时钟偏差，不超过 CA 到期时间，也不延长挑战期限）。测试期间仅发起源 IP 到该路由器 IP 的新 TLS 连接会收到挑战证书；证明成功或过期且该地址对无剩余挑战后，新连接自动恢复管理证书。共享同一源 IP 的客户端会共享此临时选择。测试不会改写 `api-tls` 文件，重启会清空待完成挑战。MITM 的短期叶证书使用独立的内存缓存。

## 指定 CA 与命令

如需使用已有 CA，可在顶层配置 `certificate` 块：

```text
certificate {
  ca_cert: '/srv/dae/home.pem'
  ca_key: '/srv/dae/home.key'
}
```

- `ca_cert` 与 `ca_key` 必须同时填写或同时留空。
- 相对路径以 `DAE_LOCATION_CACHE` 为基准解析。
- 显式路径只负责加载与校验：文件缺失时不会自动生成，也不会回退到托管 CA。

通过 CLI 查看或导出公开证书：

```sh
sudo dae ca info
sudo dae ca export --format pem
sudo dae ca export --format der --output /tmp/dae-ca.cer
sudo dae ca export --format mobileconfig --output /tmp/dae-ca.mobileconfig
```

- `dae ca info` 只读取公开证书，输出有效期、序列号和 SHA-256 指纹。
- `dae ca export` 只导出公开证书，默认将 PEM 输出到标准输出，写入文件时拒绝覆盖已有文件。
- 两条命令默认读取托管目录（请确保终端与服务使用一致的 `DAE_LOCATION_CACHE`，见[缓存目录](cache-directory.md)），也可用 `--cert` 指定其他公开证书。

如需在首次启动前预生成托管 CA，可运行 `sudo dae ca generate`；同时指定两个路径（相对于当前工作目录）可生成独立 CA：

```sh
sudo dae ca generate --cert /srv/dae/home.pem \
  --key /srv/dae/home.key --name 'Home dae CA' --valid-days 3650
```

`generate` 拒绝覆盖已有文件或已存在的托管目录。

更换 CA 的推荐步骤：

1. 将新 CA 生成到新路径，并在客户端安装、信任新证书。
2. 更新 `certificate` 块并重载 dae。新身份生效后，旧 TLS 连接无法读取新 CA 的元数据（保持同一 CA 的普通重载会保留现有 HTTPS 连接）。
3. 确认无误后，从客户端移除旧证书，并归档或删除旧私钥。

## 为 iPhone / iPad 提供下载

无需开启 MITM 即可在局域网内提供证书下载。配置 `global { lan_interface: br-lan }` 与 `api { listen: 9080 allow_lan_anonymous: true }`（替换为实际 LAN 接口）并重载，然后用 Safari 打开 `http://<路由器局域网 IP>:9080/`。

原生 API 必须通过 IP 直连，裸端口必须搭配 `global.lan_interface`（暂无匹配接口时会等待，不会回退为监听全部地址）。HTTP 页面仅用于匿名安装引导，不接受 API key。如未开启 `allow_lan_anonymous`，请先通过本地 Unix API 导出公开证书，再经可信渠道分发。

1. 将页面显示的 SHA-256 指纹与 dae 启动日志或 `dae ca info` 核对一致。
2. 展开 **Certificate & browser verification → Download**，选择 **Configuration profile** 下载 `ca.mobileconfig`。
3. 在「设置 → 通用 → VPN 与设备管理」中安装该描述文件。
4. 在「设置 → 通用 → 关于本机 → 证书信任设置」中为该 CA 开启完全信任（仅安装描述文件不会自动授予 TLS 信任，详见 [Apple 官方说明](https://support.apple.com/zh-cn/102390)）。
5. 回到页面点击 **Test certificate**，确认 **CA trust** 显示 **CA trusted by this browser** 后，即可改用 `https://<路由器局域网 IP>:9080/`。
6. 如需透明 MITM，先在 dae 中启用 MITM，再将当前设备的 **HTTPS Modules** 设为 **On**；页面会自动重新测试并展示 **HTTPS interception** 结果。

移除描述文件前，请先关闭该设备的 MITM。

### 验证与反向代理说明

- **验证必须 IP 直连**：经由 HTTPS 反向代理访问时，凭 key/Cookie 仍可下载 CA，但自身设备功能及浏览器 CA/MITM 验证不可用。浏览器信任反代页面证书、代理信任 dae CA、浏览器信任 dae CA 是三件不同的事，代理的上游 TLS 握手不能替代浏览器验证。是否可用取决于实际直连能力与鉴权，开发模式也不会额外隐藏验证入口。
- **信任测试原理**：测试会为 `(源 IP, 路由器 IP)` 临时签发内存挑战证书并要求新的 TLS 握手，此前对管理证书点过的“接受风险”例外不会通过测试。无需先访问 HTTPS，直接在 HTTP 安装页点击测试即可；挑战有效期内，仅依赖管理证书例外的 HTTPS 新连接可能会被拒绝（此时回到 HTTP 安装页即可）。测试只验证当前浏览器，不代表系统或其他应用的信任库，也不需要设备 MAC 或开启 MITM。透明 MITM 会另外通过虚拟 IP:443 的短期挑战确认实际捕获与解密，详见[证书与 MITM 测试](api.md#证书与-mitm-测试)。
- **Cookie 与独立主机名**：HTTPS 登录会话使用 `__Host-dae-session` HttpOnly Cookie，HTTP 安装页不会使用它登录。由于 Cookie 不按端口隔离，独立部署管理页面时建议使用专用主机名并参考[同源 HTTPS 反向代理示例](api-client.md#同源-https-反向代理)。
