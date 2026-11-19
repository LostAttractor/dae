# 缓存与持久化目录

`DAE_LOCATION_CACHE` 用来指定 dae 的可写状态目录；未设置或为空时默认使用 `/var/lib/dae`。建议设为绝对路径（相对路径以进程工作目录为准）。

## 目录内容与路径基准

| 内容 | 默认位置 |
| --- | --- |
| 托管 CA 与 `dae ca` 默认文件 | `/var/lib/dae/pki/ca.pem`、`ca.key` |
| [页面/API](api.md) 的设备集合、selector 选择与 MITM 开关 | `/var/lib/dae/runtime-state.json` |
| Surge `file:相对路径` 模块、相对 `ca_cert`、`ca_key` | 相对于 `/var/lib/dae` |
| Surge 脚本存储（默认启用） | `/var/lib/dae/plugins/<实例 ID>/surge-store.json` |
| HTTP(S) 模块及依赖缓存 | `/var/lib/dae/resources/surge/` |
| HTTP(S) 订阅缓存 | `/var/lib/dae/resources/subscriptions/` |
| 域名–IP 映射证据及超限记录（[DNS](dns.md#持久化和诊断)） | `/var/lib/dae/domain-registry.base`、`domain-registry.journal`；发生遗漏时另有 `domain-registry.capacity` |

目录使用与路径规则：

- **不要当作临时目录整体清空**：该目录保存 CA 私钥、设备偏好和脚本存储。dae 按需创建写入目录，不会为缓存自动创建 `/etc/dae`。
- **托管 CA 初始化**：daemon 准备配置时，若未显式配置 CA 且 `pki` 目录不存在，会自动初始化托管 CA，确保 Unix API 可导出证书（不依赖 TCP API 或 MITM 开关）；也可提前用 [`dae ca generate`](certificate.md) 生成。已有目录异常时不会自动修复或替换身份；显式指定的 CA 路径只读，绝不自动覆盖。
- **相对路径基准**：
  - 主配置由 `-c` 指定；`include` 和订阅 `file:nodes.sub` 相对于**主配置目录**。
  - 模块 `file:modules/demo.sgmodule` 相对于 **`DAE_LOCATION_CACHE`**。
  - 模块内的相对脚本或 Map Local 文件（如 `script-path=request.js`）相对于**模块所在目录或最终 HTTP(S) URL**（本地模块也支持 `file:`）。
  - CLI 参数 `--cert`、`--key`、`export --output` 相对于**当前工作目录**。
  - 绝对 `file:` URI 统一使用三个斜线（如 `file:///run/secrets/dae/nodes.sub`），不接受 `file://相对路径`。
- **本地订阅权限要求**：绝对订阅路径允许跟随符号链接并在启动/重载时重读；相对订阅路径限制在配置目录内且拒绝符号链接。文件必须是常规文件，权限不得允许其他用户访问或组用户写入（如 `0600`、`0640`、`0400`）。本地订阅日志会记录文件路径。

## 全局资源缓存

```text
global {
  resource_cache: true
  resource_update_interval: 24h
}
```

| 配置项 | 默认值 | 说明 |
| --- | --- | --- |
| `resource_cache` | `true` | 统一控制 HTTP/HTTPS 订阅、Surge 模块及远程脚本、Host 集合和 Map Local 依赖的磁盘缓存。启动/重载时先联网，下载或校验失败才回退；缓存不会自动过期。设为 `false` 后不读、写或清理磁盘缓存（保留已有文件；运行中仍用已接受资源做自动检查和失败回退）。不影响本地文件、`$persistentStore`、运行中 `$httpClient` 或流量转发。 |
| `resource_update_interval` | `24h` | 控制远程订阅、模块和普通依赖的自动检查间隔（`0` 关闭，正值不小于 `1s`）。远程脚本独立遵循 `script-update-interval`（秒，默认 `86400`，`0` 关闭；同模块多次引用同一脚本取最短非零间隔）。自动刷新只拉取到期资源；本地文件无定时检查，仅在刷新时重读（本地脚本设 `debug=true` 可在每次执行前重读）。 |

### 刷新机制与下载安全

- **手动刷新**：`dae reload` 和 `POST /api/resources/refresh` 会忽略更新间隔立即刷新；后者基于当前已接受的配置执行，不读取磁盘上新改的配置文件。自动检查、API 刷新与 reload 串行发布；新资源校验失败时回退到完整旧副本或保持当前运行状态。开启自动检查的失败组在不超过 5 分钟后重试，整批更新被拒绝时 5 分钟后重试。详见[资源刷新 API](api.md#资源刷新)。
- **重定向安全**：下载订阅、模块和依赖时，每次重定向都会清除 `Referer`，避免来源 URL 中的路径或查询凭据泄漏。允许跨站重定向，禁止 HTTPS 降级到 HTTP。此规则仅用于资源下载，不改变脚本 `$httpClient` / Fetch 的请求头行为。

### 订阅缓存行为

- **回退条件**：下载失败、无法解析或没有有效节点时（包括 HTTP 200 返回超时、限频或错误页面），回退读取并校验旧副本，日志输出 `Subscription update failed; using cached nodes`。只有新内容解析成功且至少包含 1 个有效节点时才会更新缓存。无可用旧副本时，启动阶段跳过该订阅，运行期拒绝此次更新。联网预算耗尽仍可回退，但调用方主动取消会中止加载。
- **缓存键与清理**：按规范化完整 URL 的哈希命名，与订阅别名无关（匿名订阅同样缓存；URL 或访问令牌变化自动隔离）。加载完成后清理已从配置移除的旧快照（`resource_cache: false` 时不清理）。
- **超时预算**：联网刷新预算为启动 2 分钟、重载 30 秒；开启缓存时额外预留 5 秒用于读缓存与节点校验。

### 模块与依赖缓存行为

- **原子快照**：模块与全部远程依赖读取并校验通过后，才原子保存完整快照；刷新失败整体回退，避免新旧版本混用。本地模块始终读取当前文件，回退时仅从上次完整快照读取其引用的远程依赖（新增但未缓存的依赖仍会失败）。
- **缓存键与预算**：按规范化来源 URL/路径加显式参数的哈希命名，不按别名或实例 ID（相同来源和参数可复用）。模块列表共用 2 分钟刷新预算。
- **失败与权限**：模块加载失败且无可用副本时，新配置加载失败；缓存写入失败仅打印警告，不丢弃已验证内容。缓存文件权限 `0600`，新建目录 `0700`。注意：缓存校验不执行 JavaScript，含语法或运行错误的脚本仍可能写入缓存且不会因运行报错自动回退。
- **脚本存储**：Surge 的 `plugins.<实例 ID>.store` 默认为 `true`，设为 `false` 时仅存内存，详见 [Surge 配置](surge-module.md#配置与运行)。

## NixOS 与 systemd

可将主配置和模块以绝对路径放在只读 Nix store 中，把状态目录单独交给 systemd 管理：

```nix
systemd.services.dae = {
  environment.DAE_LOCATION_CACHE = "/var/lib/dae";
  serviceConfig = {
    StateDirectory = "dae";
    StateDirectoryMode = "0700";
  };
};
```

systemd 会自动准备 `/var/lib/dae`。如果修改了状态目录，在终端执行 CLI 命令时也必须传入相同的环境变量（服务环境不会自动带入终端；修改服务环境后需要重启服务）：

```sh
sudo env DAE_LOCATION_CACHE=/srv/dae dae ca info
```

参考：[NixOS dae 模块](https://github.com/NixOS/nixpkgs/blob/master/nixos/modules/services/networking/dae.nix)、[systemd 目录设置](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#RuntimeDirectory=) 和 [完整 Surge 配置](surge-module.md#配置与运行)。
