# Edge Service | Edge 服务

[English](#english) | [中文](#chinese)

---

<a name="english"></a>
## English

### Overview

This repository implements the standalone OpenYAT Edge. Each Edge owns its local CA and provides:

- **Certificate Bootstrap**: Local self-signed CA generation and certificate management
- **mTLS Communication**: Mutual TLS authentication for secure client connections  
- **Client Certificate Signing**: Sign device certificates directly with the local self-signed ML-DSA-87 CA
- **Tunnel Management**: Handle client sessions and channel creation

### Tunnel Coordination and Actor Context (New)

Edge now acts as the authoritative tunnel coordinator for authenticated clients connected to the same Edge.

- **Edge-sourced tunnel sync**: tunnel definitions are synced from Edge (`TUNNEL_SYNC_*`, `TUNNEL_EVENT_PUSH`).
- **Actor-aware channel state**: `ChannelInfo` now carries business actor fields:
  - `actor_role` (`publisher` / `consumer` / `controller`)
  - `actor_session_id`
  - `actor_device_id`
- **Actor-aware tunnel metadata**: `TunnelDefinitionInfo` persists and syncs:
  - `actor_role`
  - `actor_session_id`
  - `actor_device_id`
- **Strict semantics**:
  - Transport identity (`session_id` / `device_id`) stays at mTLS/session layer.
  - Actor identity (`actor_*`) represents business intent and is propagated to protocol + store + status.

### Architecture

```
┌─────────┐                    ┌──────────┐
│  yat-fe │ ◄───── mTLS ─────► │   Edge   │
└─────────┘                    └──────────┘
     │                              │
     │  1. Request Cert             │
     │ ────────────────────────────►│
     │                              │
     │  2. Local Edge CA Signs      │
     │                              │
     │  3. Return Cert              │
     │ ◄────────────────────────────│
     │                              │
     │  4. mTLS Connection          │
     │ ════════════════════════════►│
```

### Certificate Chain

```text
Edge self-signed CA (ML-DSA-87, pathLen=0)
├── Edge TLS certificate (serverAuth + clientAuth)
└── Device certificate (clientAuth, Edge ID, Owner/Device role, scopes)
```

One CA serves as both the signing authority and the pinned trust root. The
historical `edge-sub-ca.crt` filename stores that same CA; it is not another
intermediate. Initial enrollment uses TLS 1.3 and a verified pair/invite token;
subsequent business sessions authenticate with the issued device certificate.

### Module Structure

```text
edge/
├── cmd/                       # Server, pairing and explicit CA migration commands
├── internal/
│   ├── server/                # TLS sessions, enrollment, authorization and protocol
│   ├── upstream/certmgr/      # Local self-signed CA, signing, renewal and persistence
│   ├── auth/                  # Authentication interface reserved for OSS integration
│   └── channel/               # HTTP/TCP/UDP/WireGuard/P2P channels
└── pkg/config/                # Node, data directory and service configuration
```

### Certificate Bootstrap

1. On a new installation, Edge creates one ML-DSA-87 self-signed CA and signs its TLS leaf.
2. Existing valid CA/key material is reused. TLS renewal or repair keeps the CA.
3. Legacy, expired or damaged CA material requires an explicit administrator migration.

```bash
./edge server start
./edge pair generate          # One-time device pairing token
./edge pair generate --owner  # One-time Owner pairing token
```

#### CA Migration

Stop Edge and back up its data directory, including the CA key, configuration,
database and device identities. Then run `edge cert migrate` with the actual
configuration/data/PID paths and `--acknowledge-repairing`; see
[MLDSA_MIGRATION.md](MLDSA_MIGRATION.md). Restart Edge, generate fresh pairing
tokens and re-pair clients. Migration validates and backs up certificate material
before replacing it. Deleting certificate files is not a renewal procedure.

### Client Certificate Signing

The Edge verifies the enrollment credential or existing mTLS identity, derives
role/scopes, and signs locally:

```go
signedCert, err := edgeCA.SignClientCSR(
    csrPEM, deviceID, validity, scopes,
    certmgr.EdgeAuthorization{EdgeID: edgeID, Role: verifiedRole},
)
```

The signed CN is `device_{deviceID}`. Edge ID, Owner/Device role and scopes are
signed claims chosen by Edge, not privileges supplied by the CSR.

### Authentication Integration

The generic OAuth token parser and `internal/auth.Provider` are reservations for
future OSS unified authentication. Parsing a token does not verify it or enable
an identity provider. Current first enrollment accepts verified `pair:` and
`invite:` credentials; renewal uses the existing mTLS certificate.

The current SaaS mainline Edge connects to Captain for control-plane enrollment,
SubCA issuance and OAuth credential verification. That integration is separate
from this standalone Edge and its future OSS authentication extension.

### Hybrid TLS/mTLS Security Model

**Problem**: How to support initial certificate request (no client cert) while enforcing mTLS for business operations?

**Solution**: Application-layer protocol differentiation

#### Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     Edge Tunnel Server                       │
├─────────────────────────────────────────────────────────────┤
│  TLS Layer: RequestClientCert (Optional client cert)        │
├─────────────────────────────────────────────────────────────┤
│  Application Layer:                                          │
│  ┌──────────────────────┬──────────────────────────────┐   │
│  │  No Client Cert      │  Has Client Cert (mTLS)      │   │
│  ├──────────────────────┼──────────────────────────────┤   │
│  │  Allows:             │  Allows:                      │   │
│  │  - CERT_REQUEST      │  - AUTH_REQUEST              │   │
│  │    (cert signing)    │  - TUNNEL_START_REQUEST      │   │
│  │                      │  - TUNNEL_STOP_REQUEST       │   │
│  │  Rejects:            │  - DATA_PACKET               │   │
│  │  - All other ops     │  - All business operations   │   │
│  └──────────────────────┴──────────────────────────────┘   │
└─────────────────────────────────────────────────────────────┘
```

#### TLS Configuration

The production certificate manager builds the TLS configuration:

```go
tlsConfig, err := certBundle.CreateTLSConfig()
if err != nil {
    return err
}
```

It selects TLS 1.3, requests an optional client certificate, and verifies every
presented client identity against the local self-signed CA, including algorithm,
validity, signature and clientAuth usage. An invalid presented certificate is
rejected; only a connection without a client certificate enters enrollment.

#### Connection Handling

Without a client certificate, the tunnel accepts only framed `CERT_REQUEST`
messages authorized by a pair/invite credential. `edge-health/1` is a separate
TLS health-check ALPN with no business access.

With a verified device certificate, Edge checks the device CN, signed Edge ID,
Owner/Device role and scopes before accepting an authenticated session. Having
an mTLS certificate does not grant every business operation.

#### Security Benefits

- ✅ Business operations require mTLS (strict authentication)
- ✅ Initial certificate request works without cert (cold start)
- ✅ Single port, simple configuration
- ✅ Application-layer access control
- ✅ Clear separation of authenticated/unauthenticated paths

### Configuration Example

```yaml
# config.yaml
node:
  id: ""                        # Generated locally and persisted
  public_address: "edge.example.com"
data_dir: "/var/lib/edge"
tunnel:
  listen: ":8443"
```

Managed certificate files live in `data_dir`. The certificate manager handles
the local CA and TLS leaf; see [MLDSA_MIGRATION.md](MLDSA_MIGRATION.md) for rotation.

### Key Components

| Component | Description |
|-----------|-------------|
| `StandaloneBootstrap` | Create or reuse the local self-signed CA and TLS leaf |
| `EdgeCA` | Sign TLS/device leaves and preserve signed authorization claims |
| `PairingManager` | Generate and consume one-time Owner/Device pairing tokens |
| `ClientCertIssuer` | Use the local EdgeCA to issue device certificates |
| `auth.Provider` | Interface reserved for future OSS unified authentication |

---

<a name="chinese"></a>
## 中文

### 概述

Edge 是 Yat 隧道系统中的边缘节点服务。作为独立运行的边缘节点，提供：

- **证书引导**: 本地自签名 CA 生成和证书管理
- **mTLS 通信**: 双向 TLS 认证确保客户端连接安全
- **客户端证书签发**: 使用本地 ML-DSA-87 自签 CA 直接签发设备证书
- **隧道管理**: 处理客户端会话和通道创建

### Tunnel 协调与 Actor 上下文（新增）

Edge 为连接到同一节点的已认证客户端协调 tunnel 状态与变更流。

- **Edge 源同步**: tunnel 定义通过 Edge 的 `TUNNEL_SYNC_*` 与 `TUNNEL_EVENT_PUSH` 同步。
- **带 Actor 的通道状态**: `ChannelInfo` 增加业务字段：
  - `actor_role`（`publisher` / `consumer` / `controller`）
  - `actor_session_id`
  - `actor_device_id`
- **带 Actor 的 tunnel 元数据**: `TunnelDefinitionInfo` 持久化并同步：
  - `actor_role`
  - `actor_session_id`
  - `actor_device_id`
- **语义分层保持严格一致**:
  - `session_id` / `device_id` 仍表示 mTLS/连接层身份。
  - `actor_*` 表示业务动作身份，并透传到协议面、状态面和存储面。

### 架构

```
┌─────────┐                    ┌──────────┐
│  yat-fe │ ◄───── mTLS ─────► │   Edge   │
└─────────┘                    └──────────┘
     │                              │
     │  1. 申请证书                 │
     │ ────────────────────────────►│
     │                              │
     │  2. 本地 Edge CA 签发        │
     │                              │
     │  3. 返回证书                 │
     │ ◄────────────────────────────│
     │                              │
     │  4. mTLS 连接                │
     │ ════════════════════════════►│
```

### 证书链

```text
Edge 自签 CA（ML-DSA-87、pathLen=0）
├── Edge TLS 证书（serverAuth + clientAuth）
└── 设备证书（clientAuth、Edge ID、Owner/Device 角色、scopes）
```

每个 Edge 只有一个 CA，同时用于本地签发和客户端信任固定。
历史文件名 `edge-sub-ca.crt` 保存的就是这张自签 CA，不代表额外的中间 CA。
首次申请使用 TLS 1.3 和已验证的配对/邀请凭据，后续业务连接使用设备证书完成 mTLS。

### 模块结构

```text
edge/
├── cmd/                       # 服务、配对和显式 CA 迁移命令
├── internal/
│   ├── server/                # TLS 会话、证书申请、授权和协议
│   ├── upstream/certmgr/      # 本地自签 CA、签发、续期和持久化
│   ├── auth/                  # 为 OSS 统一认证预留的认证接口
│   └── channel/               # HTTP/TCP/UDP/WireGuard/P2P 通道
└── pkg/config/                # 节点、数据目录和服务配置
```

### 证书引导流程

1. 新安装在本地生成一张 ML-DSA-87 自签 CA，再签发 TLS 叶子证书。
2. 已有有效 CA/私钥继续复用，TLS 续期或叶子修复保留 CA。
3. 旧算法、过期或损坏的 CA 需要管理员显式迁移。

```bash
./edge server start
./edge pair generate          # 一次性设备配对 Token
./edge pair generate --owner  # 一次性 Owner 配对 Token
```

#### CA 迁移

先停止 Edge，备份数据目录中的 CA/私钥、配置、数据库和设备身份，再使用实际的
config/data/pid 路径执行 `edge cert migrate --acknowledge-repairing`，详见
[MLDSA_MIGRATION.md](MLDSA_MIGRATION.md)。重启后生成新配对 Token，让客户端重新配对。
迁移先验证并备份整套材料，再发布新 CA。普通续期不通过删除证书来实现。

### 客户端证书签发

Edge 验证配对/邀请凭据或已有 mTLS 身份后确定角色与 scopes，再由本地 CA 签发：

```go
signedCert, err := edgeCA.SignClientCSR(
    csrPEM, deviceID, validity, scopes,
    certmgr.EdgeAuthorization{EdgeID: edgeID, Role: verifiedRole},
)
```

签发后的 CN 为 `device_{deviceID}`。Edge ID、Owner/Device 角色和 scopes 由 Edge
写入签名扩展，CSR 自带的主题和权限请求不能替代授权检查。

### 统一认证预留

通用 OAuth token 解析器和 `internal/auth.Provider` 为将来接入 OSS 统一认证预留。
解析成功只表示语法有效，不会自动启用认证服务。当前首次签发验证 `pair:` 或 `invite:`
凭据，续期使用已有 mTLS 身份。

当前 SaaS 主线 Edge 的上游接入、SubCA 签发和 OAuth 凭据校验依赖 Captain。
OpenYAT 的本地签发流程与未来 OSS 统一认证扩展单独维护。

### TLS/mTLS 混合安全模型

**问题**：如何支持首次证书申请（无客户端证书）的同时，对业务操作强制 mTLS 认证？

**解决方案**：应用层协议区分

#### 架构设计

```
┌─────────────────────────────────────────────────────────────┐
│                     Edge Tunnel 服务器                    │
├─────────────────────────────────────────────────────────────┤
│  TLS 层：RequestClientCert（可选客户端证书）          │
├─────────────────────────────────────────────────────────────┤
│  应用层：                                               │
│  ┌──────────────────────┬──────────────────────────────┐   │
│  │  无客户端证书        │  有客户端证书（mTLS）        │   │
│  ├──────────────────────┼──────────────────────────────┤   │
│  │  允许：               │  允许：                        │   │
│  │  - CERT_REQUEST      │  - AUTH_REQUEST              │   │
│  │    （证书签发）      │  - TUNNEL_START_REQUEST      │   │
│  │                      │  - TUNNEL_STOP_REQUEST       │   │
│  │  拒绝：               │  - DATA_PACKET               │   │
│  │  - 其他所有操作     │  - 所有业务操作              │   │
│  └──────────────────────┴──────────────────────────────┘   │
└─────────────────────────────────────────────────────────────┘
```

#### TLS 配置

生产配置由证书管理器构建：

```go
tlsConfig, err := certBundle.CreateTLSConfig()
if err != nil {
    return err
}
```

配置限定 TLS 1.3，可选请求客户端证书。对已出示的客户端证书验证本地自签 CA 链、
精确算法、有效期、签名和 clientAuth 用途。出示了无效证书会被拒绝；没有证书的
连接才进入证书申请路径。

#### 连接处理

没有客户端证书时，tunnel 仅接受经配对或邀请凭据授权的 `CERT_REQUEST` 帧。
`edge-health/1` 是独立的 TLS 健康检查 ALPN，不授予业务访问权。

已验证设备证书的连接还须检查 device CN、签名的 Edge ID、Owner/Device 角色与
scopes，然后进入认证会话。mTLS 身份不代表拥有所有业务权限。

#### 安全优势

- ✅ 业务操作要求 mTLS（严格认证）
- ✅ 首次证书申请无需证书（解决冷启动问题）
- ✅ 单一端口，配置简单
- ✅ 应用层访问控制
- ✅ 清晰区分认证/未认证路径

### 配置示例

```yaml
# config.yaml
node:
  id: ""                        # 本地生成并持久化
  public_address: "edge.example.com"
data_dir: "/var/lib/edge"
tunnel:
  listen: ":8443"
```

证书管理器在 `data_dir` 下保存并管理本地 CA 和 TLS 叶子。显式换根操作见
[MLDSA_MIGRATION.md](MLDSA_MIGRATION.md)。

### 核心组件

| 组件 | 描述 |
|------|------|
| `StandaloneBootstrap` | 创建或复用本地自签 CA 和 TLS 叶子 |
| `EdgeCA` | 本地签发 TLS/设备证书，保留授权扩展 |
| `PairingManager` | 生成并消费一次性 Owner/Device 配对 Token |
| `ClientCertIssuer` | 使用本地 EdgeCA 签发设备证书 |
| `auth.Provider` | 为未来 OSS 统一认证预留的接口 |

### 证书文件

材料保存在配置的 `data_dir`：

| 文件 | 描述 |
|------|------|
| `edge-tls.crt` | Edge TLS 叶子及握手链 |
| `edge-tls.key` | Edge TLS 私钥，PKCS#8 |
| `edge-sub-ca.crt` | 本地自签 CA，沿用历史文件名 |
| `edge-sub-ca.key` | 本地自签 CA 私钥，PKCS#8 |
| `root-ca.crt` | 同一张自签 CA，供客户端固定信任 |

`.pki-backup-*` 保留旧材料，`.pki-pending` 用于发布中断后的恢复；备份不会加入信任池。

### 安全特性

- 业务操作要求经过验证的设备 mTLS 身份，并检查 Edge ID、角色和 scopes。
- 首次签发需要有效配对或邀请凭据；一次性配对 Token 的角色由 Edge 生成时确定。
- ML-DSA-87、TLS 1.3，签名与证书用途同时检查。
- 私钥按 0600 保存，完整新材料验证后发布，并保留恢复备份。
- 普通叶子续期保留信任根，CA 换根需要显式操作和重新配对。
