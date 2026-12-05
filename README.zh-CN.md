<!-- Copyright (c) 2026 OpenAgenet contributors -->
<!--
Initial author: JINLIANG XU
Email: jlxufly@gmail.com
-->

# OAN注册节点

[English](README.md) | [简体中文](README.zh-CN.md)

`oan-registrar-node`是OpenAgenet（OAN）的资源注册服务。注册节点接收资源和控制方注册，核验身份、控制关系、授权域和资源元数据，颁发注册VC，并将通过校验的资源包提交给根节点发布。

注册节点是资源所有者进入OAN发布网络的写入边界。它把用户自主管理的身份、DID文档、资源说明、证明材料和可选控制方授权，转换成根节点能够独立核验的规范化资源包，不要求根节点信任提交者的本地环境。

注册节点还负责注册凭证的运行生命周期：按照访问策略提供当前VC，发布状态，执行吊销，跟踪吊销投递结果，并在资源DID保持不变的情况下重新颁发新VC。应用因此可以区分资源身份的连续性与某一张具体凭证当前是否有效。

运营方为注册节点配置明确的授权域和独立OAN基础设施身份。根节点启动后，注册节点在与连接绑定的VP中出示根节点授权VC，完成接入后才参与网络。社区用户通常通过SDK、社区Skill或官网注册页使用该服务。

## 当前能力

- 智能体服务、Skill、MCP服务器和工具/API四类资源注册；
- 自主管理、独立控制方和既有控制方授权三种注册方式；
- DID连续性、资源证明、元数据和授权域校验；
- 使用Ed25519或ML-DSA-44颁发符合W3C数据模型的注册VC；
- 注册凭证状态、受控获取、重新颁发和吊销；
- 凭证生命周期和吊销发布状态的持久化；
- 使用Ed25519、SM2或ML-DSA-44 VP接入根节点；
- 能力树、标签规范化、授权域目录和注册建议；
- 类型化配置、离线校验和脱敏查看。

这些能力构成完整注册流水线：

1. 规范化并检查DID文档和资源元数据；
2. 验证资源控制、可选控制方权限、证明摘要、版本连续性和授权域覆盖；
3. 构造面向根节点的资源包，并通过受保护服务链路提交；
4. 持久化资源、凭证、控制关系和投递记录；
5. 向获授权调用方提供状态和凭证，并支撑后续更新、吊销和重发。

元数据辅助接口复用当前根节点能力树和注册节点授权域目录，可以建议或规范化标签，指出缺少的注册事实并改善描述；但端点、授权声明、许可证、维护者等权威信息仍由资源所有者负责。

凭证颁发和节点接入相互独立。注册节点可以用配置的Ed25519或ML-DSA-44套件颁发资源注册VC，而注册节点自身接入根节点时，可以根据节点身份和根节点策略独立选择Ed25519、SM2或ML-DSA-44 VP。

## 主要接口

- `GET /health`、`GET /ready`；
- `GET /registrar/did`、`GET /registrar/status`；
- `POST /resources/register`；
- `GET /resources`、`GET /resources/{did}`；
- `GET /resources/{did}/status`；
- `POST /resources/{did}/registration-credential`；
- `POST /resources/{did}/registration-credential/issue`；
- `GET /credentials/{status_id}/status`；
- `POST /credentials/{credential_id}/revoke`；
- 能力树、标签建议、授权域目录和注册建议接口。

官网的公开注册入口为<https://www.openagenet.xyz/resources/register>。

## 内部模块

`main.rs`保留命令行、运行时、监听和关闭控制；`app`装配路由与状态；`registration`负责注册事务和上游提交；`controller_index`维护控制关系；`catalog`提供能力和授权域辅助；配置、状态和错误模块提供支撑。模块化结构不改变外部API、线协议和数据库Schema。

## 配置

```powershell
registrar-node --config services/registrar-node/config.example.toml check-config
registrar-node --config services/registrar-node/config.example.toml print-effective-config
```

服务读取UTF-8 TOML，标量环境变量使用`OAN_REGISTRAR__...`前缀。离线检查会在启动数据库和连接根节点之前校验存储、节点接入、凭证颁发和吊销配置。

## 构建与测试

```powershell
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace -j 1
```

## 许可证

本核心服务仓采用`Apache-2.0`许可证。品牌和官方节点身份相关权利另行保留。
