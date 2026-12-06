# 华为云 Phase 1 开通教程

> 适用：入网体检 · AI 审计版 Phase 1  
> 原则：先开 **IAM + MaaS + OBS + CodeArts**；ECS/VPC/RDS/DCS/SWR/AgentArts 等做 Web Demo 时再开。  
> 注意：API Key、AK/SK、数据库密码**不要发到聊天/群里**，放环境变量或华为云密钥管理。

---

## 0. 开通前准备

1. 注册/登录华为云：<https://www.huaweicloud.com/>
2. 完成**实名认证**（个人/企业按学校要求）。
3. 在控制台右上角选择 **Region**，建议选：
   - 离学校近；
   - ModelArts Studio/MaaS 有可用模型；
   - 后续 ECS/RDS/DCS 都放同一个 Region。
4. 确认是否有**代金券/比赛资源包**；没有就走按量付费，先小规格。
5. 不要用主账号 AK/SK；后面统一用 IAM 子用户。

控制台入口：<https://console.huaweicloud.com/>

---

## 0.1 按当前控制台截图的最小开通顺序（2026-11-30）

当前控制台是 **非洲-开罗**、账号 `langqwu`、暂无资源。先确认 Region：

- 如果账号能选中国区，优先 **华北-北京四 / 华东-上海一**（MaaS/AgentArts 可用性更好，比赛材料也更顺）；
- 如果账号只能留在非洲-开罗，就固定这个 Region，后面 VPC/RDS/DCS/ECS/OBS 全部同 Region，不要混用；
- 切换 Region 后 MaaS/AgentArts 不一定有入口；找不到就先提工单/申请体验，或先用本地模型跑 Phase 1 评测。

最小开通顺序（照这个点）：

| 顺序 | 服务 | 选什么 | 大约耗时 | 必须截图 |
|---|---|---|---|---|
| 1 | IAM | 子用户 `admission-dev`，不要用主账号 AK | 10 min | 子用户 + 用户组 |
| 2 | VPC | VPC `10.0.0.0/16`，子网 `10.0.1.0/24` | 5 min | VPC/子网 |
| 3 | OBS | 私有桶 `admission-evidence-<队名>-<region>`，标准存储 | 5 min | 桶 + 私有策略 |
| 4 | RDS | **MySQL 8.0**，最小规格，同 VPC，不开公网 | 10–15 min | 实例运行中 + 内网地址 |
| 5 | DCS | Redis 最小规格，同 VPC，密码认证，不开公网 | 5–10 min | 实例 + 内网地址 |
| 6 | ECS | Ubuntu 22.04，2C4G 起（只跑 API）；FirmAE Worker 留本地 | 10 min | ECS 运行 + 安全组 |
| 7 | MaaS | 模型广场选 1 个模型，拿 Endpoint；API Key 不发人 | 5 min | 模型名/Endpoint（遮 Key） |
| 8 | AgentArts | 建智能体 `admission-auditor`，接 MaaS，加 Skill，发布网页/API | 10 min | 智能体 + 发布页 |
| 9 | CodeArts | 项目/仓库/Doer（已有截图） | 已完成 | 项目/仓库 |

**先开哪几个**：如果只想先跑通代码，开 **OBS + MaaS + CodeArts** 就够；VPC/RDS/DCS/ECS 等要做 API/部署时再开。  
**不要开**：CCE、WAF、HSS 企业版、DDoS 高防、公网 RDS/Redis、主账号 AK。  
**费用**：用代金券；ECS 不用就关机；RDS/DCS 选最小规格；OBS 用量很小；设置预算告警。

---

## 1. IAM：创建子用户和权限（先做）

### 步骤

1. 控制台搜索 **“统一身份认证服务 IAM”** → 进入 IAM。
2. **用户** → **创建用户**：
   - 用户名：`admission-dev`
   - 访问方式：勾选“编程访问”+“管理控制台访问”（按需）
   - 设置密码/首次登录改密。
3. **用户组** → 创建 `admission-devs`，把 `admission-dev` 加入。
4. 给用户组授权（按控制台实际策略名选择，最小权限）：
   - OBS：`OBS OperateAccess`（或只给指定桶的自定义策略）
   - MaaS/ModelArts：模型服务调用权限（按控制台策略）
   - CodeArts：项目/仓库/流水线开发者权限
   - SWR：`SWR Admin`（只在做镜像时给）
   - RDS/DCS：开发阶段可给 FullAccess，上线前收紧
5. 给子用户创建 **访问密钥 AK/SK**（只用一次，保存到密码管理器；不要写入仓库）。
6. 建议给主账号和子用户开 **MFA**。

### 链接

- IAM 产品页：<https://www.huaweicloud.com/product/iam.html>
- IAM 权限管理说明：<https://support.huaweicloud.com/productdesc-iam/iam_01_0036.html>

---

## 2. ModelArts Studio（MaaS）：AI 模型接入（先做）

> 你的决策：**路线 A**，只把 L0/L1 脱敏 evidence snippet 发给 MaaS。

### 步骤

1. 控制台搜索 **“ModelArts Studio”** 或 **“MaaS”**。
2. 进入后选择 Region，开通/申请 **预置模型服务**（免费额度以控制台为准）。
3. 在 **模型广场** 选择一个模型：
   - 盘古系列 / DeepSeek / 开源模型，具体以控制台为准；
   - 优先选支持中文、支持 JSON 输出/结构化输出的模型；
   - 先记下：模型名称、模型 ID、Endpoint/调用地址。
4. 在 **API Key 管理** 创建 API Key：
   - 名称：`admission-phase1`
   - 保存到本地环境变量，例如 `MAAS_API_KEY`；
   - 不要发聊天、不要提交 Git。
5. 用官方示例做一次最小调用（只发 “你好” 或一条脱敏 snippet），确认：
   - 能返回；
   - 延迟/计费正常；
   - 是否支持 JSON/函数调用。
6. 确认数据条款：
   - 是否用于训练；
   - 日志保留多久；
   - Region 是否符合学校要求。
   不满足就暂停，改用本地模型/专属部署。

### 链接

- MaaS 用户指南：<https://support.huaweicloud.com/usermanual-maas-modelarts/MaaS%E7%94%A8%E6%88%B7%E6%8C%87%E5%8D%97-pdf.pdf>
- ModelArts Studio 产品页：<https://www.huaweicloud.com/product/modelartsstudio.html>

> 如果控制台找不到 MaaS 入口，可能是 Region/内测/权限问题：先换 Region 或提交工单/申请体验；不要直接放弃，先用本地模型做 Phase 1 评测。

---

## 3. OBS：私有对象存储（先做）

### 步骤

1. 控制台搜索 **“对象存储服务 OBS”**。
2. **创建桶**：
   - 桶名：`admission-evidence-<队名缩写>-<region>`（全局唯一）
   - Region：与 MaaS/ECS 同 Region
   - 存储类别：标准存储
   - 桶策略：**私有**
   - 加密：SSE（按需）
   - 版本控制：可开
3. 建目录：
   ```text
   firmware/
   reports/
   ai-logs/
   ```
4. 如果浏览器直传，配置 **CORS**：
   - 允许来源：`http://localhost:8000`、后续域名
   - 方法：GET/PUT/POST/HEAD
   - 允许头：`*`
5. 访问方式：
   - 优先 ECS 委托/IAM 角色；
   - 或后端用临时 URL；
   - 不要把 AK/SK 写进前端。
6. 生命周期：30/90 天清理临时文件。

### 链接

- OBS 产品页：<https://www.huaweicloud.com/product/obs.html>
- 创建桶教程：<https://support.huaweicloud.com/intl/zh-cn/tr-central-201-usermanual-obs/zh-cn_topic_0045829088.html>

---

## 4. CodeArts：仓库、Doer、流水线（先做）

### 步骤

1. 控制台搜索 **“CodeArts”** → 进入 CodeArts。
2. 新建项目：`firmware-admission`。
3. **代码托管 Repo**：
   - 新建仓库，或 **导入仓库 → GitHub**；
   - 授权 GitHub，导入 `langqwu/firmware-admission`；
   - 确认 `main` 分支。
4. 打开 **CodeArts Doer / 码道 IDE**：
   - 打开项目根目录；
   - 选择模型（记录模型名）；
   - 确认 `.codeartsdoer/rules/` 已生效；
   - Skills 目录 `.codeartsdoer/skills/`（后续放部署 Skill）。
5. 用 CodeArts 生成/检查：
   - `Dockerfile`
   - `docker-compose.yml`
   - 构建/部署脚本
   - 每次保留对话截图 + commit。
6. 后续 **CodeArts Pipeline**：
   - 构建 Docker 镜像；
   - 推送 SWR；
   - 部署 ECS/CCE。

### 链接

- CodeArts 产品页：<https://www.huaweicloud.com/product/codearts.html>
- CodeArts Repo 同步仓库：<https://support.huaweicloud.com/intl/zh-cn/usermanual-codeartsrepo/codeartsrepo_03_0141.html>
- CodeArts 工具链实践：<https://support.huaweicloud.com/intl/zh-cn/bestpractice-codeartsagent/codeartsagent_bp_0053.html>

---

## 5. VPC + ECS：Web/Worker 运行环境（Web Demo 阶段再开）

### 步骤

1. 控制台搜索 **“虚拟私有云 VPC”**：
   - 创建 VPC：`10.0.0.0/16`
   - 子网：`10.0.1.0/24`
2. 创建安全组 `admission-sg`：
   - 入方向：22（你的公网 IP）、443（演示时按需）
   - 不开 5432/6379 到公网
3. 购买 **ECS**：
   - Region 同上；Ubuntu 22.04
   - 规格：**2C4G 起**（只跑 API）；如果要把 FirmAE/QEMU 放云上，再升到 **8C16G** 并确认 KVM；MVP 建议 Worker 留本地。
   - 系统盘 100GB
   - 绑定 EIP
   - 密钥对登录
4. 安装 Docker：
   ```bash
   sudo apt update
   sudo apt install -y docker.io docker-compose-plugin
   sudo systemctl enable --now docker
   ```
5. 克隆仓库，配置环境变量（MaaS Key、OBS、RDS/DCS），启动 API/worker。
6. FirmAE/QEMU 需要特权/网络命名空间；容器要 `privileged`，检查 `/dev/kvm`，没有 KVM 就用 TCG（慢）。

### 链接

- ECS 产品页：<https://www.huaweicloud.com/product/ecs.html>
- ECS 购买/SSH/Docker 教程（社区）：<https://bbs.huaweicloud.com/blogs/506779>

---

## 6. RDS for MySQL 8.0（Web Demo 阶段再开）

### 步骤

1. 控制台搜索 **“云数据库 RDS”** → 购买实例。
2. 选 **MySQL 8.0**（现有 `materials/rds_schema.sql` 是 MySQL 8.0；如果坚持 PostgreSQL，需要先改 DDL），最小规格（1C2G/2C4G 起），20–40GB。
3. 网络：选同一个 VPC/子网；安全组只允许 ECS。
4. 创建数据库 `firmware_admission`、用户 `admission_app`；字符集 `utf8mb4`。
5. 用 Skill/控制台 SQL 执行 `materials/rds_schema.sql`；校验 `SHOW TABLES` 六张表。
6. 不开放公网；本地调试用 ECS 跳板/端口转发。

### 链接

- RDS 产品页：<https://www.huaweicloud.com/product/rds.html>
- RDS PostgreSQL 购买：<https://support.huaweicloud.com/intl/zh-cn/qs-rds/rds_03_0065.html>

---

## 7. DCS for Redis（Web Demo 阶段再开）

### 步骤

1. 控制台搜索 **“分布式缓存服务 DCS”** → 购买 Redis。
2. 选 Redis 5/6，最小规格（1GB 起）。
3. 网络：同一个 VPC/子网；安全组只允许 ECS。
4. 设置密码/TLS（按需）。
5. 在 ECS 上用 `redis-cli` 测试连通。

### 链接

- DCS 产品页：<https://www.huaweicloud.com/product/dcs.html>
- 购买 Redis 实例：<https://support.huaweicloud.com/usermanual-dcs/dcs-ug-0713002.html>

---

## 8. SWR：镜像仓库（做 Docker 时再开）

1. 控制台搜索 **“容器镜像服务 SWR”**。
2. 创建组织 `admission`、命名空间 `phase1`。
3. `docker login` → `docker tag` → `docker push`。
4. CodeArts Pipeline 使用该镜像部署 ECS/CCE。

链接：<https://www.huaweicloud.com/product/swr.html>

---

## 9. AgentArts（Phase 1 单轮演示时再开）

1. 控制台搜索 **“AgentArts”** / **“智果”**。
2. 创建智能体 `admission-auditor`。
3. 模型连接：选 MaaS 的同一个模型/Endpoint。
4. 添加 Skill：
   - `semantic_audit`
   - `render_report`
5. 发布为网页渠道 + API；Phase 1 只做**单轮**“审计 + 报告”。AgentArts 自带文件上传不适合 10MB 固件，固件走 OBS 预签名链接，聊天里只传 `firmware_id`。
6. 保留创建/调用截图，作为 Skills 留痕。

链接：

- AgentArts 产品页：<https://www.huaweicloud.com/product/agentarts.html>
- 创建智能体：<https://support.huaweicloud.com/lowcode-agentarts/agentarts_05_0016.html>

---

## 10. 开通顺序与费用建议

### 推荐顺序

```text
1. IAM
2. MaaS（先领免费额度，跑 198 条 evidence 小评测）
3. OBS（私有桶）
4. CodeArts（导入仓库 + Doer）
   —— 到这里 Phase 1 离线/半离线可开工 ——
5. VPC + ECS（Web/Worker）
6. RDS + DCS
7. SWR + AgentArts（演示）
8. CCE/WAF（最后，能不上先不上）
```

### 费用

- MaaS：先用免费额度/低价模型，按 token；
- ECS：按量付费，演示完关机；
- RDS/DCS：最小规格，按小时；
- OBS：用量很小；
- CCE：非必要不上。

---

## 11. 完成后请给我这些信息（不要发密钥）

| 项 | 需要提供 | 不要提供 |
|---|---|---|
| Region | 区域名 | — |
| MaaS | 模型名、Endpoint/调用方式、免费额度 | API Key |
| OBS | 桶名、Region、目录 | AK/SK |
| CodeArts | 项目/仓库 URL、Doer 模型名 | 密码 |
| ECS | 公网 IP、SSH 用户 | 密码/私钥 |
| RDS | 内网 endpoint、端口、库名、用户名 | 密码 |
| DCS | 内网 endpoint、端口 | 密码 |
| SWR | 组织/命名空间 | 密码 |
| AgentArts | 工作空间/智能体 ID | API Key |

---

## 12. 最小验收

- [ ] IAM 子用户可登录，未使用主账号 AK
- [ ] MaaS 能返回一次测试调用，模型名已记录
- [ ] OBS 私有桶创建成功，外网匿名不可读
- [ ] CodeArts 已导入仓库，Doer 可用
- [ ] （Web Demo）ECS 可 SSH，Docker 可用
- [ ] （Web Demo）RDS/DCS 内网连通
- [ ] （演示）AgentArts 单轮调用成功
