# Gallery Relay 展陈安全分发

Gallery Relay 向公共展馆的在线终端分发获批的展陈素材。策展人员为一份展包的确切内容签名，审核人员批准该固定版本，发布人员分别向各分馆发布。终端按其所属场馆领用当前展包，分段获取素材，核验完整字节后使用设备密钥确认安装。监管人员可撤回展包或停用展陈签发密钥。服务随即关闭受影响的下载、阻断该版本的播放，并在同一分馆的发布历史中选择仍可信的版本供终端领用。

## 运行与配置

使用 Node.js 22.23.4 和 npm 10.9.9。服务依赖内置的 SQLite、HTTP 和 Ed25519。通过 `npm test` 运行测试，通过 `npm run build` 检查语法，通过 `npm run acceptance` 验证 HTTP 交付、撤回及重启恢复。验证使用本机回环地址与合成素材。

启动前为 `GALLERY_ADMIN_TOKEN` 设置本地随机生成的凭据，至少 32 个 base64url 字符。重新打开该数据库时须提供同一凭据。执行 `npm start` 启动。可以通过 `GALLERY_DB` 和 `GALLERY_PORT` 设置 SQLite 路径和端口，默认值为 `gallery.sqlite` 和 8080。服务在 127.0.0.1 监听。若终端在另一台主机上，使用 HTTPS 反向代理接入，并保留方法、Range、If-Match 和服务的缓存控制响应头。SQLite 数据库、WAL 文件及凭据目录应只有对应的服务账号可访问。备份时使用与 SQLite 一致的备份方式。

`GALLERY_LEASE_MS` 用于设置租约有效期，范围是 1,000 至 900,000 毫秒，默认 120,000 毫秒。接口时刻采用 Unix 毫秒。终端与服务的时钟误差应小于预期传输窗口。服务使用自身时钟裁定有效期，终端在开始安装时也会检查本地时钟。

## 馆方角色和操作

调用时通过 `Authorization: Bearer` 传递相应操作者的凭据。JSON 请求使用 `Content-Type: application/json`。登记响应仅在签发凭据时返回令牌，领用方应妥善保存。Ed25519 私钥保留在签名者所在的制作环境或设备中。终端通过可信的配置过程固定允许使用的策展公钥。

| 角色 | 方法与路径 | 输入或用途 |
| --- | --- | --- |
| 管理员 | `POST /v1/operators` | `name` 和 `role`。支持 curator、reviewer、publisher、guardian、auditor |
| 管理员 | `POST /v1/exhibits` | `exhibit` 和 `label` |
| 管理员 | `POST /v1/channels` | `venue` 和 `exhibit` |
| 管理员 | `POST /v1/keys` | `curator`、`keyId` 和 `publicKey`。公钥使用 base64url 编码的 Ed25519 SPKI DER |
| 管理员 | `POST /v1/terminals` | `terminal`、`venue`、`keyId`、`publicKey`、`formats`、字节容量 `capacity` |
| 管理员 | `POST /v1/principals/{name}/suspend` | `reason`。永久停用该凭据 |
| 策展员 | `PUT /v1/artifacts/{digest}` | 原始字节，类型为 application/octet-stream。摘要采用小写十六进制 SHA-256 |
| 策展员 | `POST /v1/manifests` | 带 `body` 与 `signature` 的签名信封 |
| 审核员 | `POST /v1/manifests/{digest}/review` | `result` 取 approved 或 rejected，附 `reason` |
| 发布员 | `POST /v1/channels/{venue}/{exhibit}/publish` | `manifest` 摘要与当前通道的 `expectedEpoch` |
| 发布员 | `POST /v1/manifests/{digest}/seal` | 为已批准展包生成密封副本，供预置使用。空 JSON 正文 |
| 发布员 | `POST /v1/channels/{venue}/{exhibit}/schedule` | `showAt`（Unix 毫秒）。更新展出时刻并使该分馆现有解封许可失效 |
| 监管员 | `POST /v1/manifests/{digest}/withdraw` | `reason`。适用于使用该展包的全部分馆 |
| 监管员 | `POST /v1/keys/{keyId}/distrust` | `reason`。停用该密钥签发的全部展包 |
| 监管员 | `POST /v1/unseals/{grant}/revoke` | `reason`。签发后停播，保留已签发记录 |
| 馆方人员 | `GET /v1/manifests/{digest}`、`GET /v1/channels/{venue}/{exhibit}` | 查询版本清单、审批记录及通道世代 |
| 管理员、监管员、审计员 | `GET /v1/terminals/{terminal}/screens/{exhibit}` | 查看安装记录、可领版本、密封预置与解封记录、放映决定 |
| 管理员、审计员 | `GET /v1/audit/entries`、`GET /v1/audit/integrity` | 分页查看操作记录，检查审计链 |

清单正文包含 `schema: 1`、展品 `exhibit`、正整数 `serial`、`keyId` 及 1 至 24 个 `items`。每个素材条目包含唯一的逻辑槽位 `slot`、摘要 `digest`、长度 `size` 和格式 `format`。每个摘要对应不可修改的素材，大小上限为 2 MiB。支持 audio/ogg、image/png、text/plain 和 video/mp4 四种格式声明。声明用于核对终端兼容性，媒体是否适合播放由馆方审核。多个槽位引用同一摘要时，计算展包容量只计一次。

使用 `lib/trust/signatures.js` 的 `signDocument(privateKey, 'exhibit', body)` 签署清单。原文由 UTF-8 的 `gallery-relay/v1/exhibit`、换行及规范 JSON 拼接而成。对象键递归排序，数组保留顺序。清单摘要由不含签名域前缀的规范 JSON 正文计算。同一展品的序号绑定唯一正文。材料修改或被拒绝后，须另建序号提交审批。

通道第一次发布使用世代 0 作为期望值，通道变化后世代递增。常规发布的序号必须大于本通道历史上已发布的最高序号。新版发布后，内容仍可信的已安装旧版可继续播放。撤回展包或停用其签发密钥时，服务会关闭其开放租约，并禁止播放已安装的受影响版本。若同一通道存在更早发布且仍可信的展包，服务选择最近的一份并分配新世代。回退后，常规发布仍须超过原序号水位。撤回某个清单时，其他仍获授权的展包可以继续使用相同字节。

### 密封展包与开馆解封

布展期间可把已批准的展包预置到设备，但明文只应到达获准播放的终端。发布员先调用 `POST /v1/manifests/{digest}/seal` 生成密封副本。密封使用服务端一次性生成的展包密钥，每个素材以 AES-256-GCM 加密并生成独立的 `sealedDigest`。服务保留展包密钥，只有签发解封许可时才把它封装给目标终端。

终端调用 `POST /v1/presets/{exhibit}` 按当前分馆发布领取预置单。响应给出密封清单 `sealed.items`（每项包含原摘要 `digest`、密封摘要 `sealedDigest` 和密封长度 `sealedSize`）。密封分段通过 `GET /v1/presets/{preset}/items/{slot}` 获取，规则与租约分段相同但 `If-Match` 使用 `sealedDigest`。缓存介质上只有密文和密封清单；未取得解封许可前无法读出媒体。预置单绑定终端、分馆、清单和世代，分馆发布变化后旧预置单立即返回 410，缓存的密文仍可继续用于同一展包的后续预置。

预置完成后终端以签名域 `preset` 提交回执：`schema: 2`、`terminal`、`keyId`、`preset`、`manifest`、`epoch` 与每项的 `slot`、`digest`、`sealedDigest`。服务核对登记密钥、预置单、分馆世代和全部槽位后才记录 `preset_confirmations`，并将安装状态标为 `sealed`。这一步只证明终端拿到了密封内容，不产生解封资格。

开馆清点完成后，发布员用 `POST /v1/channels/{venue}/{exhibit}/schedule` 设定 `showAt`。终端随后调用 `POST /v1/unseals` 并提交 `{ "preset": ... }`。服务核对确切展包、终端公钥、当前分馆发布、展出时刻和预置确认后签发许可，并把展包密钥用终端 Ed25519 公钥派生的 X25519 共享密钥封装。响应包含 `grant`、`manifest`、`epoch`、`showAt`、`showRevision`、`ephemeralKey` 和 `wrappedKey`。展出现在之前或没有预置确认时不能获得许可。设备更换后，新终端凭自己登记的公钥重新预置并领取新许可，旧设备的预置或确认结果不会转换为解封资格。

同一预置单、同一展出时刻的有效许可是幂等的：响应中断后终端可重取同一 `grant`。再次调整 `showAt` 会提升 `showRevision`，现有许可标记为 `show_rescheduled` 并停止播放，终端可在新时刻重新申领。

终端解开封装后，在本地逐个解密并核对明文与批准的 `digest` 和长度，然后以签名域 `unseal` 提交安装回执（`schema: 2`、`grant`、`manifest`、`epoch`、`showAt`、`showRevision` 与完整的 `slot`/`digest` 列表），通过 `POST /v1/receipts` 提交。服务核对许可与展包完整一致后才把状态标为 `installed`。设备只有在解封所得与批准展包完全一致时才会签发这份安装证明。

监管员可对已签发许可调用 `POST /v1/unseals/{grant}/revoke`。播放状态此时变为 `revoked`（`unseal_revoked`），与从未获得许可的 `sealed` 状态相互区分；已签发的许可和撤回记录保留在审计中，换机或重新预置不会抹去。撤回展包或停用签发密钥的既有规则同样适用于已解封的安装。`GET /v1/terminals/{terminal}/screens/{exhibit}` 的 `preparation` 字段列出预置单、许可及其撤回时间，供值班人员核对某台机器只完成了密封预置，还是已完成核验与安装。

普通在线展包仍沿用原有 `POST /v1/offers/{exhibit}` 与租约分段流程，不受密封流程影响。

## 终端协议

| 方法与路径 | 行为 |
| --- | --- |
| `POST /v1/offers/{exhibit}` | 按终端、分馆、展品、清单及世代签发或复用有效租约，核对格式和容量 |
| `GET /v1/leases/{lease}/items/{slot}` | 依 `Range: bytes=first-last` 获取闭区间，每段不超过 65,536 字节。`If-Match` 须使用带引号的精确摘要。成功响应为 206，携带 ETag 和 Content-Range |
| `DELETE /v1/leases/{lease}` | 释放调用方持有的开放租约 |
| `POST /v1/presets/{exhibit}` | 为密封预置签发或复用预置单，返回密封清单，核对容量 |
| `GET /v1/presets/{exhibit}` | 查询当前可用的预置单 |
| `GET /v1/presets/{preset}/package` | 按预置单取回密封清单与密文摘要 |
| `GET /v1/presets/{preset}/items/{slot}` | 获取密文闭区间，`If-Match` 使用 `sealedDigest`，其余规则同租约分段 |
| `POST /v1/presets/{preset}/confirm` | 核验预置签名回执、预置单、世代和完整槽位，记录 `sealed` 状态 |
| `POST /v1/unseals` | 核对展包、终端公钥、当前发布、展出时刻和预置确认后签发解封许可 |
| `GET /v1/unseals/{grant}` | 重新获取同一份仍有效的许可 |
| `POST /v1/receipts` | 核验设备签名与租约（普通安装）或许可（解封安装），在同一事务中更新安装状态 |
| `GET /v1/screens/{exhibit}` | 查询已安装版本、可领取版本及播放许可 |

回执采用 `body` 和 `signature`，签名域为 `receipt`。正文包含 `schema: 1`、`terminal`、`keyId`、`lease`、`manifest`、`epoch` 与 `items`。每个条目记录 `slot` 和 `digest`。回执是终端的签名声明，服务将其与已登记的设备密钥和租约对照。随项目提供的终端程序在本地核验展包并完成落盘后才签名。重传同一已确认正文时，服务返回原回执和最新放映状态。新的回执需要使用仍有效的租约。终端再次查状态即可获知放映授权的变化。解封安装的回执使用 `POST /v1/receipts` 的同一端点：正文带 `grant` 而不是 `lease`，签名域为 `unseal`，服务据其区分两类安装。

密文只可能由密封流程产生，解封许可只会在展出时刻之后签发给已登记公钥的目标终端。终端在落盘前核对明文摘要；服务在安装回执中再核对许可、展包与完整槽位。缓存介质和暂未获准试播的机器即使拿到全部密文也无法读取，除非它们持有对应终端私钥并获得许可。

在终端用进程管理器传入 `GALLERY_TERMINAL_TOKEN` 后，可通过 `node terminal.js path/to/config.json install garden` 安装展品。密封流程使用同一配置：`prepare` 领取预置单、下载密文并提交预置回执，`unseal` 在展出时刻领取许可、解封落盘并提交安装回执，`status` 查询当前放映状态。预置密文放在 `root/sealed/<manifest>`，解封后的明文放在 `root/installed/<manifest>`；旧的普通安装缓存仍在 `root/<manifest>`，`playback` 会依次尝试这两个目录。配置由 `address`、`terminal`、`keyId`、`privateKeyPath`、`root` 和 `trustedKeys` 组成。私钥采用 PEM 文件，文件相对路径从配置文件所在目录解析。`trustedKeys` 保存策展密钥标识与公钥的映射。缓存应放在终端账号独占的本地目录。终端先下载到临时目录，验证通过后重命名目录使其生效。已经验证过的缓存可以直接重用，缓存校验不通过时需移走或隔离该清单的目录后再试。

使用同一配置和 `playback` 动作获取可放映目录。播放器在开播前和播出期间查询状态，授权终止或无法读取状态时停播。目录内的 `manifest.json` 给出逻辑槽位，媒体文件以摘要命名。解码和展示由播放器完成。

## 审计与故障处理

服务分别保存审批、通道、租约和回执数据，并为有实质影响的操作生成带序号的串联审计记录。审计分页使用 `after` 和 `limit`，单页最多 100 条。服务启动时验证已有记录链。定期将末尾摘要和序号保存到独立受保护的介质，可作为后续核对的信任据点。数据库仍须按馆方规则备份及保护。

收到 409 时先检查业务状态，例如发布世代过时、缺少审批或设备容量不足。发布应从最新的通道状态重试。传输返回 410 表示原授权结束，应申请新租约并核对新旧展包。返回 412 表示请求钉住的摘要与获配槽位不符。返回 503 时根据响应的 `error` 字段区分暂时忙碌和素材完整性问题。
