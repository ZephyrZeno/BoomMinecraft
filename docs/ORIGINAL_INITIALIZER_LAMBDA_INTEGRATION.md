# Original initializer Lambda full-image integration

后续[原版 serialization.codecs 方法族接线](ORIGINAL_SERIALIZATION_CODECS.md)已越过本轮的
ListCodec 停点。下文保留本轮 445 对象镜像的实际验证范围。

原版 `axw.<clinit>()V` 的 40 个零捕获 Lambda 已作为真实汇编代码和普通类元数据
接入完整的 445 对象候选镜像。原版入口实际越过此前的 BCI26／CP1407／row2391，
下一处停止点为 `com/mojang/serialization/codecs/ListCodec.toString()Ljava/lang/String;`，
原 UID222683／class26742／诊断 row64344。Main 初始化和调用标志为 1，返回标志为 0。
完整原版启动、世界、客户端画面与游戏性能均未验收。

这轮使用已验证的[初始化 Lambda 汇编后端](NORMAL_LAMBDA_INITIALIZER_ASSEMBLY.md)，
没有重写原 Java 业务方法、替换 Main、加入 JVM／GraalVM 回退或图形回退。
所有游戏侧新增执行代码仍为自研后端生成的 x64 汇编。

| 接线内容 | 已验证范围 |
| --- | --- |
| 普通生成类 | 40 个类、120 个方法、零捕获字段；保留既有普通类及 200 个隐藏类槽位／25 个模板 |
| 原版实现依赖 | 71 个原方法、191 个完整编译器过程、19 个原类状态 |
| 原静态字段 | 9 个引用、62 个标量，共 71 个真实 Field64／存储绑定 |
| 异常分派 | 两个原 Code 的异常处理表，保留范围、处理器顺序及原加载器解析的捕获类型 |
| 成员和链接数据 | NMTH／MHRM／MHCT、构造器、签名、常量池、归档、类型及分派数据共同接线 |
| 堆栈与根 | 83,996 条原版可见帧记录；57 段完整根快照；29,413 个普通根单元 |
| 完整镜像 | 445 个对象；52 个新增／替换对象；393 个父对象原样保留 |
| 物理核对 | 上述 52 个对象及三个保留观察依赖，共 55 个对象完成完整 COFF→PE 核对 |

新增成员生产者 `scripts/normal-lambda-initializer-members-source.py` 对每个原现场重放来源资格，
并用独立 Class 语义校验器调用未改变的普通成员表生产函数。
40 个类保留实际构造器声明；80 个工厂／SAM 进入普通方法与调用目标表，
40 个构造器继续使用单独的构造器服务。有效 nest 来自原 JDK 工厂的 NESTMATE／STRONG
来源及真实宿主行，原 Class 文件没有伪造 NestHost／NestMembers。
`tests/normal_lambda_initializer_members.py` 通过完整重放和八个拒例。

完整链接先暴露了两个真实缺口，均已按来源补齐。
首先，已选择原构造器 Code 并不代表其分配类已具备初始化描述符。
两个 JOML 分配目标通过原 `new` 指令及 REF8 实现记录确定，随后让原类初始化选择器
递归选择真实状态及依赖。补入了原 ClassDescriptor、两个初始化过程、失败根及两个
serialVersionUID 标量；没有生成空描述符，也没有跳过目标类初始化。

其次，两个原业务方法需要此前独立拥有的异常表。
新增 `scripts/original-handler-data-source.py` 从原 Class 的 Code 读取有序异常区间，
核对指令边界、完整方法／类身份、真实 Throwable 和原加载器解析的捕获类型，
独立重建只读表，再与自研编译器缓存的整个表及散列比较。
`tests/original_handler_data_source.py` 对两个真实方法完成来源／实际构建输入重放，
六个拒例覆盖非法边界、空区间、非 Throwable 捕获和身份／摘要改变。
该 API 不生成替代 Java Code。

最终静态目录包含 28,351 条绑定；既有 28,280 条记录、字段 ID 和根索引保持。
新引用字段位于已登记的普通根区，标量字段的 root_index 必须为 `0xffffffff`。
实际 PE 独立核对了全部 71 个原 Field64 字节、实际目录、来源摘要、根计数及存储身份。
新增失败根区的 40 个物理单元和别名进入完整根消费者；选中目录为 47 段／50,122 单元，
完整快照 Frame 为 968 字节。原错误处理、Main 调用和资源生命周期过程保持。

既有 188 个 ABI1 完整签名键通过 204 次真实汇编规范化调用重算；
一个 ABI2 消费者通过真实汇编输出和完整来源重投影更新。
未手改签名包的容量字段。常量池新增 Class 引用同时处理原数组 TYPE 身份，
不能把数组当作普通 Class 声明查找。所有新增目标均依赖实际对象链接，PE 导出数量保持 65,270。

独立 PE 检查从当前 445 个输入对象核对真实最终镜像，覆盖代码、只读／可写数据、
命名重定位、初始 BSS、unwind 和完整保留目标闭包；不存在可写可执行节。
原硬件观察依赖、HDCP6 内核与运行时 DLL 保持原对象；没有用旧 RVA 或旧 PE 检查结果冒充新镜像。

随后在本项目隔离目录实际运行原版入口，自然退出 86，无超时。
严格报告检查确认 cleanup_flags7、native_error0、无遗留监视器持有，
Signal、Reference／Wait／Parker、JIMAGE、文件／映射与原生内存生命周期检查通过。
原 Context 保留 row64344，没有修改报告字节或把新停点归一化为成功。

另一独立拥有进程使用只读硬件返回点观察 CP1407 工厂，确认实际返回非空对象：
TypeID112065、普通布局、payload0、reference_prefix0、合法管理堆块和对应 RTYP 行，
Context kind0／pending0。只修改了该进程的硬件调试寄存器，没有修改代码、Java 数据或 Context。
这证明首个新工厂实际完成，不证明 40 个工厂或 SAM 全部执行，也不证明整个原初始化器已返回。

本机权威回执保存在忽略目录 `.boom/axw-initializer-integration-v747-a`：

| 回执 | 内容 |
| --- | --- |
| `image-c/verification.json` | 当前实际完整链接及 52 个改变对象 |
| `PE-c/verification.json` | 当前 55 个物理物化、完整命名闭包与根边界 |
| `run-a/execution.json`、`run-a/strict-reports.json` | 未调试原版入口及严格资源检查 |
| `factory-observation-a/verification.json` | CP1407 真实工厂返回值只读观测 |
| `original-components-machine-b/verification.json` | 原类状态、诊断及最终静态目录 |
| `handler-machine-a/verification.json` | 两个只读原异常表 |
| `member-tests-a/verification.json`、`handler-tests-a/verification.json` | 两个新增正式 API 的重放与拒例 |
| `context-final/handoff.json`、`final-audit-a.json` | 159 个实际来源 owner、当前模型和综合审计 |

早期 `image-a` 是缺四个符号的失败链接，`image-b` 完成链接后在回执生成中失败；
二者都不作为当前运行权威。最初的静态目录容量投影也不能代替最终包含 71 个字段的模型，
当前有效模型由完整上下文和状态明确指向。

下一步继续选择并执行原 `ListCodec.toString()` 及其真正依赖，再沿实际入口推进。
完整服务器／世界、原版客户端到汇编 Vulkan、启动器自动启动闭环和游戏内多核／GPU／内存优化
仍是持续目标。没有执行需要账号的测试，没有读取其他启动器账号或世界，也没有使用 Computer Use。
