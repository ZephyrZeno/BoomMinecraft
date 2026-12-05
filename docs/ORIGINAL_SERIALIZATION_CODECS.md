# Original serialization.codecs assembly integration

后续[私有接口 Lambda 汇编接线](PRIVATE_INTERFACE_LAMBDA.md)已越过本轮的 Codec.fieldOf
停点。下文保留本轮 448 对象镜像的实际验证范围。

自研字节码到汇编后端已把 `com/mojang/serialization/codecs/` 方法族及其原始依赖
接入 448 对象候选镜像。实际原版入口越过此前的 `ListCodec.toString()`／row64344；
只读硬件返回点观察确认原方法返回真实管理堆字符串 `ListCodec[Float]`，Context 无错误。
下一停点是 `com/mojang/serialization/Codec.fieldOf(String)MapCodec` 的 CP179，
该处仍缺捕获 Codec 和 String 的 Supplier Lambda 接线。Main 标志保持 110：已初始化、
已调用、尚未返回。完整原版、世界和客户端启动均未验收。

本轮延续[初始化 Lambda 完整镜像](ORIGINAL_INITIALIZER_LAMBDA_INTEGRATION.md)，
游戏侧执行代码由自研后端生成 x64 汇编。没有加入 JVM／GraalVM 回退，
没有改写原 Java 业务方法或把未实现的调用变成成功返回。

| 内容 | 本轮实际验证范围 |
| --- | --- |
| 原始输入 | 锁定的 datafixerupper 8.0.16 JAR；该 codecs 包的 32 个原 Class、284 个方法声明 |
| Code 选择 | 包内 256 个尚未选择的原 Code 根，加真实依赖共 267 个新增原方法 |
| 汇编生成 | 815 个编译器过程；实际与规范汇编／COFF 配对 |
| 类初始化与字段 | 12 个真实原类状态、12 个失败原因根、三个原静态引用字段；无新标量字段 |
| 分派数据 | 237 个原调用点、38 个完整接收者表，保持加载器、原 CP／Code 身份及全部接收者 |
| 字符串拼接 | 33 个原始 StringConcatFactory 现场及完整只读转换数据 |
| 可见堆栈 | 增加 267 条原方法记录，共 84,263 条；旧帧事实保持 |
| 实际镜像 | 448 个对象；四个替换、三个新增、441 个父对象原样保留 |
| 实际 PE | 七个改变对象及五个保留依赖，共 12 个对象重新物化核对；完整命名重定位闭包通过 |
| 根与静态目录 | 57 段根快照、29,428 个普通根、28,354 条静态字段绑定 |

三个静态引用的实际 Field64、绑定存储及已登记根位置经过独立 PE 检查。
所有旧静态目录记录按原字段身份比较，原根索引保持；新增记录按字段排序插入。
普通根从 29,413 增至 29,428。选中根目录仍为 47 段／50,122 单元，
原入口通过动态普通根计数读取新增单元。原有完整根快照和错误清理边界保持。

本轮没有改变数值命名空间：type112105、method537117、field195167、runtimeRows106219。
完整链接使用 65,270 个既有 PE 导出，没有通过增加导出来替代原调用目标接线。
当前 162 个元数据来源对象均实际存在于 448 对象图中，并且各自仅有一个有效拥有者。
当前上下文更新 UFST 模型和帧记录来源，保留未改变的成员、签名、常量池、归档、
根消费者及此前原异常表的实际来源。

只读分派数据生产者按原 Class、CP、Code 和加载器独立重建完整表，并与编译器缓存
整体比较。四组检查和八个拒例通过，覆盖接收者删减、缺失现场、来源／调用者改变、
错误加载器与缓存摘要。字符串拼接生产者按原引导方法、字面量、参数顺序和原 String
转换重放；三组检查和十一个拒例通过。数据接通不代表所有表内目标 Code 已实现，
未选择的目标继续保留明确停止诊断。

267 个原方法接线后，129 个旧停止过程被相应真实实现取代，其中 117 个为原方法，
12 个为原类初始化入口。新发现的 111 个未实现协议现场和 57 个待选原方法保留来源
资格及明确诊断。它们是本轮静态发现的依赖，不能当作实际启动剩余次数或完成百分比。
本轮没有新增原异常表数据，先前实际链接的异常表保持。

独立最终 PE 检查覆盖改变对象的代码、只读／可写数据、命名重定位、BSS、unwind
及保留命名目标闭包，无可写可执行节。五个保留依赖为当前 JCLS、Entry、归档引擎、
归档查询及原 native41586 入口；这些依赖按当前镜像重新核对。保留 HDCP6 内核和
运行时 DLL，没有用父镜像的 RVA 代替当前结果，也不声称重新物化了全部 448 个对象。

随后在本项目隔离目录实际执行未调试原版入口，自然退出 86，无超时。
严格报告检查确认 cleanup_flags7、native_error0、无遗留监视器持有，Signal、
Reference／Wait／Parker、JIMAGE、文件／映射及原生内存生命周期检查通过。
原报告保留真实 kind45057／row132565，Main 返回标志仍为 0。

另一独立拥有进程只在原 `ListCodec.toString()` 汇编尾部设置硬件观察点。
原接收者类型为 26742，真实 elementCodec 类型为 26634，返回 String 类型为 4680，
实际文本为 `ListCodec[Float]`，Context kind0／pending0。记录同时保留原 CP101 的
StringConcatFactory 计划、返回值和管理堆布局；没有单独观察 elementCodec.toString。
仅修改该进程的硬件调试寄存器，没有修改 Java 数据、Context 或代码字节。
这证明该原方法实际正常返回，不证明全部 267 个方法都被执行或 Main 已执行完毕。

本机回执保存在忽略目录 `.boom/serialization-codecs-original-code-v748-a`：

| 回执 | 含义 |
| --- | --- |
| `source-b/verification.json`、`source-b/closure.json` | 最终原始来源增量及明确未实现依赖 |
| `machine-a/verification.json`、`data-machine-a/verification.json` | 原方法／类状态／静态目录及分派、拼接数据 |
| `frame-machine-a/verification.json` | 267 条新增原帧及旧事实保持 |
| `image-a/verification.json`、`PE-a/verification.json` | 448 对象实际链接与 12 个物理物化 |
| `dispatch-tests-a/verification.json`、`concat-tests-a/verification.json` | 正式生产者重放及拒例 |
| `run-a/execution.json`、`run-a/strict-reports.json` | 实际原版入口和严格资源检查 |
| `capture-return-a/verification.json` | 原 ListCodec 的实际 String 返回值观察 |
| `next-frontier-a.json` | Codec.fieldOf／CP179 的原始来源和实际停点 |
| `context-final/handoff.json`、`final-audit-a.json` | 当前 162 个实际来源拥有者和综合审计 |

下一步沿实际入口补齐 `Codec.fieldOf` 捕获两个引用的 Supplier Lambda 及其依赖。
完整服务器与隔离世界启动、原版客户端到汇编 Vulkan、启动器自动启动闭环，以及
游戏内多核／GPU／内存优化仍未完成。本轮没有执行图形或游戏性能测试，独立 Vulkan
和并发组件的既有测试不能用于证明完整游戏或提速。启动器继续只有玩家启动入口，
编译与准备属于启动流程；未执行账号测试、未读取其他启动器或已有世界，未使用 Computer Use。
