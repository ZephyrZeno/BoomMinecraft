# 语言资源原版代码批量接入

面向 Minecraft Java 版 1.21.1、Windows x64 的自研 Java 字节码到汇编后端。本批从已具备原版状态资格的资源类中批量选择2,491个剩余入口，再加入4个原版依赖方法；游戏执行仍使用汇编，没有 JVM/GraalVM 或 Rust 游戏运行时回退。

**完整原版、客户端界面、世界创建及游戏内多核/GPU/内存性能验收仍未完成。** 接入的方法总数不是已执行的方法数，也不是游戏完成百分比。

## 实际执行边界

本次实际汇编入口记录 Context kind `0xb001`、UID150577、PC71，首个诊断行为54337。下一项来源核对为原版目标 `sun/util/resources/LocaleData$LocaleDataStrategy.getResourceBundleProviderType(Ljava/lang/String;Ljava/util/Locale;)Ljava/lang/Class;`（UID150651，Code 16字节，尚未接入）。

自然退出86，清理标志7、native error为0，stderr为空。System标记为[1, 1, 1]，Main标记仍为[0, 0, 0]。未启动客户端窗口、登录账号或测试世界；本记录不是完整游戏启动证明。

## 已验证的完整批次

| 内容 | 范围 |
| --- | --- |
| 原版方法 | 新增2,495个；累计已选92,275个 |
| 汇编过程 | 5,049个完整过程，逐个核对原始Class/Code与完整PROC摘要，按过程边界分26块独立配对汇编 |
| Class状态 | 新增 `LocaleData$LocaleDataStrategy`、`LocaleData$SupplementaryStrategy`；累计45,315个，原版ID和命名空间不变 |
| 调用与异常数据 | 59个原版分派约束、25张完整接收者表、6组原版异常表；保留全部接收者，不裁剪未实现分支 |
| 元数据和根 | 3个Class字面量调用点核对已有所有者；5个静态字段绑定，普通静态根73,119个，STE行94,425 |
| 方法句柄 | 只在真实Code配对后更新就绪记录；ready/pending/gap为76,355/80,844/272,559 |
| 实际映像 | 789个对象、516个来源所有者；33个变更对象完成PE指令、数据、重定位、展开及引用闭包核对 |

新Class描述符保持未初始化；新增引用和失败单元分别核对COFF可写BSS与实际PE位置，不预置成功状态。既有构造目录、生成类及根跨度保留。

## 批量构建工具与未实现边界

新增[校验读取会话](../scripts/original-source-projection-session.py)在投影前后核对全部共享输入，并校验读取期间的文件身份；只克隆原始读取/投影函数的私有绑定，不改写已发布模块或Code资格。新增[词法投影工具](../scripts/original-source-projection-lexical-source.py)只把两处逐行符号扫描的空白匹配约束到横向空白，避免跨越长空行串回溯；完整原版过程字节及摘要仍逐个核对。10项读取会话测试、7项词法回归通过。

完整原始来源回执保留。大回执使用流式解析生成有原文件摘要引用的消费视图，只省去重复的缓存引用/绑定负载；原始Class、Code、PROC、输入和完整回执仍保留，不把该消费视图当作重新资格审定。26块编译使用2个构建工作线程，这不是游戏运行时多核性能验收。

32个已由真实Code替代的普通诊断入口退休，追加224条尚未实现的目标诊断。1227条已补齐构造停点退休，另保留或追加必要回调；当前待实现构造停点41,138条。未实现目标仍明确停机，不返回假成功。

## 文件管理与回执

辅助进程隐藏启动、日志落盘。对33份已确认重复的忽略目录汇编使用原子硬链接替换，去重2,087,501,376字节；原版输入、源码、存档、必要回执和独立对象对保留。清理后重新核对全部4,690个当前输入。生成产物和一次性脚本仅留在忽略目录，不提交Git。

以下路径相对于 `.boom/locale-resource-code-v874-a/`：

| 回执 | SHA256 |
| --- | --- |
| `final-verification-a.json` | `d4ffd38b118ffd42db5c5b5a1165fa1eec9855874b2bae807f08c095a0876ad7` |
| `image-a/verification.json` | `caf7ab4a75966a7df610fdd46fe4e8fb98f5c8ae6bf3ad76345fe80ee4532592` |
| `PE-b/verification.json` | `5fa58c83e17b7c87b52953471bf83b37a3e4af6cebc72dafa91d78f9c07c2aab` |
| `next-source-a.json` | `15bc9e26b7c359842441d1f5017300427cfeb3655ae8a085c6866cca081c7a1a` |
| `source-consumer-c/verification.json` | `cb94e35f16cfd3c6c5d94a7bb4576e9b83971f7e55f025264f4b43a3514db3f1` |

前一阶段见[CLDR日历代码批量接入](CLDR_CALENDAR_CODE_BATCH.md)。后续按真实停点推进资源加载等原版依赖，继续以实际入口验证。
