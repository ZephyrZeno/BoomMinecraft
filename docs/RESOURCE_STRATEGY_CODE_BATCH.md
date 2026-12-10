# 资源策略原版代码批量接入

继续 Minecraft Java 版 1.21.1、Windows x64 自研字节码到汇编后端。批量核对已具备原版状态资格的资源族与当前完整接收者表目标，231个剩余原版方法全部具备缓存后端资格，按原始Class/Code接入478个完整汇编过程。

**完整原版、客户端界面、世界创建及游戏内多核/GPU/内存性能验收仍未完成。** 本批接入数不是全部已执行的方法数或游戏完成百分比；游戏执行没有 JVM/GraalVM 或 Rust 运行时回退。

## 实际执行边界

原版汇编入口越过此前的 `LocaleDataStrategy.getResourceBundleProviderType`（UID150651）停点。本次执行到已接入的 `Proxy$ProxyBuilder.defineProxyClass`（UID50646、PC122、CP77），实际调用 `JavaLangAccess.defineClass`。Context kind为20、普通诊断行为零；这不是缺失的原版方法体或构造停点。

自然退出70，清理标志7，native error为0，stderr为空。System标记[1, 1, 1]，Main标记[0, 0, 0]。没有客户端窗口、账号登录或世界测试；这是原版汇编开发入口验证，不是完整游戏启动证明。

独立创建的隐藏观察进程只设置硬件调试寄存器、不写代码、Context或Java数据。真实首个错误写入点为 `boom_class_bytes_match`，RVA `0x8e7aad1`，实际错误值20；该小型保留对象另在当前PE中完整核对。新请求为`jdk/proxy1/$Proxy9`，实现 `java/lang/annotation/Documented`，原始Classfile为2611字节，bootstrap loader为零、Module为65、原始ProtectionDomain为NULL，当前九个具名来源条目不含该类。

捕获Classfile的SHA256为 `0e26b364c18e319b069cbfbcef0deef39ca3edabc010d2141f1355b14981a9a2`，与此前仅来源候选的Documented代理相同。该候选基于旧命名空间和442项编译输入，尚未接入当前图；下一步须重新绑定当前命名空间及445项输入，再完成完整汇编/元数据/PE/运行验证，不能直接复用旧ID或把候选当作已实现。

## 本批已验证范围

| 内容 | 范围 |
| --- | --- |
| 原版Code | 新增231个方法、478个完整过程；累计已选92,506个方法，原始Class/Code与完整过程摘要均核对 |
| 完整分派 | 16个新调用约束、2张完整接收者表；新表的所有目标均已选中，保留既有接收者与其他未实现诊断 |
| Class与静态存储 | 本批新增状态、静态绑定、根单元均为零；45,315个原版状态和73,119个普通静态根保留 |
| 字面量与堆栈 | 2个Class字面量调用点核对已有所有者；原版堆栈行由94,425增至94,656 |
| 方法句柄 | 231个真实Code目标转为ready；ready/pending/gap为76,586/80,839/272,333，其余行及生成前缀保留 |
| 实际映像 | 790个对象、517个来源所有者；5个变更对象完成PE指令、数据、重定位、展开和命名引用闭包核对 |

229个由真实Code替代的规范停点退休，没有追加新的协议、native或延迟目标诊断。构造待实现库的41,138条记录保留；这些诊断没有被记作构造器实现或成功返回。

## 方法批次的存储保持

新增[Class状态批次选择工具](../scripts/original-class-state-batch-selection-source.py)：新增Class时仍委托原有写入器；仅增加方法时，先核对完整原版选择差异、唯一初始化表/根跨度及真实根计数，再返回整个物理来源的字节级不变结果和空逆变换。额外声明、旧状态改写或计数错误都会报错。它不提供新的Class存储，也不代替方法Code资格审定。

12项回归通过，包括完整来源与根计数保持、仅方法增长、隐藏声明、重复/缺失标记、无效计数、非完整LF来源、旧状态/身份改写、重复Class，以及非空批次与原写入器输出一致。

实际COFF另外核对全部旧BSS公开符号偏移、区段大小和可写属性不变；PE核对根跨度仍为真实零初始化存储。UFST模型、完整汇编及当前实际对象均原样保留；没有为无变化的静态存储和构造库重新汇编。所有原版Java数字ID、命名空间、生成类及已有根跨度保持不变。

## 文件管理与证据

辅助进程隐藏启动、日志落盘；对5份确认重复的忽略目录汇编原子硬链接去重290,532,253字节，保留源码、原版输入、存档、必要回执与独立对象对。清理后核对全部2,817个当前输入。仅提交正式源码、回归测试和文档，不提交生成产物或一次性脚本。

以下路径相对于 `.boom/resource-strategy-code-v875-a/`：

| 回执 | SHA256 |
| --- | --- |
| `final-verification-a.json` | `7c1dd7fb2de05cb1035d53de30e7b825cc528154b6e84f1e7586b4cf02c640a8` |
| `image-a/verification.json` | `604a8e74a56dc0b085c2324347c3495204021e4c38b4a10d2cbb03e7592aefd7` |
| `PE-a/verification.json` | `115bf93bd3c315f7e030dd4ce54a0875fcb492bd1435c81bf0b41ae0162df580` |
| `next-source-a.json` | `3debf8b4c32c843df095805c49b101d250849eb7437ac4766fa47743d3676eb7` |
| `source-a/verification.json` | `67dd16bb3a7cf4af77d9c32809f31bf1baf85aa0ef269bfa630c04f6229a35d7` |

前一阶段见[语言资源原版代码批量接入](LOCALE_RESOURCE_CODE_BATCH.md)。后续按真实停点继续补齐原版启动依赖。
