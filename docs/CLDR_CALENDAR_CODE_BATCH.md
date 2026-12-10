# CLDR 日历原版代码批量接入

继续 Minecraft Java 版 1.21.1 的 Windows x64 自研汇编入口：批量选择已具备原版状态资格的CLDR类，补齐14个剩余入口，并按原版依赖扩展为15个方法、48个完整汇编过程。游戏执行使用汇编，没有 JVM/GraalVM 或 Rust 游戏运行时回退。

**完整原版、客户端界面、世界创建及游戏内多核/GPU/内存性能验收仍未完成。** 本批编译接入不表示15个方法都已执行。

## 实际执行边界

原版入口已越过上一版的 `CLDRCalendarDataProviderImpl.getFirstDayOfWeek`（UID149645）。当前执行至 `LocaleResources.getCalendarData(String)`（UID150258、PC68），CP114虚调用选择 `LocaleData.getCalendarData(Locale)`（UID150623），由规范诊断138398报告尚未接入的方法体。

新目标原版Code为30字节，Class、Code与调用点均已核对。普通运行自然退出86，清理标志7、native error为零、stderr为空；System三个标记为一，Main三个标记仍为零。没有客户端窗口、账号登录或世界测试。

## 已验证接入

| 内容 | 范围 |
| --- | --- |
| 原版方法 | 14个日历/时区/语言支持入口，加1个原版类初始化方法；已选原版方法89,780个 |
| 汇编过程 | 48个完整过程，核对原始Class/Code与缓存来源，并通过两次独立汇编 |
| Class状态 | 新增 `CLDRTimeZoneNameProviderImpl$AVAILABLE_IDS`（16761），已选原版状态45,313个；原版ID及命名空间容量不变 |
| 分派与构造目录 | 18个原版调用约束、1张完整接收者表；保留既有接收者和构造就绪记录 |
| 存储与堆栈 | 1个原版静态引用字段绑定、2个真实零初始化引用单元；普通静态根73,113个，STE行91,930 |
| 方法句柄 | 14个普通方法在真实Code配对后就绪：4个pending、10个gap转为ready；其余行保留 |
| 最终映像 | 762个对象、489个来源所有者；7个变更对象完整核对PE指令、数据、重定位、展开及引用闭包 |

新Class描述符保持未初始化状态；静态引用与失败单元先核对COFF的可写BSS位置，再核对实际PE位置。没有预置初始化成功状态；此前生成类、方法目录与全部既有根跨度保留。

## 空批次与未实现边界

本批没有新增原版构造器方法体。[`original-constructor-pending-retirement-batch-source.py`](../scripts/original-constructor-pending-retirement-batch-source.py) 对空选择核对完整原库、所有声明来源和共享汇编辅助过程，保持整个文件及摘要不变；非空选择仍委托已有退休规则，不把“未选到方法”当作实现成功。10项回归通过，覆盖完整逆变换、旧库/来源改写、无效资格、未知或重复选择及空库情形。

六个已被真实Code替代的普通诊断入口退休。新Class初始化暴露的CP27 `IntFunction` 工厂仍未实现，按原始Class、调用指令及缓存合同追加一条明确停点；原诊断表前缀保留，行数为138,414。该工厂未被记作本轮已实现或已执行。

LINK前的全候选COFF检查另发现原版构造回调149685尚无定义，使用已验证的声明来源追加规范待实现回调。原42,364条保留，现为42,365条；这不是构造器Code或成功返回。

## 文件管理与证据

辅助进程隐藏启动并写入日志。对6份确认重复的忽略目录汇编使用原子硬链接替换，去重257,844,063字节；源码、原版输入、存档、两份独立对象与必要回执保留。清理后重新核对全部2,465个当前输入。生成产物及一次性脚本仍位于忽略的 `.boom`，不提交Git。

以下路径相对于 `.boom/cldr-calendar-code-v873-a/`：

| 回执 | SHA256 |
| --- | --- |
| `final-verification-a.json` | `fe04a22323f3a912e02503ad4914fcb7f76b696fcf32bc7d249f439f3d564fcc` |
| `image-a/verification.json` | `3ba6bed792460dff5e6037f8b79e02c759cd4197a3d492bca52206929fe84d7f` |
| `PE-a/verification.json` | `979b52f36d2bb535775feeeba5c7b4dc5a0c2d43c967d404c32aa613a2170d8d` |
| `next-source-a.json` | `c380c33f98501e68c807e3966d1620d5b5c18c6f82b70c6b49fac31f6249b538` |
| `source-a/verification.json` | `4303043a5826725a42dd43980ab182afcc62448796abc8b8234e305163567063` |

前一阶段见[语言服务动态工厂批量接入](LOCALE_INTFUNCTION_FACTORY_BATCH.md)。后续继续批量翻译语言资源数据入口及其依赖，再以实际原版入口验证。
