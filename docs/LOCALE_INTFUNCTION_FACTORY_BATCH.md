# 语言服务动态工厂批量接入

继续 Minecraft Java 版 1.21.1 的 Windows x64 自研汇编入口：批量接入8个静态Lambda工厂，包括原来停住的 `LocaleProviderAdapter.toLocaleArray` CP202 `IntFunction`。生成程序和游戏运行服务均使用汇编，没有 JVM/GraalVM 或 Rust 游戏运行时回退。

**完整原版、客户端界面、世界创建与游戏内多核/GPU/内存性能验收仍未完成。** 本轮没有把8个工厂全部记作已执行，也没有新增游戏性能验收结论。

## 实际执行边界

真实入口已越过前版的UID150224、PC16、诊断1046，继续到 `CalendarDataUtility$CalendarWeekParameterGetter.getObject`（UID149973、PC114）。CP34的原版虚调用选择了 `CLDRCalendarDataProviderImpl.getFirstDayOfWeek(Locale)`（UID149645），由规范诊断54077报告尚未接入的原版方法体。

新目标的原版Code为7字节；当前缺少的是该方法的编译接入，原始Class/Code和调用点已核对。普通运行自然退出86，清理标志7、native error为零、stderr为空；System三个标记为一，Main三个标记仍为零。没有客户端窗口、账号登录或世界测试。

## 批量资格与接入

从已选择原版Code及原有前沿中发现27个候选：1个工厂已在真实对象图中存在；8个通过完整资格检查并接入；3个静态工厂仍缺实现目标的原版方法体；15个属于当前规则之外的合同。后18个候选保留，候选数只代表本批范围，不是全游戏剩余量。

增量前沿记录未覆盖某个停点时，重新检查原始Class的实际字节码，而不是把“记录缺席”当成已经实现。已有工厂身份账本与实际COFF定义用于避免重复接入。

| 内容 | 已验证范围 |
| --- | --- |
| 原版工厂合同 | 8处原始CP、Bootstrap及实现句柄；7个引用规则、1个精确int参数规则 |
| 生成类与方法 | 8个生成类、24个生成方法、6个引用捕获字段；生成来源与原版JDK输入分别记账 |
| 目标与调用者 | 原版目标入口/方法体及全部共享调用点均已选择，目标在非诊断COFF中真实存在 |
| 元数据与分派 | 完整19类公共元数据、成员/查询、原接收者域、CP-ROM及目录版本联动更新 |
| 方法句柄 | 新增16个生成方法的真实可调用行；既有75,061个ready及全部pending/gap行保留 |
| 引用与堆栈 | 新增8个真实零初始化失败根；112个根跨度、73,111个普通静态引用根；STE行91,915 |
| 整机映像 | 761个对象、488个来源所有者；68个变更对象完整核对PE指令、数据、重定位、展开及引用闭包 |

新类型保持未初始化状态，运行时按原有初始化协议建立状态。有限JRT查询在新注册目录版本下重新验证；113张来源自有SAM表按全部6,198个生成候选重新选择，结果4,325行及其汇编保持不变。

## 可复用修复与回归

[`derived-class-member-import-prefix-source.py`](../scripts/derived-class-member-import-prefix-source.py) 兼容已有来源自有导入前缀：限定唯一LF格式MASM头前的唯一 `EXTERN boom_*:PROC/BYTE` 声明，只调整新导入的插入位置。维持旧文件全部字节及方法就绪状态，通过完整函数源逆变换复用现有成员生成器，旧验证器没有原地修改。

新增9项前缀回归通过，覆盖保留导入、头位置、重复名称、非导入声明、换行格式及真实生成器的可逆投影。另15项Class查询、10项STE回归通过，5组实际生成记录篡改检查均检出不匹配。

## 文件管理与证据

辅助进程隐藏启动并写入日志。对70份确认重复的忽略目录汇编使用原子硬链接替换，去重950,168,999字节；源码、原版输入、存档、两份独立对象及必要回执保留。清理后重新核对全部2,849个当前输入。生成产物和一次性脚本仍留在忽略的 `.boom`，不提交Git。

以下路径相对于 `.boom/locale-intfunction-factories-v872-a/`：

| 回执 | SHA256 |
| --- | --- |
| `final-verification-a.json` | `7fe451d8865ec61d0d2db435917c67ff135c2aebbf18ca3c36eb9bc198f475ce` |
| `image-a/verification.json` | `9eb5df2d133b128ec8120c2fba7e951bbbf6f8a9bf6e28cea49503fe3e299a33` |
| `PE-a/verification.json` | `2f73de4b11c1347d06dad193a39d5faacd576a8182fb0abe91d7cff8cab66ceb` |
| `next-source-a.json` | `514c1e8fb125fd6a2588a08de0d8f9b7a2bbf1bc566649462162aa624657c038` |
| `members-source-b/verification.json` | `8c45bb3815428a14ca2072a8aa072868127249d863126a218b40285b5800cae3` |

前一阶段见[日历构建批量接入](CALENDAR_BUILDER_CODE_BATCH.md)。下一步从已经定位的CLDR日历方法体继续批量翻译与真实入口验证。
