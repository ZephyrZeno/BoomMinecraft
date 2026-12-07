# DRBG PrivilegedAction 工厂接入

实际原生入口已越过 `DRBG.<init>` 的 PC 26 工厂停点，到达 `AbstractDrbg.<clinit>` 的 PC 12。新停点是原版 `EntropySource` Lambda 工厂。**完整游戏启动、世界创建、汇编 Vulkan 和游戏内多核/GPU/内存优化仍未完成。**

前一个实际基线见 [DRBG 原版构造器代码接入](DRBG_CODE_STARTUP.md)。本轮复用已进入选集的原版目标代码，补齐生成类与运行时接入，没有使用 JVM/GraalVM 回退。

## 工厂与运行时

原始站点为 `sun/security/provider/DRBG` 的常量池项 7，描述符为 `()Ljava/security/PrivilegedAction;`。静态实现目标为 UID 141254、`lambda$new$0()Ljava/lang/String;`。其原版 Code 在前一轮已进入选集，本轮没有新增原版 Java 方法。

自研后端生成真正的 Class 字节码及 x86-64 汇编：一个无捕获类、构造器、工厂与 `run()Object` 方法。生成类型为 116028，三个方法编号为 548766–548768。实际 `PrivilegedAction.run()` 调用表 11452 加入新接收者及生成 SAM 目标；未把接口调用改成固定返回值。

19 个运行时组件同步加入新类，包括类型、类身份、字段、构造器和完整 Trace 元数据。新增一个强引用失败根，实际零初始化并接入完整汇编根快照。原有 320 个隐藏类槽位、40 个模板及 72,913 个普通引用根保留。

`normal-lambda-static-retained-runtime-source.py` 复用原有静态工厂投影，并组合已有的整数谓词字段检查。此前四个含标量字段的生成类按实际 Class 布局核对；新候选仍通过原有引用类型规则，临时检查器绑定在成功和失败时都会恢复。

反射、常量池、签名、类加载目录、StackWalker、Unsafe 和虚调用目录均同步到新容量。全部 113 张编译器拥有的接口调用表重新检查完整原版与生成类候选，生成域共 6,084 个候选；4,325 行输出保持原样，原来的汇编对象继续保留。原版调用表与这些编译器表属于不同范围。

## 验证范围

- 工厂及 SAM 的实际汇编通过 102 个受控原生用例，覆盖参数传递、调用深度、输入错误及清理时的首个异常保留。测试中的原版被调用者和堆服务是受控对照，不能计作完整游戏执行。
- 来源测试重放原始调用者、目标、生成 Class、完整汇编和失败存储，拒绝 11 种变更；常量池核对四个实际类常量并拒绝五种无效解析；工厂诊断退役测试拒绝七种损坏。接口表独立检查比较九张原始编译器表，并拒绝九种损坏。
- 60 个汇编单元通过实际/规范两次汇编及完整非调试 COFF 比较。另一个常量池 ROM 对象由确定性写入器生成，并验证旧目录、入口与原始字节区域保持原样。
- 实际 EXE 共 550 个对象：替换 59 个、新增两个、保留 489 个；源码所有者为 268 个。主 PE 检查完整物化 61 个改动对象和五个相关保留对象，验证具名重定位闭包、初始 BSS、节权限及 Windows x64 展开信息。下一停点的来源检查另行完整物化保留的 DRBG 原版代码对象；合计 67 个不同对象，未宣称全部 550 个对象均重新物化。
- 未调试入口自然退出，退出码 86，没有超时。Main 标记为 `1/1/0`，清理标志为 7，原生错误和残留监视器均为零。

只读硬件观察记录首次错误为 UID 141174、PC 12、调用深度 19、Context 种类 45057、待抛引用为零。它属于 `sun/security/provider/AbstractDrbg.<clinit>()V`，对应常量池项 321 的原始 `invokedynamic`。观察只改动调试寄存器，没有写入游戏代码、Context 或 Java 数据。

退出时的 VM 报告显示 UID 67129、PC 0；它与首次错误现场属于不同时间点，首次原版停点采用只读观察结果。越过旧工厂停点不表示 DRBG 构造器已经返回，也不表示游戏启动完成。

原版可见 StackTraceElement ROM 保持 90,624 条；完整 Trace 元数据增加三个生成方法，为 518,976 行。两者均不代表游戏执行覆盖率。

## 下一步与回执

下一步接入 `EntropySource` 工厂及静态目标 UID 141173、`lambda$static$0(IIIZ)[B`。该目标尚未进入原版方法选集，现有引用参数生成规则不支持它的三个整数参数和一个布尔参数。需要同时补齐实际 Class 参数加载、字节码到汇编语义、来源检查与接口调用，不能仅放宽类型检查。

本地回执位于忽略目录 `.boom/drbg-privileged-action-v789-a/`：

- `source-a/verification.json`、`source-tests-a/verification.json`、`code-machine-a/verification.json`、`native-tests-a/verification.json`：来源、生成类、汇编和受控执行。
- `runtime-source-a/verification.json`、`runtime-machine-a/verification.json`、`consumers-machine-a/verification.json`：运行时与全部消费者。
- `source-owned-tables-run-a/verification.json`、`source-owned-table-tests-a/verification.json`：完整候选域的接口表重放与独立检查。
- `diagnostic-retirement-tests-a/verification.json`、`diagnostics-source-a/verification.json`：撤下已被真实工厂替代的诊断，其余源码保留。
- `image-a/verification.json`、`PE-a/verification.json`、`run-a/strict-reports.json`、`frontier-a/verification.json`、`next-source-stop-a.json`：实际链接、物化范围、运行和下一原版停点。
- `retained-DRBG-Code-PE-a/verification.json`：当前 EXE 中保留的原版构造器及初始化器代码、具名重定位闭包和完整展开信息。

原版输入、生成物及临时脚本不提交到 Git。历史清理仍待处理：自动审批以 `blocked by policy` 拒绝了六个旧产物的删除，没有删除文件或计入已回收空间。
