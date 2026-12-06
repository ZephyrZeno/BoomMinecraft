# 引用组合 LambdaForm 的原版入口接入

此前捕获的 876 字节 `java/lang/invoke/LambdaForm$MH` 已通过自研后端接入实际原生程序。隔离运行已越过旧的隐藏类定义停点，并观察到第一份新定义完成初始化。**完整原版启动、客户端画面、世界创建、汇编 Vulkan 和游戏内多核/GPU/内存优化仍未完成。**

翻译规则及受控测试的来源见[引用组合 LambdaForm](REFERENCE_COMPOSITION_LAMBDAFORM.md)，前一个实际入口基线见[原版类状态批量接入](ORIGINAL_STATE_BATCH.md)。这两份历史记录保留各自验证范围。

## 实际接入范围

原始模板先取 `Species_LL.argL1`，调用一次 `MethodHandle.invokeBasic(Object)Object`，再取 `argL0` 并调用同一个常量池方法项。转换保留原始指令顺序、PC、字段来源、ClassData 初始化器和 Context 失败传播。游戏侧实现与元数据均为汇编。

本轮追加八份独立隐藏类定义，共十六个原始方法，包括八个初始化器。定义目录由 39 项增至 40 项，可分配槽由 312 个增至 320 个。八份定义各自保留 ClassData、类镜像和失败引用，未预设为已初始化。原版普通类和 Java 方法选集保持原状。

隐藏类追加需要同步类型、类镜像、静态字段、成员与方法句柄、常量池、归档目录、签名和栈元数据。新增构建模块 `scripts/derived-class-retained-runtime-source.py` 组合已有的整数谓词字段检查器，使这次追加能够保留四个已接入类的标量字段；原检查器在成功和失败后均恢复。十九个运行时投影继续检查全部旧过程的完整源码。

| 项目 | 当前实际映像 |
| --- | ---: |
| 链接对象 | 544 |
| 本轮改动对象 | 60：替换 58、新增 2 |
| 保留对象 | 484 |
| 当前源码所有者 | 262 |
| 根区段 | 88 |
| 选定提供者根槽 | 54,165 |
| 普通引用根 | 72,899，保持原状 |
| 静态字段目录 | 50,459 行，保持原状 |

新增的十六个根槽具有实际零初始化存储，启动入口的根登记与快照帧同步更新。没有引入游戏侧 Python/Rust 宿主、JVM 或 GraalVM 回退。

## 验证结果与边界

- 当前十九个运行时对象、三十八个关联消费者及两个模板对象均有实际/规范两份汇编产物，比较去除调试信息后的完整 COFF。
- 最终 EXE 重新物化全部六十个改动对象及三个保留观察组件，核对完整具名重定位闭包、零初始化存储、节权限和 Windows x64 异常展开。没有宣称全部 544 个对象均在本轮重新物化。
- 完整 Trace 元数据由 518,957 行增至 518,973 行，十六条追加记录对应新隐藏方法。面向原版可见 `StackTraceElement` 的现有 ROM 仍为 90,599 条；两个数字属于不同范围，均不表示执行覆盖率。
- 受控模板测试保留此前的 352 个汇编用例和 26 个开发 JDK 对照用例的范围；这些用例不等同于本轮实际原版方法句柄调用成功。
- 新的保留字段测试重放四个真实类，并拒绝七种规则、来源、偏移、根前缀或宽度损坏，验证临时检查器在成功和失败后恢复。
- 未调试的原生入口运行自然退出，退出码为 70，没有超时。Main 标记仍为 `1/1/0`；资源清理标志为 7，原生错误和残留监视器计数为零。

只读硬件观察确认新类 116020 的状态为 2，类镜像表示同一类型，ClassData 为原版 LambdaForm 类型 4925，失败引用为空。其余七份预留定义尚未初始化。观察只修改调试寄存器，没有写入 Context、Java 数据或游戏代码；它没有证明新模板入口已执行并返回。

## 下一处实际停点

首次 Context 错误为种类 7，位于 `DirectMethodHandle$Holder.newInvokeSpecial`，UID 45995、PC 16，对应原版 `MethodHandle.linkToSpecial(Object,Object,MemberName)V` 调用。另行完整物化当前保留的类型化分派对象，核对实际错误写入指令，确认该停点属于 `mids_dispatch`。

第二次隔离观察捕获了 MemberName、RMN 所有者记录、构造器目录行与分派栈。原始 Class 文件和当前 EXE 共同确认目标为：

- `sun/security/provider/DRBG.<init>(SecureRandomParameters)V`，类 15387、UID 141243、声明槽 0。
- 构造器原始 Code 为 849 字节，尚未进入当前 Java 方法选集。
- 当前构造器调用表仍保存模式 2 的旧“类待初始化”回调 `boom_batch_initialize_15387`，而该类状态已进入选集。现场回调地址与实际调用表相同。

后续需要按当前类与方法选集重新生成这张调用表，并接入目标构造器及其真实依赖。没有把初始化回调当作构造器执行成功，也没有根据临时寄存器值猜测 Java 方法编号。

## 本地回执

生成物与原版输入不提交到 Git。当前回执位于忽略目录 `.boom/lambdaform-reference-compose-v786-a/`：

- `runtime-source-b/verification.json`、`runtime-machine-b/verification.json`：十九个运行时投影。
- `retained-runtime-tests-a/verification.json`：保留字段与检查器恢复测试。
- `consumers-machine-a/verification.json`、`SignatureSource/qualified-a/handoff.json`：关联消费者及当前签名。
- `image-b/verification.json`、`PE-a/verification.json`：最终实际映像及本轮物化范围。
- `run-a/execution.json`、`run-a/strict-reports.json`：未调试入口运行和资源清理。
- `frontier-a/verification.json`、`next-source-stop-a.json`：新类初始化与第一处实际错误。
- `frontier-physical-a/verification.json`：保留类型化分派对象的当前 PE 核对。
- `frontier-special-a/verification.json`、`next-target-binding-a.json`：第二次观察及原版目标构造器来源绑定。

启动器的自动准备、翻译、编译与启动闭环仍需完成；现有证据不代表已启动完整游戏、进入世界或验证游戏性能收益。
