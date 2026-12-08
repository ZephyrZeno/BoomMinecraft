# 数组反射服务接入实际入口图

`Array.getLength` 与 `Array.get` 的汇编服务、普通原生入口和来源绑定池已经链接到实际入口图，替换了对应的两个诊断占位。新程序已执行真实原版开发入口并完成严格报告检查。**原版 Main 仍未调用，程序仍在生成代理类定义时终止；完整游戏启动、世界及游戏内性能优化尚未完成。**

## 接入内容

本轮沿用[上一阶段](REFLECTION_ARRAY_READ.md)通过配对汇编的三个提供者对象，重新配对汇编诊断对象，然后实际链接。对象数由 596 增至 599，元数据所有者由 316 增至 319。原始类、类型、方法和字段编号、命名空间、根区容量及既有 Java Code 保持不变。

[`reflection-array-read-retirement-source.py`](../scripts/reflection-array-read-retirement-source.py) 将原始 native 声明与诊断移除绑定，只允许移除 `getLength`、`get` 对应的两个规范占位；缺失、重复或非规范定义明确拒绝。完整逆变换验证其他源码字节保持一致。这项操作本身不提供 Java 方法实现，实际实现来自独立的汇编服务和原生入口对象。

两个方法原有的 ABI 3 Trace 记录已经存在，逐项核对后直接保留。装箱表绑定的 8 个原版 `valueOf` 入口也继续使用原有对象，没有新增宿主装箱、Java 字节码或命名空间身份。

## 当前 PE 验证

完整核对了四个变化对象、保留的原版入口对象，以及 8 个装箱方法所在的三个原有对象，共八个不同对象。检查包括全部相关段的字节、符号、重定位、权限、初始 BSS 和展开信息，并闭合当前命名目标。另核对了实际错误写入者和类定义数据两个完整对象，共十个不同对象；没有把它描述为全部 599 个对象重新完成来源审计。

原有 PE 校验器在定位私有 8 字节类型表时先要求至少 16 字节的搜索模式，因而不能处理这个合法的小常量段。[新增来源视图](../scripts/coff-pe-private-section-anchors.py)在模式搜索之前，也执行原校验器已有的内部重定位定位步骤。原始字节、命名目标、BSS、权限和展开检查全部保留，并验证完整源码及 AST 逆变换。

当前真实 PE 的回归检查复现了旧定位失败，验证了新定位结果，并确认内存副本中仅改动一个私有常量字节就会被拒绝；没有修改磁盘上的程序。相应[测试](../tests/coff_pe_private_section_anchors.py)共 4 项通过，[诊断移除测试](../tests/reflection_array_read_retirement_source.py)共 5 项通过。

## 真实入口与剩余边界

新图自然退出 70，未超时。System 初始化完成，Main 标记为 `000`；清理标志为 7、原生错误为 0，错误前持有的一个监视器已释放，最终持有数为零。资源、目录和内存所有权报告检查通过。此入口尚未调用新接入的两个数组方法，不能把此次入口运行记作原版装箱或数组读取已经实际执行。

新的只读调试观测确认，错误仍来自字节匹配器内偏移 737。原始 NULL 加载器分支到达匹配器时 Context 和 pending Throwable 均为空，实际传入的 `jdk.proxy1.$Proxy0` 类字节与先前捕获逐字节相同。当前动态模块 65 属于引导加载器，仍已登记，模块临时缓冲计数为零。观测只改动硬件调试寄存器。

当前匹配目录仍为 1071 项，完整行表和 3589504 字节类数据与锁定来源及当前 PE 一致，目标类尚未加入；策略 4 仍无准入行。该类包含 8 个方法、334 字节 Code、17 行异常表和 5 个静态字段。其[字节码到汇编结果](NAMED_GENERATED_CLASS_COMPILATION.md)已经生成，但普通类的完整 TYPE、布局、字段、初始化、成员、模块和定义目录接入仍待完成。[批量方法依赖计划](GENERATED_PROVIDER_DEPENDENCIES.md)也保留其未闭合项。

数组反射的实际 Java 装箱调用、异常构造及消息等价性仍须进一步验证。已有 19 组执行测试使用真实汇编堆和调用帧、受控元数据与测试装箱回调；其中四线程读取检查证明接口并发协议，不能代表完整游戏的多核优化或性能结果。

本地 `.boom/reflection-array-read-integration-v824-a` 的主要回执为 `source-a/verification.json`、`machine-a/verification.json`、`image-a/verification.json`、`PE-a/verification.json`、`run-a/strict-reports.json`、`matcher-call-e/verification.json`、`module-lifecycle-a/verification.json`、`next-original-Source-a.json` 和 `context-effective/handoff.json`。所有辅助进程无窗口启动；本轮没有登录、世界或图形测试。
