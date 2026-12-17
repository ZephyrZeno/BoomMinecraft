# 绑定方法句柄的 long 返回值（v1168）

三次无账号原生运行均进入原版服务端 `Main`。三次单独的诊断运行显示，启动流程已越过 `LambdaForm$BMH.reinvoke`，下一份尚未匹配的动态类是 `LambdaForm$MH`。

## 原始字节码与汇编返回值

[上次的三份诊断报告](ENTRY_BATCH_EXPANSION.md)记录了同一份 809 字节的隐藏类。它的 `LambdaForm$BMH.reinvoke(Object, Object)long` 先从绑定句柄读取 `argL0`，再在字节码位置 13 调用 `invokeBasic(Object)long`，最后在位置 16 执行 `lreturn`。

[预检](../scripts/lookup-request-preflight-source.py)和[数据流识别](../scripts/derived-lambdaform-bound-typed-source.py)限定了本次支持的范围。入口只接受 `Object` 形参，最后一次调用必须直接返回原始 `long`，并且操作数栈至少能容纳两个 Java 槽位。生成的 x64 代码用 `RAX` 返回完整的 64 位值。[调用点检查](../scripts/lookup-typed-call-review.py)核对参数、返回类型和原始指令位置。调用时两个实参仍是引用，执行 `lreturn` 时栈上的整数不进入垃圾回收引用表。

## 验证范围

- [新增八项测试](../tests/bound_long.py)覆盖返回指令、栈容量、引用表和类型错配。204 项专项测试和 2,978 项回归测试均通过。
- 针对同一模板的八个可用类槽位，各编译 `reinvoke` 和 `<clinit>`。这些是 16 个动态生成的方法实例。原始方法选择仍为 95,273 个，包含 JDK 与依赖库。
- [原生测试](../tests/derived_lambdaform_bound_typed_native.py)用受控的汇编调用方和被调用方执行生成代码，552 个用例覆盖 11 种返回位模式及异常出口。测试不包含完整堆和垃圾回收流程。

## 无账号启动

新程序共链接 1,405 个目标文件。对 74 个变更组件逐项核对，确认了 16 个调用位置和 8 个方法句柄入口。链接器仍报告 `LNK4216`，已确认 Windows 程序的实际入口与导出入口一致。

三次常规 `nogui` 运行均以 70 退出。就绪类数依次为 2,742、2,742、2,743，类 5112 和 51463 仍有初始化失败记录。性能计数器完成了带时间戳的采样，尚未读取原始计数。每次运行共记录 1,399 次原生分配与 1,399 次释放，退出清理后没有存活的原生内存块。

三次常规运行的外层退出位置都在 `ClassDefiner.defineClass` 的字节码位置 57。为区分同一位置的不同请求，另用只替换一个目标文件的诊断程序复测三次。三次捕获的类文件均为 893 字节，与上版的 809 字节请求不同，在 119 个已安装模板中没有匹配项。

新请求 `LambdaForm$MH.invoke(Object, Object)long` 读取 `Species_LL.argL1`，在位置 15 调用 `invokeBasic` 获得对象，随后读取 `argL0`，在位置 31 把该对象传给第二次 `invokeBasic`，最后返回 `long`。

[原始请求预检](../scripts/lookup-request-preflight-source.py)已复核三份输入，将新请求归入现有的 [`long` 处理路径](../scripts/derived-lambdaform-reference-long-source.py)。它尚未编译进程序。下一步需在两次调用间保留对象引用，核对两个调用位置并复测启动。

服务端仍未就绪。世界创建、客户端画面、启动器一键启动和游戏内性能仍待验证。
