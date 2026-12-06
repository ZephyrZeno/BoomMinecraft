# 原始实例句柄的汇编分派表

本组件从锁定的原版 IR 和派生 Class 清单生成 x64 汇编分派表，供后续实例方法引用适配使用。它是离线编译工具；当前实际游戏链接图保持原状，尚不能据此声称原版启动成功。

## 实现

- [Rust 生成器](../src/bin/boom-instance-handle-source.rs)复用项目正式的方法选择算法，核对原始成员的 Class、Code、方法编号、访问标志与接口身份。
- 读取全部已保留和新生成的派生 Class，保留原始加载器、父类、接口及方法编号；不删减接收者来绕开未实现项。
- 输出正常方法入口地址或明确的选择错误。没有可执行目标时，不伪造 Java 方法体。
- 生成的汇编封装调用既有 [`boom_batch_virtual_invoke`](../native/kernels/batch_virtual_dispatch.inc) 内核，不增加 Rust 游戏运行时。
- [独立来源校验器](../scripts/instance-handle-dispatch-source.py)从 Class 声明重新选择全部接收者目标，并重放完整汇编文本。

命名空间、原始 Class、派生 Class 或加载器身份改变后，必须重新生成和核验。方法引用是否来自真实原版引导调用，由后续调用者适配层另行核对；本工具不凭一份成员请求宣称已完成 lambda 引导。

## 开发命令

```powershell
cargo run --locked --bin boom-instance-handle-source -- --request .boom/<request>.json
```

请求包含锁定 IR 的身份、命名空间摘要、原始成员以及完整派生 Class 清单。输出目录必须是 `.boom` 下尚不存在的目录。生成、编译属于最终自动启动流程；此命令不是玩家界面的编译按钮。

## 已验证范围

本轮检查使用 113 张表、4,274 条接收者记录及 5,001 个保留或新生成的派生 Class 候选。与原版缓存中能精确匹配的 9 张表，其原版接收者部分一致。

- Rust 生成器的 2 项单元测试、构建和格式检查通过。
- [请求拒绝测试](../tests/instance_handle_dispatch_request.py)通过：实际工具拒绝 11 类缺失、重复、身份修改或不合法输出请求。
- [来源测试](../tests/instance_handle_dispatch_source.py)通过：独立重算全部表，并拒绝 9 类表内容或身份损坏。
- 同一完整汇编经两次正式汇编，非调试 COFF 内容、符号和重定位经归一化比较一致。
- [机器代码测试](../tests/instance_handle_dispatch_native.py)运行实际表、封装及汇编分派内核，完成 9,325 项受控检查。

机器代码测试中的 Java 目标、堆类型查询和可赋值性服务均为明确的汇编替身。这证明分派接线、接收者覆盖和错误传递，不证明原版目标业务、真实 GC、世界创建、Vulkan 渲染或游戏性能。

本地回执位于忽略目录 `.boom/public-instance-cohort-v779-a/`：`rust-tool-build-d`、`handle-request-tests-a`、`handle-table-tests-c`、`handle-dispatch-machine-c` 和 `handle-dispatch-native-d`。原版输入和生成产物不纳入 Git。
