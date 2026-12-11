# 普通字段 LambdaForm 的汇编翻译

## 状态（v881）

已把真实原版入口捕获的一份字段读取 LambdaForm 完整翻译为汇编，并完成候选代码、支持层及容量元数据的配对汇编验证。**本轮尚未把候选接入完整游戏图，也未重新运行原版入口；没有宣告越过当前启动停点。**

实际游戏图仍为 v880 的 829 个对象、49 个隐藏模板与 392 个独立定义槽；上一轮实际入口仍停在 `MethodHandles$Lookup$ClassDefiner.defineClass` 的隐藏模板边界。候选的第 50 个模板、400 个槽与新增身份仅属于未链接命名空间。

## 实现

- 自研 Rust 后端新增 `OriginalStaticField` 绑定，复用现有 `getstatic` 指令生成、原版静态存储及 Class 初始化服务，不写替身 Java 方法、不复制捕获的 Unsafe 对象地址。
- 绑定校验完整原版 Classfile、字段声明、槽与 ID、读取操作、源码代际、模板、加载器和模块。非公开访问仅覆盖同一 bootstrap/java.base 运行时包；私有字段另需访问契约，当前不接入。
- 新的独立类型流分析发现实际 CP 使用、普通静态调用、原生虚调用与每个 PC 的引用图，而不是按这一份类的 PC 序列逐条补汇编。
- `long` 占两个 JVM 局部槽，但不是 GC 引用；操作数引用图按值编号，不把两槽宽度误算为两个引用。
- 生成的游戏代码、Context32 错误传播和 ClassData 发布支持均为汇编。Rust/Python 仅属于翻译与验证工具，不进入交付游戏运行时。

原始 Classfile 为 1,030 字节，SHA256：

```text
1c18e4dc2461ba1a7277a87ddbb6ff1efe26781028c23906cc665299a8352afe
```

两段原始 Code 共 48 字节：`invoke(Object,Object)Object` 为 36 字节，`<clinit>()V` 为 12 字节；均由原有验证器和指令后端处理，保留全部 Code、CP、PC 与引用图。

调用链保留原版 `DirectMethodHandle.fieldOffset/checkBase/checkCast` 与 `MethodHandles.classData`。`Unsafe.getReference(Object,long)` 仍是原版 Code0 原生声明，绑定到现有汇编实现及其静态/实例内存路由，不标记为已提供 Java Code。普通虚调用使用完整、未按当前选择结果裁剪的接收者投影；此处原版 holder 是 public final Unsafe。

## 验证范围

| 检查 | 结果 |
| --- | --- |
| 当前编译器源码输入 | 447 项核对；重新构建工具 |
| Rust 回归 | 22 项入口分析、66 项发射器测试通过；包含 5 项新增静态字段测试 |
| 原版字段类型流与定义域 | 29 项负例通过，完整混合身份账本重放一致 |
| 支持层与绑定边界 | 22 项负例通过，拒绝错误字段/方法身份、引用图、模板及虚调用域 |
| 独立生成定义 | 8 个槽，各自 actual/canonical 发射 JSON 一致 |
| 配对汇编 | 3 个代码/支持/派发组件与 23 个容量元数据组件，完整非调试 COFF 一致 |
| 原生受控测试 | 352 项通过，实际执行本轮生成的汇编 |

受控 ASM 同伴验证完整 64 位偏移传递、实际静态单元加载、调用参数顺序、可空引用结果、ClassData 发布、pending-only 屏障与首个错误的清理保护。**同伴不是原版 MethodHandle/Unsafe、真实 GC、完整派发器或游戏性能的执行证据。** 没有 JVM/GraalVM 回退，没有桌面自动化。

编译器改动前已保存两份原始 Rust 文件的逐字节副本；逆向移除新增绑定分支及测试，可还原全部旧源码。旧游戏对象保持原样，本轮没有把保留的旧对象标记为由新编译器重新生成。

## 后续接入

下一步完成候选的全图闭包：方法目录与调用目标、CP-ROM、注册表/归档及查询代际、Class 简名与泛型签名、栈帧/栈轨迹、签名容量和物理根注册。随后执行完整链接、PE 字节/重定位核对及真实原版汇编入口，记录实际越过的边界和下一停点。

完整原版启动、世界创建、玩家启动流程、游戏内多核/GPU/内存性能验收与 Vulkan 游戏渲染均未完成；模组加载/变换链失效边界继续保留。

## 源码与本地回执

- 后端：`src/compiler/derived_emit.rs`，测试：`src/compiler/derived_emit_tests.rs`。
- 自动发现与保留账本：`scripts/derived-lambdaform-ordinary-field-source.py`。
- ASM 边界与元数据：同前缀的 `context-source.py`、`support-source.py`、`runtime-source.py`。
- 可复跑检查：`tests/derived_lambdaform_ordinary_field_{source,support_source,native}.py`；各脚本 `--help` 显示所需原版输入/候选参数，原版文件与生成物不提交仓库。
- 本地忽略目录：`.boom/field-lambdaform-v881-a/`。当前回执以该目录的 `final-verification-a.json` 与发布后状态为准。
