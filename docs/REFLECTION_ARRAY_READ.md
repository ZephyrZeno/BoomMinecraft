# 数组反射读取的汇编候选服务

新增 `java.lang.reflect.Array.getLength` 与 `get` 的汇编服务、普通原生调用帧和来源绑定工具。服务已在真实汇编堆、类型查询和调用帧上执行测试；**尚未接入实际原版入口图，不能据此宣称这两个启动依赖已在交付运行图中解决。** 完整游戏、世界及游戏内性能优化仍未完成。

## 实现与边界

[`reflection_array_read.asm.inc`](../native/providers/reflection_array_read.asm.inc) 接收普通 VM 数组、调用参数、Context32 和来源绑定池。它核对堆归属及运行时类型行，区分引用数组与 8 种基本类型数组，检查长度和有符号 Java int 下标。引用元素直接返回原始对象或 NULL，多维数组按引用数组处理。

基本类型按照现有 TYPE 顺序 `Z/B/C/S/I/J/F/D` 读取，保留 byte/short 符号、char 无符号值，以及 float/double 原始位模式。装箱交给各原版包装类的普通 `valueOf` 汇编入口，没有宿主装箱或伪造 Java 包装对象。当前来源检查已核对 8 个原始声明、Code 哈希、已有选择记录及实际 COFF 所有者。

[`reflection-array-read-source.py`](../scripts/reflection-array-read-source.py) 生成两个普通原生入口及装箱表，检查原始 native 签名、访问标志、方法身份、基本类型顺序及包装类 Java Code 声明。调用者仍须将这些声明绑定到同一锁定版本的原始类、已有机器码与元数据；渲染器本身不授予运行时准入。

服务保留输入错误及 pending Throwable，读取过程中不解释 Context 的调用者异常域指针。回调错误继续传播；缺少装箱入口和非法的干净 NULL 返回会明确失败。NULL、非数组和越界目前通过现有 Context 原始错误协议报告，实际 Java Throwable 构造和消息等价性仍须由调用者异常域另行验证。接口要求普通有效 VM 指针及可信元数据，不宣称任意伪造内部指针的隔离能力。自动 GC 仍未接入。

ABI 及未支持的 `set`、基本类型专用 getter/setter 见 [`RARR48/1`](../native-config/reflection-array-read-abi.json)。原来的数组分配服务保持独立。

## 实际验证

- [来源测试](../tests/reflection_array_read_source.py)：5 项通过，覆盖 native 声明、UID、原始类身份、待处理异常入口检查，以及装箱顺序、类型签名和 native/Java Code 隔离。
- [汇编执行测试](../tests/reflection_array_read_native.py)：19 组通过。使用真实汇编堆、当前 RTYP2 索引及旧 RTYP1 查询，覆盖全部基本类型、符号与原始位模式、引用/NULL、多维和空数组、越界、输入错误、回调失败、原生入口与叶入口、深度限制和不透明异常域。
- 四个线程分别持有独立 Context，通过真实普通原生帧读取共享只读数组，共 256 对读取请求；全部返回一致并保持 Context，最终在全部线程结束后成功释放共享 Trace 池。这是接口并发正确性检查，不是完整游戏的多核优化或性能基准。
- 服务、原生帧和绑定池三个单元各做两次独立 ML64 汇编，完整非调试 COFF、符号及重定位一致，生成六个独立对象。

执行测试中的装箱回调是[汇编夹具](../tests/fixtures/reflection_array_read.asm)，用于观察类型分派和参数位模式；它返回不透明测试标记，没有执行原版 Java `valueOf`。调用帧使用实际原始方法身份和正式帧生成器，声明类初始化由[受控元数据](../tests/fixtures/reflection_array_read_frames.asm)预置完成；没有把它记作原版类初始化成功。

早期并发夹具误在单个工作线程结束时关闭共享 Trace 池，导致其他线程拒绝进入。最终测试已改为统一、静止后的回收；失败日志保留，没有作为运行时缺陷或通过证据。

## 接入仍待完成

实际入口图仍停留在 [NULL 加载器的代理类匹配边界](BOOTSTRAP_CLASS_DEFINITION.md)，没有新 LINK、PE 或原版入口运行。本轮须在后续补齐真实 Trace/方法目录、诊断占位替换、异常来源与当前对象图绑定后，才可重新链接并执行原版验证。[上一阶段的 374 个原版方法及未闭合依赖](GENERATED_PROVIDER_DEPENDENCIES.md)也仍保留为构建计划。

本地 `.boom/reflection-array-read-v823-a` 的最终回执为 `source-b/verification.json`、`machine-b/verification.json`、`native-test-e/verification.json` 和 `source-tests-b.*`。Python、汇编和链接辅助进程均无窗口启动，输出写入日志；正式工具和长期测试可提交，临时复跑脚本仍留在忽略目录。
