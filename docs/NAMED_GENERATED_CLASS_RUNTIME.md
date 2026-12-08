# 普通生成类的运行时元数据候选

原版入口捕获的 `jdk.proxy1.$Proxy0` 已完成反射、构造器、字段、虚调用、类查询和栈信息的配套元数据生成与配对汇编。**当前产物仍是候选：尚未接入实际启动图，代理类尚未定义，Main 尚未进入，游戏及世界启动仍未完成。**

## 本轮实现

在[类身份和继承字段实现](NAMED_GENERATED_CLASS_METADATA.md)的基础上，新增了以下正式源码生成器：

- [`named-generated-class-members-source.py`](../scripts/named-generated-class-members-source.py)：保留 8 个原始声明，将 6 个普通方法接入方法及调用目标目录；构造器和类初始化器分别处理。包身份按当前加载器与包名核对，nest 身份属于新类自身，接口闭包保留声明顺序。
- [`named-generated-class-constructors-source.py`](../scripts/named-generated-class-constructors-source.py)：生成实际公开构造器的 RTCN、NIVK 和 CINV64 记录，绑定原始参数类型、修饰符、原始属性以及真实编译入口。
- [`named-generated-dispatch-source.py`](../scripts/named-generated-dispatch-source.py)：在新类及完整原始祖先的稀疏视图上使用原有方法选择规则，保留真实 TypeID、MethodUID、旧接收者行和数组回退，不创建占位类。
- [`named-generated-class-runtime-source.py`](../scripts/named-generated-class-runtime-source.py)：组合 19 个现有运行时元数据单元，保留原有重建和完整逆变换检查，接入类、实例布局、字段、初始化、调用帧、访问域及相关容量。
- [`named-generated-class-queries-source.py`](../scripts/named-generated-class-queries-source.py)：为普通类补齐 enclosing、declaring、原始注解、直接接口和 sealed 查询。目标类原始字节没有相应词法、注解和 sealed 属性；这些空结果有原始来源，未知属性不会被静默当成空结果。直接接口仅为 `Retention`。
- [`named-generated-stack-trace-source.py`](../scripts/named-generated-stack-trace-source.py)：从原始 Classfile 和实际 Trace 行生成 8 条可见方法的异常栈记录，保留方法名及真实 SourceFile、行号信息；该目标类没有 SourceFile 和行号表。

普通类现在也纳入 [`stack-walk-general-source.py`](../scripts/stack-walk-general-source.py) 的声明来源。8 个方法帧保持普通可见标志；没有用隐藏类标志省略这些帧。

## 一致性修正

前一轮尚未接入的类记录使用了 JCLS 的 `java.base` 临时模块绑定标志。当前实际模块为引导加载器的动态模块 65，因此该标志已修正为 0，隐藏标志也为 0；类型、方法、字段编号和原始 Code 均未变化。

静态 Unsafe 服务要求引用字段位于其已知的连续根区。类支持现在可以引用外部静态存储，5 个静态引用和 1 个初始化失败引用追加到原有连续根区，原有根单元偏移保持不变。UFST 增加 5 条来源绑定行，构造器及类初始化均引用这些实际单元。隔离测试使用完整来源中精确提取的新根区尾段，不代表整个游戏根区已经注册。

JCLS 的动态模块容量仍为 128；类方法、字段、分配索引和虚调用身份的相关容量一起更新。原有方法句柄逻辑选择器保持不变，新增的 5 个虚方法属于 final 类，使用原始规则生成的 direct 身份。

[`jcls-indexed-name-source.py`](../scripts/jcls-indexed-name-source.py) 给构建工具增加 UTF-16 名称索引，保留原始“第一个相同名称”规则和完整源码/AST 逆变换。本轮重新生成的 19 个运行时单元与索引优化前逐字节相同。该优化属于构建工具，不是游戏内性能结果。

## 验证范围

共 **35 个新单元、70 次 ML64 汇编**完成实际/对照完整非调试 COFF、符号和重定位比对；另外复用上一阶段的原始代理类 Code 与继承字段映射对象。31 个核心、成员及查询单元之外，还包含 3 个 StackWalker 单元及 1 个异常栈单元。

核心和查询的原有过程源码保持一致。三个 I/O 注册器因来源绑定的容量 EQU 更新了对应机器指令立即数；StackWalker 服务明确更新四处容量守卫。没有把这些变化描述为全部原有机器字节不变。

44 项相关源码测试通过。两份独立汇编产物分别通过 8 组隔离本机测试，每份以 8 个线程执行 256 次初始化请求；父类与子类测试回调各执行一次、顺序正确。真实汇编堆、RTYP2、字段映射、根区收集及类初始化状态机参与了验证。

隔离执行仍使用明确标记的汇编初始化器和 Class 字面量测试回调。**原版代理类 `<clinit>`、完整根区注册、原版入口的新图执行和完整游戏多核性能没有因此得到验证。** 所有辅助进程无窗口运行；未执行登录、世界、桌面或图形测试。

候选的主要尺寸如下；实际启动图仍保持[上一轮实际入口验证](REFLECTION_ARRAY_READ_INTEGRATION.md)的 599 个对象及 319 个元数据所有者：

| 项目 | 候选值 |
| --- | ---: |
| 类型 / 方法 / 字段容量 | 116049 / 548818 / 196444 |
| 普通运行时行 | 110163 |
| Trace 行 / StackWalker UID 容量 | 519025 / 548818 |
| 异常栈记录 | 91069 |
| 普通连续根单元 / UFST 行 | 72958 / 50500 |
| JCLS 根单元 / 模块容量 | 116180 / 128 |

## 尚需完成

下一步是具名类查询与定义策略准入、归档和定义目录的命名空间绑定、可执行提供者闭包、真实类初始化状态，以及实际入口的根区和生命周期检查。之后才进行新图 LINK、PE 校验和自然入口执行。此前的[批量方法依赖产物](GENERATED_PROVIDER_DEPENDENCIES.md)仍未安装，不计作已完成依赖。

本地回执位于忽略目录 `.boom/named-generated-runtime-v826-a`：`source-context-a.json` 汇总候选与当前实际图；`machine-a/verification.json`、`stackwalk-machine-a/verification.json`、`STE-source-a/verification.json` 分别记录 31、3、1 个新配对单元；`native-test-a/verification.json` 记录隔离执行，`namespace-source-b/verification.json` 记录模块标志修正，`metadata-model-a.json` 记录完整候选尺寸及对象所有者。
