# 引用型字节码自动绑定

> 本页为上一阶段记录。后续读到真实诊断 Row48 后，确认调用者的 `get → hashCode` 坐标并不代表缺失实现本身；实际缺失项及修复见 [Windows 时区原生桥接](WINDOWS_TIMEZONE_NATIVE.md)。

## 实现

新的引用型 LambdaForm 绑定器按原始字节码、CP 成员和数据流工作，不再为每个参数位置、字段数量或 PC 序列新增一套模板规则。真正的 Code 翻译仍由自研 Rust 字节码后端完成，游戏执行使用其生成的 x86-64 汇编及已有汇编服务；Python 仅用于构建与验证。

当前明确覆盖：静态、无分支、无异常处理表的全 Object 参数／结果方法；引用局部变量、NULL、dup、checkcast、final 引用字段和同一签名 CP 的 invokeBasic 调用链。其他操作、跨持有者字段及不同定义域仍须单独验证，不会默默回退到 JVM。

- 逐条模拟原始操作数栈和局部变量，记录完整结果表达式和实际使用／丢弃的参数。
- 从原版 Class 与布局索引核对字段身份、final／可访问性、偏移及引用宽度。
- 每个原始 PC 的引用根图都与编译器输出独立比对，保留原始 Code、CP、PC 与调用次数。
- 复用原始 ClassData 初始化、Context／异常保护、命名类保留及隐藏定义库，捕获的对象地址不进入运行时常量。

本轮输入来自[上一阶段实际原版入口](HIDDEN_TEMPLATE_INTEGRATION.md)：896 字节的 `LambdaForm$MH`，原始 Code 为 37 字节 `invoke` 与 12 字节 `<clinit>`。第一个调用接收参数 2，其结果再传给第二个调用；参数 1 保留为声明根，但不参与结果。

## 查询表修复

合流检查发现，旧隐藏查询生成器把批量大小与词法表每行行数共用了 `count`，导致此前 8 个隐藏类仅追加 3／4 行。旧检查只验证部分目录，未发现全部缺口。

新实现分离批量计数，并检查五个目录的**实际行数**，而非只相信表头容量。对已存在的缺口，先从记录中的完整前置 Source 精确重现旧输出，再重新生成有原始 Class 属性依据的行：enclosing 恢复 5 行，declaring、annotations、permitted 各恢复 4 行，interfaces 无缺口。所有可执行过程保持不变，不把未知属性伪装成空值。

## 验证范围

- 同一绑定器重放本轮输入及先前的一字段投影、两调用组合；合法参数变更会改变数据流证明，而非被固定模板误拒绝。
- 63 项 Source 拒绝检查覆盖 Code／CP、字段、根图、定义参数、VM 标志及混合身份。
- 352 项受控汇编执行检查覆盖参数 2 转发、被丢弃参数的毒值、两级引用结果、故障／pending 异常及 ClassData 顺序。服务为受控汇编对等体，不代表原版 MethodHandle、真实堆或 GC 已完成验证。
- 170 项既有可移植测试，加 4 项数据流结构测试（20 种参数／调用数量组合）和 3 项查询表结构测试（批量 1／3／4／8／9）。合成结构测试不计作原版执行。

## 实际入口集成

已重新链接当前 **641 对象**的开发镜像，并对全部 64 个变动对象核对实际 PE 内容及命名重定位闭包；这不等同于重新物化检查全部 641 个对象。97 个根跨度中，选定目录的 87 个跨度／54465 格通过实体注册检查。

原版隐藏定义路径实际完成模板 43、槽 344、ClassID 116059 的定义与初始化：记录状态为 4、初始化状态为 2，ClassData 与原始实参、规范 Class 字段及静态根一致，失败根为空，调用前后 Context 不变。三个已有普通代理仍全部完成定义和初始化。

**实际游戏路径已命中 UID 548854 的汇编 `invoke` body 入口。** 入口命中仅证明到达第一条指令，不据此宣称整段 37 字节原始 Code 及两次原版 MethodHandle 调用均已完成。两级完整引用结果仍由受控汇编测试覆盖。

新入口自然退出 86，已不再停在先前的未知隐藏类定义处。当前实际诊断为 kind 45057、UID 67878、PC 1：原始 `java/util/concurrent/ConcurrentHashMap.get(Object)Object` 的 `Object.hashCode()I` 虚调。已从锁定原始 Class 核对其 162 字节 Code 与该调用；下一步应检查真实接收者、分派行及 provider 闭包，而不是假设还缺下一份 LambdaForm。

后续隐藏请求观察没有在这次自然终止前捕获未知 Class；旧观察包装器“必须存在下一份隐藏类”的断言因此失败，已按未捕获记录保留，未伪造新的 Class 请求。它不证明后续永远没有生成类。

System 阶段为 `1/1/1`，Main 为 `0/0/0`，清理标志为 7，native error 为 0。完整原版启动、世界创建、Vulkan 游戏渲染及游戏内多核／GPU／内存优化仍未完成。

## 文件与复跑

- `scripts/derived-reference-lambdaform-source.py`：原始数据流与身份保留。
- `scripts/derived-reference-lambdaform-support-source.py`：编译器根图和支持代码验证。
- `scripts/derived-reference-lambdaform-runtime-source.py`：已有运行时元数据合流。
- `scripts/hidden-class-query-cohort-source.py`：完整批量查询及有来源的旧表修复。
- `tests/derived_reference_lambdaform_*.py`、`tests/hidden_class_query_cohort_source.py`：相应测试。

本机忽略目录 `.boom/reference-lambdaform-v841-a/` 保存本轮输入、成对汇编／COFF、日志与回执；`next-original-method-source-a.json` 是下一步原始方法的依据，不是新生成类。大型生成文件不提交 Git。辅助 Python／编译／测试进程均使用隐藏启动，玩家启动器未增加编译按钮，也未读取登录会话或现有世界。
