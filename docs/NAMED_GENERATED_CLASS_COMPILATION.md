# 普通生成类的字节码到汇编编译

编译器现在可以接收原版实际生成的普通具名 Classfile，并通过自研后端翻译其全部方法。这条路径与隐藏 Lambda 类的定义协议分开。实际捕获的 `jdk.proxy1.$Proxy0` 已完成类型验证、汇编生成和独立配对汇编；**尚未接入运行时，代理类尚未成功定义，完整游戏仍不能启动。**

## 编译入口与来源边界

正式工具新增开发命令：

```text
boom-derived-source analyze-generated REQUEST.json PARENT.json DEFINITION_SOURCE_REF.json TEMPLATE.json
boom-derived-source emit TEMPLATE.json RESERVATION.json LINK_PLAN.json EMISSION.json
```

请求必须绑定原始类字节、实际原生定义请求、生成器与宿主原始 Code、加载器、模块、父回执和命名空间。普通类保留类文件中的完整名称，要求原生二进制名称与其一致；不采用隐藏类名称拼接，不携带隐藏定义标志或 ClassData。捕获时须无 Context 错误、无 pending Throwable，且不得改写 Java 数据、Context 或执行代码。

原始生成器方法及 Code 哈希已核对；本轮没有额外捕获生成器调用栈，不能把来源记录称为新的运行时栈观测。新类型、方法和字段身份目前只是构建计划中的追加预留，没有发布到运行时命名空间。

这些命令属于启动编译流程的开发接口。玩家启动器仍只提供启动操作；本轮没有新增玩家编译按钮，也没有完成最终启动流程的自动接线。

## 后端补齐

- 字符串常量绑定精确 UTF-16 内容、类文件、常量池位置和规范汇编 getter，复用现有运行时字符串来源。
- 普通接口调用保留 `invokeinterface` 与接口常量，沿完整原始接收者集合生成分派；不直接调用抽象声明，也不按已有方法体裁剪目标。
- 受保护的直接父类构造器及跨包实例字段要求新类的子类接收者约束；非公开访问继续要求独立来源合同。
- 保留的引用数组只接受具有精确来源的单维类型。对象分配拒绝将抽象类或接口当作可实例化类。
- 捕获异常控制流按原始继承关系求公共父类，修复 `Error` 与 `RuntimeException` 被合并成 `Object` 的问题。
- 原版 CallerSensitive 方法保留其 Java Code，要求生成类自身的 ABI 3 调用者帧合同；实际帧和元数据发布仍是后续准入条件。

链接计划默认拒绝未提供的方法体。普通具名类可显式开启仅供构建的依赖跟踪，将完整分派中缺失的方法身份写入 `pending_provider_methods`。该选项不允许隐藏类绕过原有检查，也不会把 `native_providers_linked` 或 `runtime_admission_complete` 标为成功。

## 本轮验证范围

实际输入是上一轮原生 NULL 加载器分支捕获的同一份 2842 字节类文件，类版本为 65，父类为 `java.lang.reflect.Proxy`，实现 `java.lang.annotation.Retention`。完整保留 8 个方法、334 字节原始 Code、17 行异常表和 5 个静态字段。

最终编译器重新解析得到相同完整模板；再次发射的方法、绑定、身份和汇编结果一致。独立原始类解析器逐项核对声明、Code 哈希、每条指令及操作数、PC、控制流块和异常表。全部 8 个方法实际通过 ML64 汇编；两次独立汇编的完整非调试 COFF、符号和重定位一致。对象包含 16 个公开入口/方法体符号和 10 个展开帧，尚未链接或执行。

相关测试为来源接收 22 项、汇编发射 59 项及分派来源 9 项，全部通过。实际计划另验证了关闭构建依赖跟踪时必须拒绝输出。失败的早期候选与错误的展开帧数量预期均保留为失败记录，不作为最终通过回执。

## 运行时尚未改变

本轮结果明确列出 48 个尚未提供的具体分派目标方法体，主要来自异常类的虚方法覆盖。还需翻译这些原始 Code 及其依赖，补齐普通具名类的 TYPE、布局、静态区、初始化、成员、Trace 和 GC 元数据，以及规范 Class getter、分派支持对象和定义目录。

随后须绑定实际引导加载器与动态模块 65 的身份，接入匹配和定义事务，重新链接、核对当前 PE，再执行真实原版入口。不能仅增加类哈希或目录行便宣称类定义成功。

最近一次实际运行仍是[NULL 加载器定义路径验证](BOOTSTRAP_CLASS_DEFINITION.md)：596 个对象、316 个元数据所有者；匹配目录尚无目标类，原版入口自然退出 70，Main 标记为 000。本轮未重跑该图，也没有新增登录、世界或 Vulkan 渲染成功证据。多核、GPU 和内存优化的完整游戏验证仍未完成。

本地 `.boom/named-generated-v821-a` 的最终回执为 `compiler-j/verification.json`、`links-a/verification.json`、`emission-c/verification.json`、`machine-b/verification.json` 和 `handoff-a/verification.json`。其中 `machine-b` 才是最终完整方法机器码核对，运行时权威状态仍指向 `.boom/bootstrap-proxy-v820-a/current-state-a.json`。
