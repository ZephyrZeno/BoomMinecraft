# 开发环境与入口

[中文首页](../README.md) · [English README](../README.en.md)

本页面向开发者。当前启动器尚不能启动完整游戏；验证范围见[实现与验证记录](IMPLEMENTATION.md)。

## 环境

需要 Rust 1.88+、Java 21 和 MSVC x64 工具。项目开发环境的新工具统一安装到 `D:\Dev`；原版输入、缓存与生成产物放在忽略的 `.boom`、`target` 和 `dist` 目录。

Java 21 用于原版输入处理和开发对照。交付的游戏执行路线使用自研字节码到汇编后端，不使用 JVM 或 GraalVM 回退。

## 开发命令

```powershell
cargo build --release --locked --bin boom
cargo test --locked --lib
.\target\release\boom.exe --help
```

这些命令用于构建和检查开发工具。玩家启动器只提供启动操作，输入准备、翻译和编译由启动流程自动完成。

开发包的入口是 `dist/launcher/BoomLauncher.exe`。它以程序所在目录为起点向上查找项目，使用同目录下的 `boom.exe`。运行 `dist/launcher/BoomLauncher.exe --self-test` 可在无界面模式下检查启动参数、含空格的中文路径和汇编 Vulkan 后端选择。自检只执行预检，不创建游戏目录。

迁移项目后，如果客户端锁文件指向的旧版元数据路径已经失效，启动流程会将旧 `.boom/cache` 下的路径映射到当前项目。预检只在内存中处理路径。实际启动会先校验全部输入，再把供着色器构建使用的副本写入 `.boom/cache/launch-inputs`。原始锁文件、外部依赖和共享 JDK 保持原样。

### 客户端入口的自动编译

无账号预检会核对本机原版客户端 JAR 中的 `net.minecraft.client.main.Main` 入口。实际启动时，如果本项目已有匹配的客户端翻译索引和 JDK 类目录，`play` 会调用自研后端生成整个入口类的 x64 汇编，再通过 `ml64` 生成目标文件。缺少索引时会明确提示。预检和启动器自检不会进行这一步编译。

- 迁移目录后，启动流程按原先记录的目录名在当前项目内寻找索引。若 JDK 类目录中的项目快照路径已失效，只接受相同布局且摘要匹配的本地快照。
- 入口缓存位于 `.boom/cache/client-entry`。命中时会检查输入锁、翻译索引、编译工具、方法编号、原始字节码摘要，以及报告、汇编和目标文件。校验失败会中止本次启动。
- 从入口目标文件的 COFF 符号表中读取直接方法引用和类状态引用。按原始类加载器与编号找到 Java 方法及相关类初始化方法，逐批翻译，直到没有新的直接依赖。接口和虚方法仍保留分派入口。提前编译的类初始化方法只在运行时满足条件后调用。
- 每轮生成的文件位于对应缓存的 `code` 目录中。`dependencies.json` 记录原始方法、动态调用契约、所需的类初始化方法、目标文件成员、尚未解析的符号及诊断。复用时逐批核对实际导入导出及方法来源，拒绝重复定义、缺失的目标文件或把未链接的程序标为可执行。
- LWJGL 的 OpenGL 入口和涉及图形上下文的 GLFW 方法保留原始类名、签名与摘要，等待汇编 Vulkan 适配。它们不会作为图形实现加入这些目标文件。

1.21.1 无账号实测从 `Main` 的 8 个方法出发，经过 27 轮生成 49 个依赖目标文件。另有 9,992 个方法体通过原始类文件与 COFF 核验，其中 3,504 个来自客户端 JAR，4,830 个来自 JDK，1,658 个来自第三方库。入口直接引用的 61 个外部方法中，59 个有 Java 方法体，另外两个是 `System.currentTimeMillis` 和 `Thread.currentThread`。统计范围尚未覆盖完整的运行时分派与动态加载。

### 客户端的原生方法

`play` 会从同一份经过校验的 JDK 中读取 `System` 和 `Thread` 声明，生成 7 个系统方法和 6 个线程方法的 x64 汇编入口。线程注册表通过导入地址表取得汇编运行时的真实函数地址。入口缓存中的 `natives.json` 记录方法编号和两组汇编及目标文件的摘要。两组适配代码不会改变 Java 字节码的覆盖数。

1.21.1 的入口类直接引用的 61 个外部方法均有对应的 COFF 定义。两组适配代码共覆盖当前依赖集合中的 10 个原生方法。核对了适配代码与原始 JDK 的声明、实际的 34 个导出和 40 个导入。其中 28 个导入可在开发包的汇编运行时和导入库中找到，其余 12 个涉及类状态、对象布局、静态字段、堆和类型元数据。

在 Java 目标文件和两组原生适配目标文件之间核对后，仍有 66,498 个外部符号待解析，包括 24,264 个字面量入口和 7,535 个调用适配入口。这个数量包含后续由汇编运行时提供的符号。打包后无账号复测复用了 59 个目标文件及 14 个 Vulkan 着色器模块，未执行 GPU 绘制。

目前未链接完整客户端，原版渲染调用也尚未接入汇编 Vulkan 后端。启动流程在执行游戏代码前停止，未创建世界。

### 服务端按需编译

`scripts/original-entry-auto-batch.py` 的 `compile_entry` 接收原版类索引、当前方法选择、启动报告和诊断表，调用已有的字节码编译器。开发时可用同一镜像的报告复跑，无需逐个填写方法编号。此入口已用原生服务端报告验证，尚未接入玩家启动器的完整启动流程。

处理结果时，先读 `route.request` 中当前所需的方法及回调契约。`batch.prefetched_method_ids` 单独列出提前编译的候选方法。`compilation` 中的汇编按方法编号匹配，输出顺序可能与请求顺序不同。提前编译不能替代回调适配、链接和启动验证。遇到其他类型的停点时，保留原有处理路径，`compilation` 为空。

配对汇编可使用 `scripts/paired-assembly-inputs.py` 创建共享存储的不可变输入；实际与规范路径仍分别执行汇编并保留独立对象。该工具只创建新路径，不覆盖或删除已有文件。

运行时生成的 Classfile 可通过正式工具 `boom-derived-source` 进入同一自研后端：

```powershell
cargo build --offline --locked --bin boom-derived-source
.\target\debug\boom-derived-source.exe analyze REQUEST.json PARENT.json TEMPLATE.json
.\target\debug\boom-derived-source.exe emit TEMPLATE.json RESERVATION.json LINK_PLAN.json EMISSION.json
```

请求、父回执、保留身份和链接计划都必须已有来源验证；命令创建新输出，不覆盖旧回执。父回执按不透明文件进行流式哈希，保留独立的大小上限；它不会放宽 Classfile 或普通编译输入的限制。`analyze-named` 用于具有独立定义名称来源的隐藏类；`analyze-generated REQUEST.json PARENT.json DEFINITION_SOURCE_REF.json TEMPLATE.json` 用于普通具名生成类，保留原始完整名称和独立的原生定义合同。`reserve` 用于显式编译器身份账本。以上命令只生成翻译结果，不能代替实际运行时准入或游戏启动验证；详见[普通生成类编译记录](NAMED_GENERATED_CLASS_COMPILATION.md)。

`scripts/generated-provider-roots-source.py` 的 `discover` 可从发射结果中的待提供方法集合及完整分派来源提取原始 Code 根，核对原始声明与摘要后供依赖选择器批量处理。该接口不执行 guest Java，也不宣称递归闭包或运行时准入；验证范围见[生成类依赖记录](GENERATED_PROVIDER_DEPENDENCIES.md)。

捕获类的字段输入可由 `scripts/derived-instance-field-metadata-source.py` 提取新槽视图，保留完整命名空间的引用和全部新字段布局。纯定义渲染器接受此类视图时，调用者须先锁定其实际文件，再通过 `field_metadata_views` 显式传入；视图中的命名空间、原始 Class 和每个新槽必须与已验证保留记录完全一致。

辅助构建与测试进程须无窗口启动，输出写入日志。构建、测试后先核对当前依赖，再清理确认无引用的旧生成产物；保留源码、原版输入、存档和必要验证回执。

大型生成文件的保留边界、硬链接核对和清理回执见[存储维护](STORAGE_MAINTENANCE.md)。不要按目录年龄递归删除 `.boom`，它同时保存原版输入、来源证明和当前构建依赖。

## 目录

| 路径 | 内容 |
| --- | --- |
| `src/` | Rust 翻译器与开发工具 |
| `native/` | 汇编运行时与图形实现 |
| `launcher/` | 启动器 |
| `scripts/`、`tests/` | 构建、来源校验与测试 |
| `docs/` | 设计、实现记录与验证范围 |
