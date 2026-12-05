# 运行中生成的 Classfile：来源入口与稳定编号

`src/derived_source.rs` 为原始运行路径生成的 Classfile 提供离线入口。
它复用自研 Classfile 解析器和符号字节码解码器，保留原始常量池、字段、方法、
Code 哈希及解码结果；不通过重新排列整个原版目录来加入一个新类。

## 实际触发点

305 对象的原版服务器开发镜像已执行到 `ClassLoader.defineClass0`。
在该 native 第一条指令之前，只读捕获到一个 825 字节、major 65 的
`java/lang/invoke/LambdaForm$MH` Classfile，SHA-256 为
`ffef78377e67cc07660eb22c0e88957c94398a1f2fbe18d0d4fb5d20dc82fd2f`。
lookup Class 是原版 `java/lang/invoke/LambdaForm`；定义标志为 10，要求立即初始化，
classData 是当次原版 LambdaForm 对象。这些值描述该次实际请求，不是所有隐藏类的规则。

原始类有两个方法和一个静态字段。`invoke` 的 25 字节 Code 读取
`BoundMethodHandle$Species_LL` 的捕获字段并调用 `MethodHandle.invokeBasic`。
`<clinit>` 的 12 字节 Code 通过自身 Class 调用 `MethodHandles.classData`，再写入
`_D_0`。因此不能返回一个现有 Lambda 类的镜像，也不能跳过初始化或复用其他定义的静态存储。
捕获进程随后自然到达原有未提供 native 的诊断并退出；这不是类定义成功或游戏启动成功。

## 来源入口

`analyze_captured` 接收三个锁定产物：原始 Classfile、包含该 Classfile 引用的捕获记录、
来源声明。调用方还提供已验证父级的命名空间与来源封印。入口核对各产物的长度和哈希，
核对父级、lookup host、生成器类及其原始方法 Code，并要求隐藏类与 host 保持相同包。
Classfile读取上限仍为16 MiB，其他解析输入为32 MiB。父级来源封印可直接引用较大的完整镜像回执，单独限于512 MiB，并以64 KiB缓冲区流式核对完整SHA256和读取前后的尺寸；不会把它作为Classfile解析。分析、编号账本和最终汇编发射均重新核对父封印。较大的来源闭包仍由调用方验证后提供相应封印引用。

结果记录每个方法的原始 Code 哈希、符号 IR、解码缺口和待绑定的常量池项目。
动态常量与调用引导信息被保留为后续绑定义务。符号解码通过不代表字节码类型验证通过，
来源声明也不代替加载器、模块、有效 nest 或 VM 注解的运行时授权。

## 编号账本

`reserve_definition` 在账本副本中追加一次定义。已有类、数组、方法、字段与符号的编号
保持不变；逻辑类索引和实际运行时 TypeID 分开记录，不再从类数量推算数组编号起点。
同一模板的两次定义分别获得新的 nonce、Class 身份、成员及符号编号。
classData 的实际对象值属于当次定义，不作为共享模板身份。

编号溢出、重复身份、来源变化或解码不完整会拒绝预留，不修改调用方传入的账本。
预留成功仍不表示相应 Class 已经发布到游戏运行时。

## 验证与未完成项

专用 Rust 测试覆盖锁定来源篡改、父级/host/生成器 Code 不匹配、动态常量解码义务、
数组编号冲突、重复模板的新身份以及编号溢出的事务边界：

```text
cargo test --lib derived_source::tests --target-dir .boom/derived-source-tests/cargo-target
```

此来源入口不执行 Java、不生成汇编、不链接镜像，也不修改游戏状态。
后续的 Context32 类型验证、真实输入的汇编发射及成员目录追加见
[派生类编译记录](DERIVED_CLASS_COMPILATION.md)。规范 Class/成员/Frame/静态存储/初始化/根引用
的实际发布以及弱隐藏类的生命周期仍须分别验证。最终玩家启动流程应自动完成必要准备，
启动器界面继续只提供启动游戏的操作。

## 已链接镜像的自动身份追加

`scripts/derived-class-namespace-source.py` 为实际捕获的新模板生成下一份独立编号账本。
输入为已链接父镜像、该镜像的旧账本及当次捕获记录。工具核对三者归属，读取完整
Classfile，并从父镜像对应的 RTYP、UFMP 汇编源表头取得真实容量。
类型、方法、字段、UTF-16 名字、页数及运行时行数分别计算，旧账本没有保存的维度
也从实际源表读取，不使用固定默认值。

新模板的每个预留身份拥有独立 Class、方法、静态字段和初始化存储编号；旧模板和全部
旧身份保持原样。模板序号与运行时分配 nonce 分开。重复模板、捕获父级不匹配、容量
越界或不支持的定义域会在发布之前拒绝。当前支持域仍是已观察的 bootstrap
LambdaForm 隐藏类：标志10、两个静态方法及一个 `_D_0` 引用字段；扩大该域需要独立实现。

默认 `--profile lambdaform-mh` 继续要求 `LambdaForm$MH` / `invoke`。
实际观察到的 `LambdaForm$DMH` / `invokeStatic` 使用显式
`--profile lambdaform-dmh-static`；它保留原始 int 参数与描述符，不将其擦除为 Object。
两个 profile 都要求同一已验证 lookup/ClassData/flags 域及原始 Code 哈希。
这项身份预留不代表 DMH 的静态签名多态调用或多类名运行时已经验收。

开发命令示例：

```text
python scripts/derived-class-namespace-source.py --parent .boom/current/build.json --previous .boom/current/namespace.json --capture .boom/capture/definition-request.json --capacity-per-template 8 --output .boom/next/namespace.json
```

三轮真实镜像的全部旧、新身份、原始 Code 哈希和容量计算已重放一致，七项边界检查
拒绝非法预留、错误父级与重复模板。此工具只产生源账本；后端编译、所有元数据消费者、
汇编、链接及原版实际执行仍须完成，不能将账本预留数量计作已运行的类数。
