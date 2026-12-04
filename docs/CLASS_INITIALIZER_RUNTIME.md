# 原始类初始化的批量运行时接线

原版入口停在 `ContextMapLookup` 初始化时，已有普通方法代码，但初始化目录缺少
它的真实 CLAS 描述符。新增流程把类状态资格与方法执行资格分开，从锁定的原版
Class、静态常量、父类和默认接口顺序中批量恢复初始化接线。

## 接入内容

本批包含331个此前缺少描述符的原始类，全部使用已有 Java ID，初始状态为0。
其中155个保留原始初始化工作，176个经原 Class 证明无需工作，使用 NULL
initializer。没有生成空成功函数或预置 initialized 状态。已经存在的732项
初始化来源继续复用，8项不能满足来源要求的候选被排除。

`ContextMapLookup` 保留 Object → StrLookup 的原顺序。StrLookup 虽没有 Java
`<clinit>`，仍必须加载原始字符串常量 `"Lookup"` 并写入 `CATEGORY`，因此继续
使用已有的真实 initializer、literal helper 和静态根。QueueLogAppender 的
`MAX_CAPACITY=250` 则保留原 ConstantValue 写入；它是 primitive 静态单元，
不计入 GC 引用根。

新 CLAS64 的第56字节指向各自失败原因根。331个 QWORD 根构成2648字节连续
BSS，Entry 将它作为一个新 Span16 同时加入静态目录和完整根快照：selected
spans 为40→41，selected cells 为49713→50044，full snapshot 为50→51，
FRAME、unwind声明和栈恢复均为856→872。原10个动态基础 span、Main 调用、
Thread seed、VM cookie和通用 snapshot 内核保持原始 Source。

## 构造器独立准入

331类涉及88条已有 CINV 记录。74条拥有匹配的原 Class/Code、SourceV 方法资格
及实际链接的普通入口和 body，才生成真实 Site64。它们保留原参数、访问标志和
8条不可实例化标记；后者不因此成为可构造类。

另5条记录虽然存在完整反射元数据，但没有合格方法代码，实际404对象图中也没有
相应诊断回调。它们使用 `[0,0]` 的未链接站点，沿现有汇编 provider 的
`ci_unlinked` 路径报告 kind20；不会引用不存在的 `boom_mUID`，不会生成假
原始诊断行，也不会当作成功构造器。原 Record32 中的 UID、modifiers、参数数目
和元数据 availability 均保留。9条原不可用记录仍保持不可用。

完整67435个索引、原67407条前缀及已有28条派生尾记录均不重排。所有旧
Site64/Param16和无关完整 PROC 逐字节保留。

## 生成和验证

正式工具分三步工作：

1. `class-initializer-source.py` 重新核对原 Class、ConstantValue、默认接口顺序和
   实际已有符号，输出独立的状态、存储和原 initializer Source。
2. `class-initializer-runtime-source.py` 修改当前初始化 map 和有限 CINV 行，退役
   对应155个初始化诊断函数，并将完整新 Source 合入原诊断翻译单元。
3. `class-initializer-entry-source.py` 重放完整根 bank 与当前 Entry 目录，仅追加
   一个 span。它消费前两步的来源资格，不单独重扫原 Class 或授予机器准入。

生成器分别保留完整 Source 逆变换。声明收集包含内部跳转标签，并检查新目录
引用的真实提供者，避免把内部标签误写成 EXTERN 或把元数据 availability
误当作方法代码已链接。

机器阶段只替换 selected-dispatch、remaining-original-diagnostics 和 Entry
三个对象。其余401个当前对象及已有 Java namespace保持，避免为这次接线重复
生成整套游戏产物。每个新对象需要实际／规范 COFF 比对，实际 EXE 再核对完整
代码、数据、重定位、BSS和 unwind；复用对象的已有准入与当前命名目标接线
分别记录，不称为全404对象重新验收。

最终三个对象完成实际／规范 COFF 配对，当前404对象镜像成功链接。三份变化对象
均完成整对象 PE 物化，另为只读观察新核五个保留 owner。独立实际接线审核确认
全部331个 CLAS64、连续 BSS 根、初始化 map、Entry 的真实 root tuple、74个
Site64和88条原 Record32；没有把资格视为每条构造器已经运行。

原版入口自然退出70，旧初始化诊断 row45416 不再出现；新的 Context 为 kind20。
只读硬件观察取得第一次写入：UID47313、PC57、深度56，对应原
`MethodHandles$Lookup$ClassDefiner.defineClass(boolean,Object)` 调用
`JavaLangAccess.defineClass`。实际写入在保留的隐藏类定义内核
`hcd6_define0` 的未支持分支。退出报告中的 UID507885／PC0 是传播后的状态，
不能用来替代首错来源，也不能把这次失败归给5条未链接构造器。

保留内核的完整2106字节函数、全部类型化重定位及调用跳板另经当前 PE 有限核对。
当前 HDCP6 有23项模板，请求保存的 byte length 为504，已有模板也包含该长度。
本次尚未读取位于512字节栈快照之外的完整 argv 和原始 Class bytes；下一步需要
取得这些实际参数，才能判断具体匹配条件，不按长度推断缺少哪种模板。

System 三阶段、Signal、Reference、Wait、Parker、jimage、native-memory和保护域
报告严格检查通过，cleanup flags7、native error0、held monitors0。当前 Entry
只在 kind20且仍持有 monitor 时调用 fatal abort；本次没有调用，96字节报告
除头外全零。检查器按实际 Source 与 PE 接线核对这一分支，不把零计数当作
abort 成功。Main 初始化、调用和返回仍为 `[0,0,0]`。

观察只证明旧停点已改变及当前定义请求的首错位置。已记录的 Class 镜像／定义
phase2本身不是 CLAS 初始化状态读取证据；没有据此声称全部331个 initializer
或74个构造器已实际执行。

## 仍有的运行时边界

这次没有替换共享 `classes32.asm`：其发布路径仍以 Context kind 为主要检查，
完整 pending-only 失败发布、EXVM及完整初始化异常物化仍有既有缺口。新增 Source
和失败根不能单独证明这些 Java 异常语义已完成。

批量接线、来源检查、构造器站点或服务器帮助路径均不等于完整 Minecraft 启动。
当前游戏图仍没有链接图形组件；已验证的汇编 Vulkan 组件另见
[GUI捕获与GPU组合](VULKAN_GUI_UNIFORM_CAPTURE.md)。完整客户端、世界、自动启动
流程及游戏中的多核和内存收益仍须实际验证。
