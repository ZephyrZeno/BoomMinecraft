# 反射字段的汇编初始化 / Reflective Field initialization

## 当前结果 / Current result

原版 `MethodHandleNatives.init(MemberName, Object)` 的反射 Field 分支现已由汇编执行。
真实启动调用完成了 Log4j `PatternLayout$Builder.pattern` 的 MemberName 初始化，
并继续到了新的隐藏 LambdaForm 定义请求；没有用固定返回值跳过初始化。

The assembly runtime now handles the reflective Field branch of the original
`MethodHandleNatives.init(MemberName, Object)`. The real startup caller initialized
the MemberName for Log4j's `PatternLayout$Builder.pattern` and advanced to a new
hidden LambdaForm definition request. Initialization was not replaced by a stub.

**完整原版仍未启动。** 本次实际汇编开发入口 `System = 1/1/1`、`Main = 0/0/0`，
自然退出码 `70`，清理标志 `7`，native error `0`。客户端、世界、汇编 Vulkan 游戏渲染、
游戏多核/GPU/内存性能和完整玩家启动流程仍未验收。

**Complete vanilla startup remains unfinished.** The actual assembly development
entry reports `System = 1/1/1`, `Main = 0/0/0`, natural exit `70`, cleanup flags `7`,
and native error `0`. Client/world startup, assembly Vulkan game rendering,
game-level multicore/GPU/memory performance, and the complete player-launch flow
are not yet accepted.

## 实现 / Implementation

- [源码生产器](../scripts/method-handle-reflective-field-init-source.py)核对原始
  Field、MemberName 和 MethodHandleNatives 类文件、字段布局与 native 声明。
  复用已链接的完整原版 Field Row96 目录及当前 UFMP Field64，不复制一套替代字段身份。
- [汇编运行时](../native/providers/mhn_reflective_field_init.asm.inc)检查真实堆对象、
  声明类镜像、声明槽、类型镜像、修饰符和 trusted-final 信息，再写入 MemberName 的
  声明类、空 method 引用和 getter flags；name、type、resolution 留给原版 Java 流程。
- 查询阶段不分配对象、不创建 RMN、不初始化目标持有类、不调用 Java，也不引入共享临时缓冲区。
  Method、Constructor 和空参数路径仍交给原有回调。
- native 注册表仅更换 `init` 的一个回调重定位。原有指令、原始表数据和其他回调保持相同；
  COFF 调试路径记录因新文件路径而变化，不属于运行时代码变更。

The [producer](../scripts/method-handle-reflective-field-init-source.py) joins
original core class bytes, native declarations and physical layouts. The
[assembly service](../native/providers/mhn_reflective_field_init.asm.inc) uses the
retained complete vanilla Field Row96 catalogue and current UFMP Field64 identity.
It validates the actual Field/MemberName objects, declaring Class, declared slot,
type, modifiers and trusted-final status before publishing the MemberName metadata.
Original name/type/resolution handling stays in Java code executed by the assembly
backend. Methods, Constructors and null arguments retain the old callback.

No allocation, RMN creation, holder initialization, Java callback, new persistent
root, or shared scratch buffer is required by this query. Only one native-table
callback relocation changes; old instruction bytes, raw runtime-table data and
other callbacks remain equal. COFF debug source-path records may differ.

## 验证范围 / Verification scope

| 检查 / Check | 结果 / Result |
| --- | --- |
| 原版 Field 目录 / Vanilla Field catalogue | 193,844 条；保留 109,945 类型前缀 |
| 源码回归 / Portable regressions | 17 套、204 项通过，其中新增 15 项 |
| 原生服务测试 / Native service tests | 60 项通过，使用实际汇编堆和原始 MHF 检查函数；Class 身份和表行受控 |
| 并发 / Concurrency | 8 工作线程、1,024 次独立 MemberName 查询，无服务侧分配；非游戏性能测试 |
| 编译工具 / Build-time compiler | 447 个当前输入、相关 Rust 测试与隐藏构建通过；工具二进制未变 |
| 汇编及链接 / Assembly and linkage | 2 个独立重建单元的规范化完整 COFF 相同，829 个链接对象 |
| PE / PE | 改动对象、命名重定位闭包及旧目录/新 ROM 绑定通过 |
| 真实原版返回 / Real original return | Field 输入和 Context 不变；MemberName 精确更新；堆使用量、对象数和峰值计数不变 |

Native fixtures cover instance/static/final metadata, input errors, corrupted
tables, failure preservation and concurrency. Their canonical-Class peer and
catalogue rows are controlled and do not prove game performance. A separate
owned-process hardware observation confirms the real original return. Allocation
checks use heap counters at offsets `48/56/64`, not the arena-capacity field.

Java ID、命名空间、原版 Code 选择、分派接收者集合、原有十二个代理及持久根均未改变。
测试程序均隐藏运行，回执和产物留在忽略的 `.boom/mhn-field-init-v880-a`。

Java IDs, namespace, selected original Code, receiver cases, the twelve existing
proxies and persistent roots are unchanged. Helpers run without visible windows;
local evidence remains in ignored `.boom/mhn-field-init-v880-a`.

## 后续边界 / Next boundary

已捕获原版实际生成的 `java/lang/invoke/LambdaForm$MH`：1,030 字节、两个方法、
48 字节 Code，class-data 的运行时类型 ID 为 `4925`。其完整字节与当前 49 个隐藏类
模板均不同；下一步应走已有自研后端的模板接入和完整依赖闭包流程，而不是替换已选中的
`ClassDefiner.defineClass` Java 方法。尚未接入该新模板。

The next captured `java/lang/invoke/LambdaForm$MH` is 1,030 bytes with two methods
and 48 Code bytes; its class-data runtime type ID is `4925`. Its bytes differ from
all 49 current hidden templates. The next step is to admit it through the existing
custom backend and complete dependency-closure checks, not replace the already
selected `ClassDefiner.defineClass` caller. That new template is not yet integrated.

后续变换、字段重定义和新增生成类需要同步更新 Field/UFMP 目录并失效相关缓存；
当前原版类型前缀的验证不代表已完成模组兼容或完整反射 API。

Transformations, field redefinition and new generated classes require coordinated
Field/UFMP directory updates and cache invalidation. The validated vanilla prefix
does not establish mod compatibility or complete reflection API support.
