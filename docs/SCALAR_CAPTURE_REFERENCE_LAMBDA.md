# 精确标量捕获与无参引用返回 Lambda

原版入口在取得 Mojang logging 的真实类之后，进入
`PluginRegistry.decodeCacheFiles(ClassLoader)Map`（CID51194／UID504796）。
PC320 的 invokedynamic CP206 捕获 long、int、ClassLoader，生成 Log4j Supplier。
独立核对实际栈、Java返回地址前的 E8、COFF重定位、19字节诊断thunk及row5090，
确认缺口是 `boom_batch_call_51194_206_186`；定位不依赖最后保留的Context UID。
原实现 UID504799 的正常入口与body已经存在于原图。

## 自动生成规则

`normal-lambda-exact-primitive-assembly.py` 增加独立的能力分支：原静态实现、精确
Z/B/C/S/I/J/F/D／引用捕获、无SAM参数及引用返回。它复用原Class/Code/bootstrap、
访问与类型约束分析和Class writer；不添加PluginRegistry业务代码，不授予装箱或数值转换。
原 ref/int 捕获与 `(I)Z` 的二十条输出及proof逐字节保持。

游戏侧代码全部是生成的汇编。新分支在入口及每个Context调用后检查kind与完整pending
QWORD；仅平衡自身trace/depth，保留首次完整Context32。构造器、工厂及SAM的PC均从
真实生成Class读取，原类初始化及正常Java实现入口保持。

| 捕获声明 | 物理位置 | 存储 | 普通调用参数位置 |
| --- | --- | --- | --- |
| c0: long | payload+8 | QWORD | Value0 |
| c1: int | payload+16 | DWORD | Value1 |
| c2: ClassLoader | payload+0 | QWORD oop | Value2 |

payload为20字节，引用前缀为1。long占两个Java局部变量slot，普通Value ABI仍为每值一个
QWORD。SAM在PC12调用原正常 `boom_m504799`，PC15返回。三段原生成Code均保留。
正式runtime metadata API同时支持八种标量的原UFMP kind与宽度；保留原private-Z边界。

`normal-lambda-scalar-capture-source.py` 是Source提议工具，不负责生产ID准入。
本次提议112010、536848–536850、195143–195145，必须与完整当前命名空间的空闲尾部核对，
并接通所有元数据、调用分派、方法签名和强根后才可进入原版图。玩家启动器没有新增按钮。

## 已完成验证与边界

Source重放、十个拒例、旧二十条规则完整回归通过。独立源码检查确认字段宽度、局部slot、
参数顺序、真实PC、Win64对齐及首次异常保留。runtime字段元数据通过五组／十二个拒例，
并与独立UFMP reader核对kind枚举。

小组件完成实际／规范COFF、两个对象的完整PE物化、typed relocations、四个FRAME、
初始BSS和权限检查。七组、43次生成入口调用及一次真实GC通过，释放七个对象；验证
long全64位、int低32位、ref身份、异常与pending-only路径、PC/depth及引用前缀。
Java ctor、impl、ensure、cast、trace均为明确的组件测试回调；这些结果不证明原Java实现
已经执行，也不构成完整原版启动。

组件实际使用4ML和2LINK。首次DLL导出列表遗漏PUBLIC符号后，恢复变体直接从实际COFF
提取导出，仅重新链接，没有重新组装adapter；历史失败产物保留。组件回调对象不会进入
交付图，生产链接必须将同一adapter对象绑定到真实原Java方法和元数据。

本轮当前命名空间追加为112011类型／536851方法／195146字段，并计划注册第50段强根。
19份运行时元数据已完成38ML配对，旧本机函数完整保护；根快照扩为856字节栈帧，原归档
1024根保持；加载Core、Definition、Archive及两Manifest池以同一新epoch生成四个数据TU，
8ML通过。成员目录、常量池、签名及StackWalker容量也已接入。签名消费者使用实际
汇编规范化器的204次ABI1＋1次ABI2结果；加载池epoch与独立签名／StackWalker域分别按
各自来源推导，未用一个域的标记代替另一个域。

## 原版图接线结果

以真实403对象为父，精确替换45个对象，保留358个，加入同一个已验证adapter对象，
得到404对象。原有14个归档对象只替换四份数据，其余十个保持。原 Object构造器
`boom_m42386` 与原目标 `boom_m504799` 的唯一owner分别是原0001.obj、0083.obj；
测试fixture对象没有进入游戏图。强根数50、根快照FRAME856和全部原Main调用保留。

首次链接的本地导出策略误把大量既存COFF PUBLIC都加为PE exports，触及65535上限。
保留失败产物后，改为保留父64262项exports并只加入实际PUBLIC差集20项，最终64282。
全部404对象及其代码不变，没有为此次恢复重新汇编。

新图一次LINK成功后，45个替换＋新adapter共46对象完成全COFF→PE核对，包括全部字节、
命名重定位、权限、BSS及unwind。358个保留对象沿用父图资格；为只读观察另外完整核对
三个保留查询对象，复用46份检查结果，并非重新核对全部404对象。

原版入口自然退出86／kind45057，无超时，已越过旧诊断row5090，新诊断为row45416。
Main初始化／调用／返回仍为000；System、Signal、Reference、Wait、Parker、jimage、
native memory和PD gate严格检查通过。此次fatal-abort未调用、持有监视器为0。
只读硬件观察命中实际已物化的diagnostic_stop；归档状态218次获取、282项App定义完成、
10次已发布命中，1024根槽占用0。未将Context保留的UID单独解释为调用来源。

| 本地忽略的证据 | SHA256 |
| --- | --- |
| `.boom/plugin-registry-long-lambda-v726-a/source-a/verification.json` | `0b1c8a895f76c963c9a1911e204eb46768934817adc5031b7ecfcd85584bb2ec` |
| `.boom/plugin-registry-long-lambda-v726-a/tests-b/verification.json` | `fe0ec25a64a6bf3486cecaac775f91d1f7943f16ec5673f26f2a0fd4e55a2bb0` |
| `.boom/plugin-registry-long-lambda-v726-a/component-c/verification.json` | `f9751806e5a90402e58b9c51c45a9abeb67513ccd392c86c66e2e0a7a7cca88e` |
| `.boom/plugin-registry-long-lambda-v726-a/native-b.json` | `36a201a38396de356e2d03c892cd917510dd134a72c8207b19079d76fedfc2e1` |
| `.boom/plugin-registry-long-lambda-integration-v726-a/archive-namespace-source-a/verification.json` | `e2fbd6cfb81c22d7c794546a9215d7282bd655787c90970404a9ef5ae277bced` |
| `.boom/plugin-registry-long-lambda-v726-a/namespace-full-tests-a/verification.json` | `63e2f26a5bb7fb5b0a768e91f23e2097b3f63764e7184c76f269a78d69e08715` |
| `.boom/plugin-registry-long-lambda-integration-v726-a/image-b/verification.json` | `77d7ae1a0439da39291db734148839d8ffc28383e5f2c756266f08e52a82143d` |
| `.boom/plugin-registry-long-lambda-integration-v726-a/PE-b/verification.json` | `f692efac384dd04266e5a69f0bcb21d55433de3f4292552a4baa58432c685972` |
| `.boom/plugin-registry-long-lambda-integration-v726-a/run-b/execution.json` | `98d7fd359a382cd570c84392dbfe237d0df18ce49d1c5759bc71dde113f1d3c9` |
| `.boom/plugin-registry-long-lambda-integration-v726-a/run-b/strict-reports.json` | `b1990bc86f991180ebbce993183f20f51631ca2ff98f0b24ab052f691433dec7` |
| `.boom/plugin-registry-long-lambda-integration-v726-a/capture-b/observation/first-target-kind.json` | `692214e9c5ab1b104a149ebd76ad1018977cf7e38e129885cdb0706108aab2e2` |

最后已验证的原版运行是404对象、282项App定义完成、Main000。新诊断需继续闭合及修复。
图形交付继续使用自研汇编Vulkan，本轮没有新增游戏画面、GPU或游戏性能结论。
