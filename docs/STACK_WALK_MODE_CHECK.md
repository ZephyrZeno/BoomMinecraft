# StackStreamFactory 模式常量检查

本组件仅实现原 `StackStreamFactory.checkStackWalkModes()Z` 的三个常量比较：
`FILL_CLASS_REFS_ONLY == 2`、`SHOW_HIDDEN_FRAMES == 32`、
`FILL_LIVE_STACK_FRAMES == 256`。原始来源是锁定的 JDK 21.0.13+3
`StackStreamFactory.c`，不是额外比较 `GET_CALLER_CLASS` 或提供栈遍历。
源生产器由原 Classfile 的 `ConstantValue` 提取 Java 常量，并保留原 native
方法身份、Frame 和通常的类初始化 façade。

独立的 `SWMC32/1` 池符号是 `boom_stack_walk_mode_check_pool`。
八个 DWORD 依次为 magic `0x434d5753`、ABI1、32 字节、op0、
上述三个原 Java 常量及 reserved0。没有 heap、epoch、namespace、TracePool、
SWCP、活动 walk 状态、Windows 导入或持久根。

`boom_stack_walk_mode_check_service(ctx, rawargv, pool, op)` 采用 Windows x64
RCX/RDX/R8/R9D；rawargv 不读取，允许 NULL。服务是无调用的汇编叶函数，
返回 EAX 的规范 0 或 1。三个值有任何不符时正常返回 0，保持 Context32。
NULL Context 返回 0；已有 kind 或 pending（包括 kind0/pending 非零）原样保护
全部 32 字节并返回 0。正常入口的 op、池地址、header 或 reserved 错误只设置
Context.kind7，其余字段保持。

池在任何解引用前必须等于唯一全局地址。NULL、短池和其他危险地址会先拒绝；
不通过探测任意内存判断其长度。全局确有 32 字节由只读源／COFF 生产收据保证，
有效 Context 则由 native 入口协议保证。

`tests/stack_walk_mode_check_native.py` 要求显式 production candidate 和
verification。Root 使用 `--build-fixture` 唯一组装 actual/canonical 夹具并链接
原生产 code 对象；该小 DLL 以夹具的 ASM native 数据池替换只读 ROM provider，
不同时链接生产池，也不让真实只读池变可写。ASM setter 用于比较失败／header
错误；测试覆盖完整 Context、pending-only、NULL／guard-page 短池、ABI 保存及
四个 OS 线程共享常量。夹具不用 Java heap，不写任何 managed 字段。

`--validate-inputs` 只校验已生成输入，不加载 DLL。源码与夹具准备、实际机器、
原生执行分别报告；本组件测试不声明原 façade、StackWalker 遍历、完整原版游戏
或调用者检查已执行。原 `callStackWalk`／`fetchStackFrames` 的诊断边界保持。


## 验证与当前接入范围

16 项真实原 Class／锁源检查通过，三个生产角色的实际／规范完整 COFF 相同。
只读池精确为 32 字节且无地址重定位；服务为独立无调用叶函数；原 native Frame
保留 UID43005、Class4662、Code NULL、Frame flags32 和同地址外部入口别名。
声明来源为 private static native ()Z，直接原调用者为 init UID43006，PC0/CP28。

夹具以原生产 code 对象直接链接，两份完整 PE 相同。10 组、97 次原生请求通过，
包含三项数值各自不匹配时的正常 false、全部 Context32 保留、已有 pending-only、
只设置 kind7 的非法入口、NULL／短池／不可访问页前的池指针、Win64 GPR/XMM
及四个真实 OS 线程。夹具数据为受控 ASM 元数据；生产只读池没有被改成可写，
该矩阵不计作原 Java façade 或 StackWalker 遍历执行。

生产三对象及只解除原 UID43005 停止尾部的诊断替换已接到实际 366 对象图。
独立组件与整图准入通过，91 个元数据角色、35 根 span、原 168 个隐藏身份及
188 份 ABI1／一份 ABI2 记录保持。实际自然运行已越过模式检查，退出86，
停在原 AbstractStackWalker.callStackWalk native UID43032／诊断112374，
源调用者43030／CP298；Context中的PC36是前一调用的残留位置，不能当作native调用PC。
十九个动态类已定义，其中十六个原初始化器
及三个 NoWork 完成；System phase3 返回，Main 初始化、调用及返回仍为0。
严格资源与输入一致性检查通过，cleanup error 和最终监视器计数为0。
此结果不代表完整栈遍历、客户端窗口、世界或独立 PE 重链接验收完成。
