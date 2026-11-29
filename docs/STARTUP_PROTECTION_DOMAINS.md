# 启动阶段的保护域发布

System 第三阶段返回后，原生启动进程已经有后台 Java 线程。实际硬件观察显示 TracePool 处于活动状态，两个外层 Context 租约仍在使用；原 `boom_provider_access_bind_domain` 要求全局静默，因此返回 170。等待这些长期后台线程退出不能作为继续启动的条件。

`native/providers/startup_protection_domains.asm.inc` 提供独立的汇编启动协议。已有静默绑定接口保留其用途；新协议只用于入口控制下、应用 Main 初始化之前的首次非空域发布。

## 入口约束

```text
boom_startup_protection_domains_initialize(
    Context32* RCX, PDOM80* RDX, PDST48* R8, Gate128* R9
) -> Win32 status

boom_startup_pd_admit_main(Gate128* RCX) -> Win32 status
```

入口必须先注册整个保护域根区，并串行控制启动、显式回收、堆重绑定和 TracePool 关闭。它在新引擎成功之后调用 `admit_main`，成功后才允许执行 Main 的类初始化与方法体。这个协议不提供任意时刻并发类定义或虚拟机关闭的支持。

Gate128 固定绑定当前 AccessPool、PDOM 计划、返回根子区、堆指针槽、启动 Context、原 PDST48 及 TracePool。它通过 OS 线程身份限制调用者，阶段只沿以下路径前进：

```text
NEW -> FACTORY -> PUBLISH -> READY -> MAIN
           \           \       
            +-----------> FAILED
```

`scripts/startup-protection-domains-source.py` 从实际 ABI3 Access 源中提取原验证、类型及锁函数，并生成独立服务。提取部分只重命名私有符号，可完整逆向恢复原文。原 PDOM 引擎的派生版本保留原工厂调用、范围检查及报告形状，增加 Gate 阶段和逐行发布调用；原对象不原地修改。

## 根与发布顺序

所有原 Java 工厂先执行完毕。每个成功返回的真实 `ProtectionDomain` 立即保存在已注册的返回根中，工厂调用期间不持 Access 锁。实际计划含 70 个域和 37,856 条绑定行，整个根区为 1,190 个槽：前 1,120 个为工厂临时根，最后 70 个为域返回根。Gate 的根指针指向整区后移 8,960 字节的位置，长度为 70；原第16段根快照仍覆盖全部 1,190 个槽。

进入 PUBLISH 后，汇编按原计划行推导 class ID 和域索引，核对对象就是该域的已注册返回根，并通过原堆所有权、类型和宿主映射检查。随后取得原 Access 独占锁，先写入域根，再设置已绑定标记。锁内不调用 Java、分配器或 OS 接口；原域读取仍使用同一把共享锁。同一个对象身份允许重复确认，身份冲突拒绝，成功游标只推进一次。

允许后台 Context 持有活动 Trace 租约。TracePool 关闭、错误阶段、外来线程、未完成工厂、错误根、空对象或错误类型仍会被拒绝。失败保留原 Context、已创建根和已发布行，交给正常清理流程；不会回滚已可见的域。成功需要核对全部根、全部绑定行及原 PDST48 完成状态，然后封存为 READY。

## 当前验证范围

`tests/startup_protection_domains.py` 的 26 项原生测试已通过。测试使用实际汇编堆、类型服务和 Trace TLS，并由真实 OS 工作者持有外层 Context 租约。它覆盖旧接口返回 170、新协议成功、共享读锁争用、发布顺序、所有者和阶段拒绝、类型与根检查、别名、幂等、冲突及工厂失败时的 Context 保留。

实际与独立汇编对象的完整 COFF 比较也已通过。这些测试使用明确的工厂夹具；原 Java 保护域构造链、实际启动入口接线及完整游戏启动仍须通过对应的整合运行验证，不能由这组组件测试代替。

后续开发入口已实际接入新引擎和 `admit_main`，其 Gate 根指针与实际工厂 PDOM 返回根指针在 COFF 中指向同一位置；旧16段根和576／48字节报告保持。一次实际运行在索引45的签名域公钥解析中遇到未选方法，Gate 从 FACTORY 正常封为 FAILED，状态31，原 Context 和两个严格资源检查保留。该次尚未执行发布循环或 Main admission；不能据此宣称37,856行已在实际游戏路径发布。
