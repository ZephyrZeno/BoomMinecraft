# 原版多 JAR 归档加载

图形交付路线保持为[自研汇编 Vulkan](VULKAN_RENDERER.md)。本次改动补齐其前置的
原版启动基础设施：一个归档可包含多个原始 JAR，各自保留 Manifest、CodeSource
和 ProtectionDomain。游戏执行仍使用现有汇编加载／定义引擎，没有增加 JVM 回退。

此前原版入口停在 `com.mojang.logging.plugins.LegacyXMLLayout`，CID26625。
它属于原版 `com/mojang/logging/1.2.7/logging-1.2.7.jar`，不在 Log4j Core JAR 中。
不能将它指向 Core 的 Manifest 或保护域，也不能将当前归档没有条目解释为类不存在。

## 来源与生成

`class-structural-source.py --original-jar` 按 base Class 的 source_id 选择原始 JAR，
同时核 server lock 中的角色、classpath 位置、解析后路径、整 JAR 大小／SHA256、
IR fingerprint 和现有 PD recipe。完整 Class、字段与方法声明、Code SHA、编译 shard、
TYPE/JCLS/MHRM/NMTH、packed layout/RTYP 均重新投影。
logging JAR 的十个原始类、28段 Code 通过结构资格检查；结构资格不授予方法执行或初始化资格。

`class-archive-manifest-source.py` 同样接收原始 JAR，自动核对 PD domain，并为其
生成独立的 Manifest bytes/pool 符号。运行时继续用原 Java ByteArrayInputStream 和
Manifest 构造器解析原始字节。通用汇编工厂不变；签名材料和 Multi-Release 属性只记作
来源事实，未因此宣称支持签名验证或版本化类选择。

family producer 只批选新来源，保留旧定义、旧 Code 资格和旧来源；新类的层次依赖可以
指向已准入的旧来源或单独合格的引导接口。任意未提供的跨来源依赖仍被拒绝。
生成时重新核全部 Class 与实际元数据、继承闭包及每个类的 PD domain。
变换、额外加载路径、类重定义或来源变化必须产生新 epoch 并重新准入。

| 原始来源 | PD domain | URL／loader／CodeSource root | 返回 PD root | Manifest |
| --- | --- | --- | --- | --- |
| Log4j Core 2.22.1 | 51 | 818／819／820 | 1171 | 原22229字节，旧 pool保持 |
| Mojang logging 1.2.7 | 46 | 738／739／740 | 1166 | 原25字节，独立 pool |

Origin64 的 QWORD+40 现在可指向各自的 Manifest pool，现有汇编引擎已按该字段取值。
新增 Manifest 仅作为纯数据拼入 archive-data，未新增可执行对象或永久 oop 根。
原 matcher、定义服务、归档引擎、Manifest 工厂、运行时 DLL 和原 Main 调用均保留。
两个数据对象分别实际／规范汇编，共4次 ML；镜像仍403对象。

## 实际验证范围

新 Book 为1071定义项：1052 App、18个引导接口及 Object。624段原 Code 明确未准入，
不能将可加载的类当作其全部方法已经可执行。结构来源九项测试、Manifest 的五项正例／
八项拒例通过；默认 Core 的完整结构投影及 Manifest/model/data/service 输出保持原行为。
另有五组独立来源审计通过，核旧1061项定义、5612条 Code 和596条未准入 Code 的
完整保留。11个拒例中，十个检查审计器对变造 artifact 的拒绝，一个直接检查实际
selector 拒绝未保留的跨 JAR 依赖。family validate 的范围是整份两数据 TU 重放与
冻结输入核对，不将它描述为全 producer 重投影或自算摘要伪模型的拒绝接口。

一次原版入口运行自然退出86，Context kind45057，无超时。16个新增／替换对象完成
完整 COFF→PE 核对；另外387个保留对象沿用既有机器资格，本轮不声称重新审计全部403对象。
独立只读硬件观察确认 LegacyXMLLayout 的 E1 表项为 CID+1、定义 phase2，且与规范 Class
mirror 一致。归档完成计数由153增至282，1024根槽占用为0。

System、Signal、Reference、Wait、Parker、jimage、native memory 与 PD gate 报告通过核对。
本次诊断路径无持有监视器，fatal abort 未调用；其96字节报告仅头部已初始化，不能记作
执行过释放。旧只接受退出70的本地检查器首先拒绝了新退出码；新增只读检查变体依据保留
入口的 kind0xB001→退出86分支，分别检查诊断路径和实际 fatal-abort 路径，未修改原始报告。

首次45057来自实际已物化的 `boom_diagnostic_stop`，不在归档查询 ABI 内，因此没有应用
查询包装函数的保存寄存器偏移。Context UID504796／PC320 仅作为捕获值保留，下一诊断
还需与真实 stop 参数、调用位置和原始 Code 核对。Main 初始化／调用／返回仍为000。

| 本地忽略的证据 | SHA256 |
| --- | --- |
| `.boom/class-multi-origin-v725-a/source-a/verification.json` | `9e5e54cb374c5f37408cbe67c10720d960f6484795e56f68895d41e90d26203e` |
| `.boom/class-archive-multi-origin-review-v725-a/source-tests-a.json` | `caef441a5c70db1403041b9be15f506c63fac719db4fb55c219d21642f1fe7af` |
| `.boom/class-multi-origin-v725-a/data-pairs-a/verification.json` | `83a5ab9c2d3a21a1394f0b15a9adb8fb080f267d20209523422bfc1b4f39607d` |
| `.boom/class-shared-archive-v718-a/image-h/verification.json` | `593451f5b196ea0d0a21abf88f2359fe76a8e13f4aa9d72480bd790e567be899` |
| `.boom/class-shared-archive-v718-a/PE-h/verification.json` | `6538b45f49fced84c9eda1f7af89ebff792c1da24af2a543ad1b9498577c07a9` |
| `.boom/class-shared-archive-v718-a/run-h/execution.json` | `cb25cbc27a1bba3524bf3a2f4c3c0de378e597d3bfcb813c5eb5f3c750ed7543` |
| `.boom/class-shared-archive-v718-a/run-h/strict-reports.json` | `f1de956a45abaa557a73b797d3950986fe5f1f30a8c9682f70797574e7535f29` |
| `.boom/class-shared-archive-observe-v721-a/capture-h/observation/first-target-kind.json` | `ce19a0749f145fe8b2cd5e7a0457233d0f539b934ee48b0b798ddfc0a4ccf59d` |

完整客户端窗口、世界创建和完整游戏启动均未完成。本403对象镜像没有图形对象；这里的
加载进展不构成 Vulkan 渲染或多核性能证据。启动器仍只暴露启动入口，所有准备与翻译属于
自动启动流程；正式开发命令和测试不进入玩家界面。
