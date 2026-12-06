# 原 axw 双 int 与 Function 捕获 Lambda

本轮把原版 `axw.a(int,int,Function)Codec` 的 CP326 工厂接入实际汇编镜像，并补入其原 Java 实现及实现内部的 Supplier 工厂。原版入口已越过旧诊断行2435；只读硬件观察确认工厂返回真实闭包，原始参数 `0`、`2147483647` 和原 Function 引用按字段宽度保存。下一停止点为原 `axw.a(float,float,Function)Codec` 的 CP357，尚未接线。

当前镜像496对象，Main初始化／调用／返回标记为110。完整原版启动、世界创建、客户端画面、启动器完整启动闭环和游戏内多核优化仍未完成。此次执行保留原服务器帮助入口，不计为完整服务器或客户端启动成功。

## 原始调用与捕获布局

原始 Class 是锁定的 Java 版1.21.1服务器输入 `axw.class`，SHA256为 `e91e82a6b1453a7278ebdfd01163eb5b802d69f8cb63d61d88a6a80d5e8f5819`。类名和方法名来自原混淆输入；下列编号只用于内部来源定位。

| 项目 | 原始来源与语义 |
| --- | --- |
| 实际遇到的工厂 | `axw.a` UID184299／PC6／CP326，`(IILjava/util/function/Function;)Ljava/util/function/Function;` |
| Function SAM | `apply(Object)Object`；将输入检查为Integer，再调用原 `axw.a(int,int,Function,Integer)DataResult` UID184361 |
| 实现内发现的工厂 | UID184361中的CP1110，捕获Function、Integer并返回Supplier |
| Supplier SAM | `get()Object`，调用原 `axw.a(Function,Integer)String` UID184362 |

两个原方法经自研字节码后端产生五个汇编过程。原选择闭包新增一个 `Function.apply` 接口调用约束和对应分派数据；没有新增原类状态、静态字段或native实现。

外层闭包的16字节载荷只有第一个QWORD属于GC引用前缀：Function位于offset0，两个int位于offset8和12，各占4字节。构造参数顺序仍为int、int、Function。Supplier捕获两个引用；两类合计六个生成方法、三个引用字段和两个int字段。

保留所有旧普通类、312个动态定义槽、39个动态模板及原始调用PC。只移除已落实的CP326诊断stub，所有其他旧诊断过程保持逐字节相同。CP1110是新增原方法中发现的待解析符号，父镜像没有它的诊断stub；本轮由真实工厂代码直接提供该符号。

## 普通引用包装代码的Context修复

新Supplier的首轮受控原生检查发现：旧普通引用分支在 `kind=0,pending=1` 的入口仍继续执行。该失败回执保留为失败；不能用只检查kind的入口代替完整Context检查。

正式新增 `scripts/normal-lambda-reference-context-assembly.py`，并由批量后端的普通引用分支调用。在已有普通静态访问域内，它独立重放原来源、访问边界及生成Class，复用已发布的完整Context32模板：入口同时检查kind和64位pending，清理过程中保留首个完整Context，失败返回0。

原合同仍是普通引用规则，没有伪装为整数合同。新模板投影只修改两处已记录的来源接缝，完整逆变换必须还原已发布模板。CallerSensitive或该访问域之外的既有合同保留原渲染分支及其原有验证范围。

与首次候选相比，仅Supplier初始化、构造器、工厂、SAM四个过程改变。外层int闭包过程、所有生成Class字节、来源记录、命名空间与失败根存储保持相同。此修复应用于新生成代码，不能据此宣称所有旧镜像中的引用Lambda已被重新生成或执行验证。

## 验证范围

| 验证 | 结果与限制 |
| --- | --- |
| 当前来源测试 | 六组／八个拒绝例；检查原始合同、独立Class语义、捕获布局、完整汇编重放与Context边界。当前二现场不声称覆盖共享CP批次。 |
| 受控汇编执行 | 259例，使用实际编译器对象与失败根bank；覆盖int低32位及高位垃圾、字段宽度／顺序、载荷canary、pending、空Context、深度和失败清理。Java目标、堆及Trace对等端为受控夹具，不是实际世界或GC测试。 |
| 开发JDK对照 | 两现场共75例，执行原静态实现与生成Class，包含Function返回值／null／抛异常、Integer输入和延迟错误Supplier。原host／owner Class资源摘要必须匹配来源。 |
| 既有JDK回归 | 六个旧现场48例通过；独立记录，不把它们算入新增75例。 |
| 元数据与签名 | 十九个角色的完整来源／模型按修复后规则重放，与已配对对象输入相同；保留原机器配对，不声称重复汇编。17个签名所有者、292个ABI1键和1个ABI2消费者，413次真实汇编规范化调用；新Lambda未新增签名键。 |
| 当前输入 | 1,108个不同输入摘要全部核对，无失效引用；原输入若带SHA1也保留核对。 |

开发JDK对照位于独立的 `boom.development` 包，使用原host执行private lookup，避免与带签名的原default-package Class冲突。原JAR签名和内容没有修改。JDK不进入交付游戏运行时。Rust源码未改动，既有287项库测试仅保留此前执行范围，本轮未重跑。

## 实际镜像与原版入口

| 项目 | 当前结果 |
| --- | --- |
| 链接对象 | 496：替换60、增加4、保留432 |
| 改变单元 | 64，包括63组实际／规范COFF配对与只读常量池ROM |
| 元数据所有者 | 214，均在实际图中恰好出现一次 |
| PE核对 | 全部64个改变对象及三个保留观察依赖，共67对象；完整字节、命名重定位、初始BSS及unwind核对。其余对象只保留已有资格及当前摘要，不声称全部496对象重新物化。 |
| 容量 | type112267／method537491／field195365／runtime rows106381 |
| 根快照 | 完整77段；选定根67段／50,396格；新增实际两格失败根；快照FRAME1288字节 |
| 原静态根／帧 | 29,428格原静态根、28,354行UFST；84,270条原／可见帧记录；生成StackWalker记录另加六条 |
| 运行时DLL | 保留原ASM DLL，154,624字节 |
| 原版入口 | 自然退出86，kind45057；System三阶段完成，Main110；清理标志7、native error0、持有monitor0 |

首次链接已经产生可验证镜像，但随后记录当前签名覆盖表时，驱动因缺少覆盖字段失败。本轮补全独立的293条完整签名与17份当前机器来源覆盖表，再完成来源交接；没有重复链接或将失败步骤记为成功。最终PE与严格入口验证使用该同一镜像。

只读工厂观察在成功返回前读取Context、原始参数及真实闭包载荷，确认两个int和Function引用均一致。观察仅修改自有进程的硬件调试寄存器，未写Java对象、Context或游戏代码。尚未证明外层SAM、内部Supplier及两个原目标在这次实际原版运行中都成功完成；受控汇编与JDK对照也不替代该事实。

当前首次因果停止为 `axw.a` UID184301／PC6／CP357／诊断行2436，随后经Main UID175260／PC130传播。下一工厂为 `(FFLjava/util/function/Function;)Ljava/util/function/Function;`，SAM接收Float并调用原 `axw.a(float,float,Function,Float)DataResult` UID184356。精确标量来源规则已资格核对，当前普通批量汇编域仍不支持此组合；没有为下一工厂分配身份、编译或声称执行成功。

## 无窗口执行与清理

本轮Python、汇编、链接、Java对照及原生观察使用隐藏进程，输出写入日志，没有使用Computer Use、账号文件或JVM回退。此图未链接图形组件，未执行世界测试。既有独立组件并不构成原版Vulkan画面或游戏内优化成功证据。

清理在构建空闲边界执行。依赖库存和独立审计保护了父镜像全部492对象、近期工作、原版输入、源码、存档及必要回执；只删除本项目19个确认无引用的旧生成文件。实际回收约0.05 GiB，清理后E盘可用130.02 GiB。清理后再次核对父镜像对象、EXE、DLL及本轮65组候选机器配对，摘要均一致。这里的候选配对包含未进入最终图的中间对象，不能与最终图63组配对混算。

## 本地证据

忽略目录 `.boom/axw-int-range-lambda-v773-a` 保存原始失败、修复、来源和运行回执。主要文件包括 `source-a/verification-b.json`、`source-tests-c/verification.json`、`native-tests-b/verification.json`、`jdk-tests-d/verification.json`、`retained-codec-jdk-c/verification.json`、`runtime-current-qualification.json`、`SignatureSource/qualified-a/handoff.json`、`image-a/verification.json`、`PE-a/verification.json`、`run-a/strict-reports.json`、`factory-observation-a/verification.json`、`next-source-stop-a.json` 和 `post-cleanup-actual492-and-candidate773.json`。

实际EXE为816,409,088字节，SHA256 `3833d12aee63a1f2f9a8e1e6b9ea968d4cfd545eac9fc153649dab9ce2d98806`。PE回执SHA256为 `2214ce6d124c8472379bb75bd34ccddbb9253f6a1c704927de9b6363ba51bcda`，严格运行回执为 `5b301fe70f81b56f5943b81e09cb32336403aecf642f6d7b9ead04c5a8997987`，下一来源停止回执为 `c652c9dc3de19de92c8f59c873346d13efc5e2056fa90dd783ce0cf08321c21a`。
