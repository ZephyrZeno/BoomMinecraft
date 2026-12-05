# Private interface Lambda assembly and original Codec integration

后续[RecordCodecBuilder接线](RECORD_BUILDER_LAMBDA_INTEGRATION.md)已形成454对象实际镜像，
越过本文阶段的原CP1288停点。本文保留450对象父阶段的实现与验证范围。

原版 `Codec.fieldOf(String)` 的 CP179 已接入自研汇编后端，实际原版入口越过此前
row132565，推进到 `axw.d(RecordCodecBuilder$Instance)App` 的 CP1288／row132816。
450 对象候选镜像通过实际链接、50 个对象的完整 COFF→PE 核对和严格资源清理检查。
Main 仍为 110：已初始化、已调用、尚未返回。完整服务器／世界、客户端和游戏性能
尚未验收。

这里的原实现是接口 `com/mojang/serialization/Codec` 自己声明的私有实例方法
`lambda$fieldOf$10(String)String`，原 UID221538、访问标志0x1002、原 MethodHandle
kind9，使用 InterfaceMethodref。它的真实原 Code 和汇编已在先前方法族中选择；
本轮新增的是调用它的生成类和汇编适配，没有新增或改写原业务 Code。

独立规则要求原 lookup host 与声明接口的加载器、来源和 Class 摘要完全一致，
目标为有 Code 的私有、非静态、非 native、非 abstract 普通方法。原 CallerSensitive、
多态签名、模块／加载器约束、SAM、引导方法和实际原 Code／PC 继续核对。
按 [JVMS 5.4.6](https://docs.oracle.com/javase/specs/jvms/se21/html/jvms-5.html#jvms-5.4.6)，
私有声明本身就是选中的方法，因此汇编调用真实正常 Java 入口 `boom_m221538`，
不搜索接收者覆盖，不在 SAM 调用时请求声明接口初始化。
生成字节码仍保留真实 `invokeinterface185` 及其参数计数，符合
[JVMS invokeinterface](https://docs.oracle.com/javase/specs/jvms/se21/html/jvms-6.html#jvms-6.5.invokeinterface)
的私有接口与空接收者规则。

| 新增内容 | 实际身份与布局 |
| --- | --- |
| 普通生成类 | TypeID112105；旧普通类和200个隐藏类槽位／25个模板保持 |
| 三个方法 | UID537117 构造器、537118 工厂、537119 Supplier.get |
| 两个捕获字段 | Field195167／c0／Codec／offset0；Field195168／c1／String／offset8 |
| 管理堆布局 | payload16、reference_prefix2，两个引用按原声明和参数顺序保存 |
| 新容量 | type112106、method537120、field195169、runtimeRows106220 |
| 失败根 | 一个真实零初始化单元和别名，加入完整根消费者后才进入实际镜像 |

三个正式构建接口分别负责来源、汇编和元数据：

- `scripts/normal-lambda-private-interface-source.py` 重放原始调用契约，扫描整个原 host
  的私有接口引用族，并单独保留其他动态现场与未获资格的私有现场；当前 Codec 族为一个现场。
- `scripts/normal-lambda-private-interface-assembly.py` 读取实际生成 Class 的指令，
  逐条降低捕获加载、类型转换、私有接口调用、结果转换／丢弃和返回。
- `scripts/normal-lambda-private-interface-runtime-source.py` 通过局部回调复用原记录、
  命名空间、成员和十九角色元数据生产者；既有静态、公开实例及私有 REF7 规则保持原样。

原正常闭包模板提供布局、构造、工厂和 trace ABI。新的480字节 Frame 将16个操作数
单元放在352..479；调用 argv 位于64..191，首次错误快照位于192..223，trace、
返回值和转换 scratch 各有独立空间。真实指令 PC 随降低保留，类型转换不会覆盖
尚待传递的捕获或参数。所有接收 Context32 的辅助调用同时传播 kind 和64位 pending；
已有错误和 pending 阻止进入执行，trace 清理保留首个错误，清理自身首次失败则返回失败。
原运行时的显式静止点 GC 边界保持，未新增活动 Frame 自动／并发回收能力。

七组来源检查和19个拒例覆盖原 Code／host／访问改变、REF5 替换、接口标记、捕获顺序、
伪造 nest 属性、错误初始化／覆盖选择、实际 invokeinterface 计数、字段布局／ID／GC
前缀、生成器身份、重复工厂、完整字段尾部和原 nestmate 证明。完整生成 Code 与失败
根模块重放一致，成员目录按当前原表重建；两条 NMTH／MHCT 保留真实槽位，构造器
由独立构造器服务持有。原 JDK 工厂的 NESTMATE／STRONG 资格来自锁定 Class 指令，
没有通过名称或伪造 NestHost 属性取得权限。

105项原生夹具直接链接实际编译器对象和根对象，验证引用存取、私有入口参数顺序、
新对象分配、空接收者、深度限制，以及每个 Context 辅助调用失败和 trace 二次失败。
其中堆、类型、trace 和原 Java 被调方法均为明确的汇编测试替身，不能证明实际 Java
业务、真实 GC 或游戏完成。

另一19项开发 JDK 对照实际加载生成 Class 为原 Codec 的 hidden nestmate，分别用
原 FLOAT、INT、STRING Codec 与普通、中文、代理对和 null 名称验证结果、捕获身份、
每次新分配及空接收者异常，并和原私有方法／fieldOf 格式比较。此过程仅为开发对照，
没有接入交付运行时或作为 JVM 游戏回退。

完整接线更新十九个运行时角色、二十个成员／签名／常量池／归档角色、三个 StackWalker
角色和两个入口／诊断角色，加入两个闭包 Code／根对象并替换只读 CP ROM。
共46组实际／规范汇编配对、92次汇编；只读 ROM 经独立完整结构重放。
450对象图保留403个父对象、替换45个、加入两个，PE导出数量保持65,270。
47个改变对象与三个保留观察依赖在当前最终 PE 中重新物化，覆盖全部限定字节、
重定位、BSS、unwind 和命名目标闭包，无可写可执行节；未声称重新物化全部450个对象。

静态 UFST 仍为28,354条原绑定、29,428个普通根，原行与索引保持；两个新捕获字段属于
实例布局。完整根快照增至58段、Frame984，选中根目录为48段／50,123单元。
204次 ABI1 正常化和一次 ABI2 实际汇编输出更新完整签名包，未手改包头容量。
StackWalker增加三个真实隐藏帧，原版可见 StackTraceElement ROM 保持84,263条。
当前164个元数据来源对象各自仅在实际图中出现一次。

未调试原版入口自然退出86、无超时，保留真实 kind45057／row132816。
严格检查确认 cleanup_flags7、native_error0、无遗留监视器持有，Signal、Reference／
Wait／Parker、JIMAGE、文件／映射和原生内存生命周期通过。

独立拥有进程的只读硬件观察确认原 CP179 工厂实际返回 Type112105 的管理堆对象，
payload16、refs2；两个非空、不同的原参数与两个字段逐一相等，捕获类型为原 Codec
实现26634及原 String4680，Context kind0／pending0。仅修改该进程的硬件调试寄存器，
没有写 Java 数据、代码或 Context。该观察证明实际工厂构造，不证明游戏中的 Supplier
SAM 已调用或整个初始化器已完成。

本机权威回执位于忽略目录 `.boom/codec-private-interface-integration-v750-a`：

| 回执 | 范围 |
| --- | --- |
| `source-a/verification.json`、`source-tests-a/verification.json` | 原契约、实际生成字节码、成员及拒例 |
| `native-tests-a/verification.json`、`jdk-tests-a/verification.json` | 原生控制流及开发 JDK 对照，各自边界独立 |
| `runtime-machine-a`、`components-machine-a`、`stackwalk-machine-a`、`support-machine-a`、`code-machine-a` |46组实际汇编／COFF配对 |
| `image-a/verification.json`、`PE-a/verification.json` |450对象实际链接、50对象物化和完整命名闭包 |
| `run-a/execution.json`、`run-a/strict-reports.json` |实际原版入口和资源清理 |
| `capture-a/verification.json` |原 CP179 工厂完成的只读观察 |
| `next-frontier-a.json`、`context-final/handoff.json`、`final-audit-a.json` |新停点、当前有效来源和综合审计 |

早期 `.boom/codec-fieldof-capture-v749-a` 为成员回调资格尚未修正的部分候选，
不作为当前完整镜像权威。旧原方法族来源保持历史资格，其过期分派／诊断／UFST
对象由当前逐角色来源替代，不能将旧对象资格直接重标为新对象资格。

下一步补齐原 `axw.d` 的 CP1288 Function 及同一原方法的真实依赖，继续推进 Main
和隔离世界启动。原版客户端的汇编 Vulkan 接线、启动器完整自动启动闭环和游戏内
多核／GPU／内存优化继续保持未完成；本轮没有新增图形或游戏提速结论。没有执行账号
测试、读取其他启动器／世界或使用 Computer Use。
