# 原 axw 双 float 与 Function 捕获 Lambda

本轮将原 `axw.a(float,float,Function)Codec` 的 CP357 工厂、原实现及内部Supplier工厂接入499对象汇编镜像。原版入口已越过旧诊断行2436；只读硬件观察确认工厂成功返回，两个float的原始位模式和Function引用正确保存。下一停止点是原 `axw.a(DateTimeFormatter)Codec` 的 CP416，尚未接线。

完整原版启动、世界创建、客户端画面、启动器完整启动闭环和游戏内多核／GPU／内存优化仍未完成。本次保留服务器帮助入口，Main初始化／调用／返回为110，不算完整游戏启动成功。

## 原始来源与布局

| 项目 | 来源与行为 |
| --- | --- |
| 外层工厂 | 原axw.a／UID184301／PC6／CP357，捕获两个float和一个Function |
| Function SAM | apply(Object)Object；输入检查为Float，调用原axw.a(float,float,Function,Float)DataResult／UID184356 |
| 内部工厂 | 原实现中的CP1090，捕获Function和Float并返回Supplier |
| Supplier SAM | get()Object，调用原axw.a(Function,Float)String／UID184357 |

原Class摘要仍为 `e91e82a6b1453a7278ebdfd01163eb5b802d69f8cb63d61d88a6a80d5e8f5819`。原两个方法经自研字节码后端产生四个汇编过程；现有Function.apply分派数据直接复用，没有新增原类状态、静态字段、native实现或分派／concat／handler数据。

外层16字节载荷：Function位于offset0，是唯一GC引用前缀格；两个float分别位于offset8、12，各占4字节。构造参数仍按float、float、Function顺序传递。Supplier捕获两个引用。合计新增两类、六个生成方法、三个引用字段和两个float字段。

只退休CP357的旧诊断stub；CP1090是新增原方法内发现的待解析符号，由真实工厂代码提供，父图没有需要退休的对应stub。所有其他旧诊断过程保持完整字节相同，原行号没有重排。

## 正式后端与反射元数据

新增 `scripts/normal-lambda-float-reference-assembly.py`，支持精确float捕获、引用SAM／实例化参数和引用结果；捕获可混合既有int及引用，不做数值转换、装箱或浮点运算。批量来源域增加F，保留原精确标量合同和生成Class。double及其他未验证SAM形状未获本分支准入。

包装代码把float视为原始32位数据：字段只写4字节，读出后清零QWORD值格的高32位。独立Class检查、原静态访问／loader／module来源、Object构造器、原Java正常入口和实际三方法PC映射均重放验证。入口同时检查kind和64位pending；清理保存首个完整Context32，失败返回0。

反射构造参数的kind表示标量类别，不能用字段宽度代替。原type索引确认F的defining_loader为bootstrap、marker为6；新CINV参数使用kind6、原float类型ID109942和空oop指针。int仍使用kind4，引用参数仍为kind8。UFMP字段元数据中的float kind7／width4是另一份ABI，保持其原约定。

## 验证结果

| 验证 | 范围 |
| --- | --- |
| 来源 | 六组／13拒绝例；重放原Class、合同、访问边界、完整汇编和根bank；拒绝重解释为int／double、错误原目标／Code、宽度／GC前缀／字段重叠、虚调用绑定和未准入SAM形状 |
| 当前受控汇编 | 295例；真实编译器对象与根bank，覆盖正负零、正负无穷、NaN载荷、非规格化数、边界有限值、不同字段值、高32位垃圾、载荷canary及完整异常清理 |
| 开发JDK | 507例；执行原目标与生成Class，含12种float捕获模式、14种SAM输入、Function值／null／抛异常和延迟错误Supplier，按raw bits检查float字段 |
| 旧整数／引用回归 | 完整汇编与body证明逐字节重放相同；259例原生、75例JDK通过；另有六旧现场48例JDK通过 |
| 元数据 | 十九个角色重放并实际／规范汇编配对；旧完整过程文本保持相同，部分registrar的容量EQU立即数按新容量重编译，不声称旧机器指令全部相同 |
| 签名 | 17个当前所有者、292条ABI1键和一条ABI2消费者；413次真实汇编规范化调用；此Lambda批次没有新增键 |
| 输入 | 1,087份不同输入摘要均核对，无失效引用；原输入的SHA1字段继续核对 |

受控执行的Java、堆、类型和Trace对等端是明确的夹具，不能替代真实堆／GC或原业务目标的游戏执行。JDK仅为开发对照，使用原host私有lookup，核对实际加载的原host／owner Class摘要；没有修改JAR或签名。Rust未改动，287项既有库测试仅保留此前执行范围，本轮未重跑。

本轮签名预检曾拒绝指向旧容量目录的引用。工具现从当前实际来源证明查找完整consumer模型、ABI2库存和真实规范化witness，并为新模型保存直接consumer引用；容量、完整包及实际所有者核对均保留。失败目录和回执保留为失败，没有用旧结果替代当前验证。

## 实际图与原版入口

| 项目 | 结果 |
| --- | --- |
| 链接对象 | 499；替换60、增加3、保留436 |
| 改变对象 | 63：62组实际／规范COFF配对及一份只读常量池ROM |
| 当前元数据所有者 | 217，均在实际图中恰好出现一次 |
| PE核对 | 全部63个改变对象和三个保留观察依赖，共66对象；完整字节、命名重定位、BSS和unwind；没有声称全部499对象重新物化 |
| 容量 | type112269／method537497／field195370／runtime rows106383 |
| 根快照 | 完整78段；选定68段／50,398格；新增失败bank两格；FRAME1304字节 |
| 保留根与帧 | 29,428格原静态根、28,354行UFST；84,272条原／可见帧，生成StackWalker另加六条 |
| 动态定义前缀 | 312个HCD槽、39模板保持；普通生成类累计142 |
| 原版运行 | 自然退出86、kind45057，System三阶段完成，Main110；清理标志7、native error0、持有monitor0 |

工厂观察读到了原始float位模式0x00000000、0x7f7fffff和原Function引用，确认载荷中的两份4字节数据及唯一oop前缀与参数一致。Context的kind和pending均为0。观察仅修改自有进程硬件调试寄存器，未写Java对象、Context或游戏代码。

外层SAM、内部Supplier及两个原目标在这次实际原版运行中全部完成，仍未证明。当前第一次因果停止是axw.a／UID184307／PC4／CP416／诊断行2438，随后经Main UID175260／PC130传播。下一工厂捕获DateTimeFormatter，apply(Object)Object检查String输入并调用原axw.a(DateTimeFormatter,String)DataResult／UID184346。现有来源及后端域已资格核对；没有分配下一身份、编译或声称执行成功。

## 清理与交付边界

辅助Python、汇编、链接、JDK及原生观察均隐藏运行并写日志。未使用Computer Use、账号文件、GraalVM或JVM交付回退。此图未链接图形组件，也未创建世界；既有独立Vulkan与窗口组件不是原版画面成功证据。

构建空闲时按依赖清理本项目16个无引用旧产物，实际回收0.23 GiB；清理结束E盘可用120.77 GiB。源码、原版输入、存档和必要回执保留；独立审计保护父图496对象及本轮整个目录，之后重核对实际499对象、EXE、DLL与62组改变配对，摘要相同。

主要本地证据位于 `.boom/axw-floating-range-lambdas-v774-a`，包括 `source-a/verification.json`、`source-tests-b/verification.json`、`native-tests-a/verification.json`、`jdk-tests-b/verification.json`、`SignatureSource/qualified-a/handoff.json`、`image-a/verification.json`、`PE-a/verification.json`、`run-a/strict-reports.json`、`factory-observation-a/verification.json`、`next-source-stop-a.json` 和 `post-cleanup-actual499.json`。

EXE为816,422,912字节，SHA256 `2230e4130039e51709a6ec831369158c1ac3f16a7b5e2261387f5ab2761ba629`。PE回执 `e11723565df8fdd29c21c5504472915f7f04c5d29726b5db7ae8f44a49b6de86`，严格运行回执 `91a297824b8ddb38b2c9eee483be5102cb4707bde8a1ba8e1a57bccd73765882`，下一来源停止回执 `7d3e0ca3094b9513523fef60db3ec56dd5b7d97ced25288b639440e245244b91`。
