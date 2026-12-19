# BoomMinecraft 自研汇编后端实现与验证记录

## 合并构造器调用的布尔方法（v1255）

自动翻译器现在可以从已选入的构造器收集同一个类上的无参布尔方法。它核对原始调用位置、方法签名、接收者表和未实现方法的诊断入口。原请求顺序保留在批次开头，共享依赖只翻译一次，重复调用位置和异常分派行全部保留。若扩展后超出批次上限，翻译器保留原先完整的请求。

本轮实跑程序新增了 Guava 缓存值比较方法。它调用了较早构建的静态方法，校验器分别核对两个目标文件的来源、异常展开记录和 64 位返回值。详见[启动记录](MBEAN_CONSTRUCTOR_LAUNCH.md)。

对同一组三次运行报告，原有逻辑选择 6 个方法，新逻辑选择 12 个。新增部分包括 4 个构造器直接调用的布尔方法和 2 个间接依赖。已核对构造器中的 7 处调用、5 个分派入口和完整接收者表。12 个方法共 186 字节原始字节码，生成 24 个方法入口及方法体，另有 7 个分派入口。合并后的代码和数据分别完成两次汇编与目标文件比对，27 个外部符号均有定义。该批次尚未链接进本轮实跑程序。

新增 21 项测试，覆盖跨目标文件的对象返回、共享依赖、重复调用、错误分派和批次上限。550 项专项测试和 3,998 项回归测试均通过，两个集合有重叠。

## 校验汇编方法返回的 64 位对象引用（v1254）

原生程序新增了两个 Guava 方法。`LocalCache$Strength$3.defaultEquivalence()` 调用 `Equivalence.identity()`，后者读取 `Equivalence$Identity.INSTANCE`。原有的虚方法分派表保留了四个接收者条目。

新增的校验工具 [original-reference-return-linked.py](../scripts/original-reference-return-linked.py) 从原始类文件核对方法签名、静态字段和已登记的对象根，再核对可执行文件中的调用目标、异常跳转以及跟踪函数调用前后的 64 位返回值。实例方法与静态方法的 Win64 栈帧分别为 280 和 264 字节。校验器最初漏算了实例方法的 8 字节对齐填充，修正后同时检查栈帧分配和恢复。

新增 15 项测试。专项测试通过 529 项，包含这些用例的回归测试通过 3,977 项。三次服务端实跑均抵达下一条缓存值比较分支，详见[启动记录](MBEAN_CONSTRUCTOR_LAUNCH.md)。

## 共享回调入口与原版方法调用（v1253）

本轮为 1.21.1 原生服务端接入 47 个已有 Java 方法和 42 个生成方法。前者包括 4 个游戏方法和 43 个依赖库方法，覆盖 361 个字节码位置。14 个回调工厂分别生成构造器、工厂方法和接口实现，涉及 13 个 `Function` 和 1 个 `Supplier`。

- 翻译器按调用方法和字节码位置绑定 `invokedynamic`。对于共用常量池项的调用，检查完整来源，逐个核对本次编译的调用点。校验覆盖 15 处调用，其中 `Either.mapLeft` 和 `Either.flatMap` 共用一个入口。
- 生成器核对静态回调和绑定接收者的参数类型、捕获字段和原始实现，拒绝与字符串拼接或已有诊断入口冲突的绑定。
- 在 Windows x64 可执行文件中复核 87 处原始调用、42 条生成方法调用、9 张分派表的 5,032 条记录、6 个构造器和两处枚举初始化。栈帧表由 99,924 行增至 100,013 行，另增加 14 个回调异常引用槽和 6 个普通静态根槽。上述数字描述已链接的内容，不能据此推断每条路径都已执行。

489 项专项测试和 3,962 项回归测试通过。四次隔离启动中有一次超时，详见[原生服务端启动记录](MBEAN_CONSTRUCTOR_LAUNCH.md)。

## 方向轴判断和多处接口调用（v1252）

服务端已链接 `Direction.Axis.isHorizontal()`。链接检查覆盖了两次枚举常量读取、引用比较、分支和布尔返回值，并确认四种接收类型都指向新方法。程序共链接 1,549 个目标文件，其中替换 3 个、新增 1 个。348 项专项测试和全套 3,942 项测试均通过。

三个类的初始化失败记录指向同一条接口调用。翻译器现在逐条核对最深层记录中的方法、字节码位置及解码结果。只有这些证据一致时才使用共同的调用位置，同时保留每个类的记录。分派表中六种类型会调用 `Applicative.ap()` 的默认实现，另一种有自己的实现。现有记录无法区分运行时的具体接收类型。

`Applicative.ap()` 先调用 `lift1`，再调用 `Function.apply`。自动选取依赖时，翻译器可以同时处理新建和复用的接口表。新表保留 7 行，复用表保留 4,996 行。第一步选出默认方法和六个缺失的 `lift1` 实现，随后补入 `IdF.Instance` 和 `OptionalBox.Instance` 的六个初始化相关方法。

本批 13 个方法共 138 字节、70 条字节码指令，均已生成汇编，两次汇编得到的目标文件逐一相同。新分派数据也通过了独立汇编比对。这批代码还缺 14 个外部符号，涉及两个接口调用、六个动态回调工厂、两个类及四个静态字段。六个工厂已匹配到原始引导方法和实现目标，仍需生成回调、接入类初始化并重新链接验证。

## Direction 的数组工厂与方向筛选（v1251）

`Direction.<clinit>` 在字节码偏移 303 和 348 创建不捕获外部变量的 `IntFunction`。本次将两个工厂类的六个生成方法和两个原版数组分配方法链接进 Windows x64 服务端程序。两个回调都从第一个参数槽读取 32 位数组长度，返回 64 位引用。链接检查覆盖了元素类型、分配调用、正常返回和异常清理路径。之前支持的数组取值回调仍从捕获字段读取数组。

构建共链接 1,548 个目标文件，其中替换 76 个、新增 3 个。逐项核对 79 个变更单元和 20 个保留单元，并检查比较器及数组工厂共用的接口分派记录。296 项专项测试通过，全套 3,926 项测试通过。

三次运行均通过偏移 303，随后在 `Direction.lambda$static$2` 偏移 4 调用 `Direction.Axis.isHorizontal()` 时停止。虚方法表的四行均指向同一个待接入方法。翻译器已为该方法的 10 条指令生成汇编，两次汇编的目标文件一致，七个外部符号均可解析。独立依赖检查只需新增这一个方法。下一步是替换诊断入口，核对两次静态字段读取并重新启动服务端。

## 可序列化比较器与数组工厂（v1250）

`Comparator.comparingInt` 的两个调用点共用一个生成类。它保存一个 `ToIntFunction` 引用，包含构造函数、工厂、`compare` 和私有的 `writeReplace`。[方法表生成器](../scripts/normal-lambda-method-tables.py)按声明核对这四个方法。构造函数占用方法编号，其余三个进入普通方法表和调用目标表。栈帧表新增四条记录，原有 99,911 条记录及其数据保持不变。

[分派表校验器](../scripts/original-static-lambda-history.py)会同时检查旧回调和比较器共享的八张继承方法表。已在最终程序中核对七张比较器接口表、两处工厂调用、四条生成方法调用和三个原版比较实现中的调用点。实际启动越过了工厂创建步骤。比较结果与序列化往返仍需单独验证。

[静态回调翻译器](../scripts/normal-lambda-static-cohort-source.py)现在能识别无捕获的 `(int) → T[]` 引用数组工厂，并保留已有的数组取值规则。校验会拒绝元素类型不符、装箱、错误的长度类型和捕获字段。专项测试 284 项、回归测试 3,914 项全部通过，两组有重叠。[原生启动记录](MBEAN_CONSTRUCTOR_LAUNCH.md)列出了实跑范围。

## 方向排序中的取值函数与比较器（v1249）

`Direction` 初始化时会先创建一个 `ToIntFunction`，再交给 `Comparator.comparingInt` 排序。两个取值函数及其对应的六个生成方法已链接到同一个 Windows x64 程序。[字段读取校验器](../scripts/original-int-getter-linked.py)对照原始字节码检查参数、字段类型和偏移，并检查静态方法入口中的类初始化、失败返回和正常读取。两个取值函数分别从对象偏移 48 和 56 读取整数。

[入口分析器](../scripts/original-entry-auto-batch.py)现在能识别 JDK 使用 `altMetafactory` 创建的可序列化比较器。[比较器校验器](../scripts/original-comparator-factory-source.py)保留外层上下文，再从最深的类初始化失败记录取得实际调用点。它核对两个 `applyAsInt` 和随后的 `Integer.compare`，同时检查共用同一常量池项的反序列化代码。

[类生成器](../scripts/serializable-comparator-source.py)根据工厂签名区分 `Function` 和 `ToIntFunction`，在捕获字段、构造函数、工厂、比较方法及序列化数据中保留对应类型。新增 12 项测试，3,888 项回归测试通过。实际执行范围见[原生服务端启动记录](MBEAN_CONSTRUCTOR_LAUNCH.md)。

## 校验多批回调共用的分派表（v1248）

原版 `ByIdMap.continuous` 有两个静态回调，都接收一个下标，使用创建时保存的数组和整数。两个回调类的构造函数、工厂、`apply` 和三个原版方法现已链接到同一份 Windows x64 程序。机器码检查核对了两个不同的调用目标、数组与整数的字段偏移，以及三个原版方法中各自的调用指令。

[分派表校验器](../scripts/original-static-lambda-history.py)按表合并各批次新增的记录，再从最终程序中逐条读取。它核对 `IntFunction` 表中之前的一个回调和本次的两个回调，同时检查 8 张继承方法表中 4 个生成类的 32 条记录。[回归测试](../tests/original_static_lambda_history.py)覆盖旧记录被改写、回调目标互换、表区间重叠和批次缺失等情况。

[入口分析器](../scripts/original-entry-lambda-batch.py)现在会区分同一接口下的虚方法引用和静态回调。在 `Direction` 中，偏移 247 和 267 复用了同一个虚方法引用。分析器保留它们原有的调用方式，只为偏移 290 和 335 的两个静态回调生成本批请求。实际命中的指令仍须通过完整校验。[测试](../tests/original_entry_lambda_batch.py)也核对了错误的方法句柄和复查时发生的变化。

新增 12 项测试，3,876 项回归测试通过。实际执行范围见[原生服务端启动记录](MBEAN_CONSTRUCTOR_LAUNCH.md)。

## 验证数组回调，支持额外的整数参数（v1247）

原版 `StringRepresentableCodec` 通过 `IntFunction.apply(int)` 按下标查找元素。已将构造函数、回调工厂、`apply` 和原版查找方法链接到 Windows x64 程序。`IntFunction` 接口表保留原有 197 行，新行指向生成的 `apply`。另外 8 张继承方法表保留上一轮回调的条目。

[机器码校验器](../scripts/linked-consumer-bridge.py)核对构造函数写入的数组引用、回调读取的字段位置、32 位下标和 64 位返回值。检查覆盖类初始化、原版静态方法调用、异常清理和返回路径。[测试](../tests/linked_array_int_function.py)会修改参数位置、字段宽度、引用标记和调用目标，确认校验器能拒绝这些错误。启动日志证明程序越过了工厂调用，尚未证明运行中执行过回调体。

[静态回调生成器](../scripts/normal-lambda-static-cohort-source.py)也支持同时捕获数组和一个 `int` 的形式。两个 `ByIdMap.continuous` 回调都使用这种布局。数组占 8 字节，随后是 4 字节整数，只有数组是垃圾回收需要跟踪的引用。传给静态方法的三个参数依次为数组、保存的整数和本次调用的下标。

新增 12 项测试，3,864 项回归测试通过。实跑范围和下一批待链接的方法见[启动记录](MBEAN_CONSTRUCTOR_LAUNCH.md)。

## 核对返回整数的回调，识别接收整数的数组回调（v1246）

将 `ToIntFunction.applyAsInt(Object)`、两个生成方法及原版静态实现链接到 Windows x64 程序。运行时为新增的回调类登记了一个异常引用槽。接口分派表保留原有 214 行，新增的第 215 行指向生成的 `applyAsInt` 方法。

[机器码校验器](../scripts/linked-consumer-bridge.py)检查参数类型转换、类初始化、静态调用、32 位整数返回和异常清理。它会拒绝错误的跳转目标、返回槽或异常分支。[回归测试](../tests/linked_consumer_bridge.py)覆盖了静态实现接收 `Object` 或具体引用类型的情况。上述检查针对程序文件，尚无运行记录证明游戏调用过 `applyAsInt`。

下一处回调是 `IntFunction<T>`。[静态回调生成器](../scripts/normal-lambda-static-cohort-source.py)已能识别捕获单个 `T[]`、接收 `int` 并返回 `T` 的静态实现，校验捕获字段及参数顺序。已生成回调类并单独汇编原版实现，回调的汇编适配和运行时接入仍待完成。

新增 11 项测试，3,852 项回归测试通过。[启动记录](MBEAN_CONSTRUCTOR_LAUNCH.md)列出了三次运行的结果。

## 接入注册表键集合，支持返回整数的静态回调（v1245）

将 `MappedRegistry.keySet()` 的 5 条指令编译并链接到原生服务端。新调用入口复用 `Map.keySet()` 的 1,812 条接收者记录。[引用传递校验器](../scripts/original-reference-field-dispatch.py)对照原始字节码检查字段读取、空引用分支、接口调用、静态包装和异常出口。已核对两个接收者的字段偏移及 `Collections.unmodifiableSet()` 的参数与返回值。

[静态回调生成器](../scripts/normal-lambda-static-cohort-source.py)新增无捕获的 `ToIntFunction` 支持，允许静态实现接收实例化参数类型或 `Object`。即使实现接收 `Object`，仍按原始方法类型生成必要的强制转换。汇编后端按 32 位整数写回结果，并核对生成类的 `ireturn` 和原始指令位置。

新增 23 项测试，3,841 项回归测试通过。[启动记录](MBEAN_CONSTRUCTOR_LAUNCH.md)区分了本次运行的程序和待链接的回调。

## 核对生命周期合并方法的字段读取与类型检查（v1244）

将 `Lifecycle.add()` 的 32 条原始字节码指令编译并链接到原生服务端。[字段与类型校验器](../scripts/original-typed-reads-linked.py)逐项核对了 4 处静态引用读取、2 处 `Lifecycle$Deprecated.since` 整数字段读取、3 处 `instanceof` 和 2 处 `checkcast`。同时检查了操作数栈位置、字段宽度、类型表及发生异常时保存的原始方法和指令位置。

[分派校验器](../scripts/original-initializer-dispatch.py)在没有类初始化失败记录时，使用进程记录的原始方法和指令位置核对接口调用。若存在多条同深度的最内层失败记录，仍保留歧义。两个可能的接收者都指向同一待接入方法，现有记录无法区分实际接收者。

新增 18 项测试，3,818 项回归测试通过。[服务端实测](MBEAN_CONSTRUCTOR_LAUNCH.md)记录了新停点。

## 接入整数映射写入与扩容分派（v1243）

接入 `Reference2IntOpenHashMap` 的 `put`、`find`、`insert`、`realSize` 和 `rehash`。从原始字节码重建 10 处调用，按指令位置逐项核对链接结果。五个方法在调用目录中都有可执行入口，原先指向 `put` 的诊断入口已移除。

[分派校验器](../scripts/original-dispatch-adapters-linked.py)逐处检查调用地址，再按共享入口核对接收者表、类型约束和汇编运行时入口。本次同时核对了注册表对 `put` 的接口调用和 `insert` 对 `rehash` 的虚方法调用。两张分派表分别包含 20 条和 1 条接收者记录。尚未观察到实际扩容。

[字段校验器](../scripts/original-instance-field-calls.py)支持按调用方的类加载器解析其他原始类中直接声明的实例字段，核对声明类来源、字段槽、偏移和宽度。新增 16 项测试，3,800 项回归测试通过。[服务端实测](MBEAN_CONSTRUCTOR_LAUNCH.md)记录了新停点。

## 核对类初始化失败处的接口调用（v1242）

[启动记录解析器](../scripts/original-entry-next-batch.py)现在明确记录停点是否早于 `main`。[分派校验器](../scripts/original-initializer-dispatch.py)可以直接读取内存中的整数类编号和 JSON 中的字符串编号。遇到缺失或重复的编号时，它会拒绝使用该记录。

校验器从最深一层的类初始化失败记录定位原始调用，再核对可执行文件里的调用目标、接收者约束、完整分派表和待实现方法的诊断入口。即使只有一个接收者能匹配，也不据此判定方法体执行过。

本次接入 `ObjectArrayList.size()`，核对了用于读取 `size` 的字段偏移和返回指令。原生程序共链接 1,526 个目标文件，其中替换 3 个，新增 1 个。重新检查了 116,229 处栈保护和 `MappedRegistry.register()` 中的 19 处调用。新增 9 项测试，3,784 项回归测试通过。[服务端实测](MBEAN_CONSTRUCTOR_LAUNCH.md)记录了下一个停点。

## 接入注册表实例回调和接口默认方法（v1241）

[回调校验器](../scripts/original-static-lambda-consumers.py)现在检查捕获的接收者、私有实例方法、签名、常量池类型和生成类的编号。对于注册表的 `Function`，[链接校验器](../scripts/normal-lambda-interface-linked.py)分别核对 `apply` 指向生成的方法、`andThen` 指向未被覆盖的 JDK 默认方法。两者都要求原始声明与链接后的接收者匹配。

将 11 个原版方法和 3 个生成方法接入原生程序，替换 77 个目标文件，新增 5 个，共 1,525 个。为新增类绑定 3 个静态引用和 1 个初始化失败引用，核对静态字段目录和 74,021 个静态根的位置。另为生成的回调类登记 1 个失败引用。

检查了 116,228 处栈保护、4,701 个接口分派入口和 `register` 内的 19 处调用。新增的 8 项测试覆盖接收者、常量池、接口默认方法来源及错误分派等情况。3,775 项回归测试通过。[服务端实测](MBEAN_CONSTRUCTOR_LAUNCH.md)记录了进入注册方法后的新停点。

## 为注册表的实例回调自动选择依赖（v1240）

[依赖选择器](../scripts/original-bound-lambda-batch.py)现在从常量池读取原始方法句柄，分别验证 `REF_invokeVirtual` 和 `REF_invokeSpecial`。对于前者，只有捕获接收者、由同一查找类声明的私有实例方法才能沿这条路径加入编译队列。调用者字节码、声明类、方法签名和访问权限都要匹配。不支持的调用会保留诊断信息。

用 v1239 的三次启动记录复查 `MappedRegistry.register()`，自动选择器从 4 个方法扩展到 10 个，再补齐 1 个虚调用目标。自研后端为这 11 个方法生成汇编，覆盖 217 个字节码指令位置。11 个分派入口复用 9 张表并新增 2 张表，另有 5 个字符串拼接入口和 1 个回调工厂。两次独立汇编的目标文件逐字节一致。

3,767 项回归测试通过，其中 3 项新增测试覆盖实例回调、错误接收者与访问权限、常量池类型不匹配。[隔离执行记录](MBEAN_CONSTRUCTOR_LAUNCH.md)列出了已运行的代码和仍需验证的部分。

## 接入注册表 Consumer，处理接口重复继承（v1239）

`MappedRegistry` 使用的 4 个 Java 方法和 3 个生成方法已接入原生程序。链接时替换 76 个目标文件，新增 4 个，共 1,520 个。程序有 116,214 处栈保护，新增一个类初始化失败时保留异常的根。构造函数偏移 26 的调用已指向新工厂。核对了 `accept()` 到原版方法的调用地址，以及设置默认返回值时使用的 16 个接收者。

[接口链接检查](../scripts/normal-lambda-interface-linked.py)按批次核对新程序中的接收者类型和目标方法。旧的 `apply()` 表保留 238 行，新的 `accept()` 表增加到 366 行。所有 4,701 个接口分派入口均通过检查。

在分析下一批方法时，`ObjectList.size()` 从两条路径继承了同一签名。[调用分析](../scripts/original-invocation-batch.py)现在会剔除被子接口覆盖的声明，选中 `List.size()`，保留原接收者限制和分派表。若多个互不覆盖的声明仍有歧义，则停止推断。3,764 项独立回归测试通过，含 17 项新增测试。详见[启动记录](MBEAN_CONSTRUCTOR_LAUNCH.md)。

## 从类初始化失败记录定位 Lambda 工厂（v1238）

[自动选取方法](../scripts/original-entry-auto-batch.py)时保留服务端入口报告的外层指令，再从类初始化失败记录中找出调用最深的唯一位置。[工厂解析](../scripts/original-entry-lambda-batch.py)会核对原始类字节、实际调用者、常量池索引和进程诊断。记录缺失、位置有歧义或复查结果不一致时停止生成。

用 v1237 的三份启动记录复查后，自研后端翻译了 4 个 Java 方法，生成了 3 个配套方法。候选代码替换了 4 个诊断入口，重复汇编得到的目标文件逐字节相同。3,747 项独立回归测试通过，含 6 项新增测试。[隔离调用结果](MBEAN_CONSTRUCTOR_LAUNCH.md)尚待在完整服务端进程中复验。

## 将共享方法引用接入汇编运行时（v1237）

[常量池检查](../scripts/normal-lambda-package-constants.py)核对生成类的字节、类加载器和类型编号，防止把方法所属的类误当成创建函数的类。[垃圾回收根登记](../scripts/normal-lambda-root-registration.py)核对两个独立汇编的目标文件，确保类初始化失败时保存的异常引用在根表和栈快照中只登记一次。选中的根表增加一个引用，现有 211 段、57,412 个单元。

新程序链接了 1,516 个目标文件，其中 76 个替换旧文件，5 个是新增文件。逐一核对了这 81 个文件和保留的资源读取组件。两个原版调用点现在指向同一个工厂。接口分派表新增的第 238 个接收者指向生成的 `apply()`，其余接口入口也通过检查。程序中有 116,207 处栈保护。

3,741 项独立回归测试通过，含 17 项新增测试。[三次隔离启动](MBEAN_CONSTRUCTOR_LAUNCH.md)都进入原版服务端 `main`，并在创建另一个函数时停止。

## 生成共享方法引用并验证虚调用（v1236）

[共享方法引用生成器](../scripts/normal-lambda-package-runtime.py)为 `ObjectArrayList::combine` 生成了一个实现 `BinaryOperator` 的类。普通方法和类初始化器共用同一个工厂。生成器核对原始类、两处调用指令、包访问权限和已选中的方法，再从类层次和对象布局重建虚方法表。调用 `combine()` 时保留了接收者类型检查。

[调用检查器](../scripts/original-dispatch-callers-linked.py)现在能处理类方法引用解析到接口默认方法的情况。它先检查类和父类的声明，再查找最具体的接口默认实现。原版 `combine()` 中对 `addAll()` 的虚调用解析到了 `ObjectList` 的默认方法，接收者仍受原符号类约束。两张新增分派表各保留了 19 行，复用的 `size()` 表保留了全部 283 行。

工厂、异常引用存储、虚调用入口、两个 Java 方法及其调用入口、分派数据共生成 5 个目标文件。每个文件都经两次汇编，完整 COFF 内容一致。候选诊断表单独通过了相同检查。19 份运行时汇编和 5 份成员相关汇编已更新，原有过程保持不变。新类有构造函数、工厂方法和 `apply()` 三个方法，后两者进入普通方法目录。

3,724 项独立回归测试通过，其中新增 19 项。另有 18 项[隔离原生测试](MBEAN_CONSTRUCTOR_LAUNCH.md)。这些结果只覆盖候选代码。还需登记垃圾回收根、更新相关运行时表、链接并复跑服务端。

## 接入条目复制方法并识别共享的方法引用（v1235）

Windows x64 原生服务端新增 63 个 Java 方法，其中 46 个是普通方法，17 个是构造函数。[接口检查](../scripts/original-interface-installation.py)把原先的接收者表与新程序的方法入口逐行对照，确认 16 个接口实现和 17 个构造函数替换了原诊断入口。其他 37 个查询诊断入口仍然保留。复核了 84 处方法调用和 8 处分派调用。[调用分析器](../scripts/original-method-call-plan.py)重新核对继承的 final 方法和目标文件导入，覆盖三处 `getKey()` 调用。

本次程序链接 1,511 个目标文件。复核了 7 个变更文件和 51 个保留文件。选入的 95,855 个方法中，70,122 个来自 JDK，15,410 个来自依赖库，10,323 个来自原版服务端。本次新增 54 项测试，回归清单剔除 5 个重复加载的模块后，3,705 项独立测试全部通过。

[自动选择流程](../scripts/original-entry-auto-batch.py)能从类初始化失败记录中找到同一常量池条目对应的[包内实例方法引用](../scripts/original-entry-package-lambda.py)。这次生成的候选类通过 `invokevirtual` 调用 `combine()`，保留了按接收者类型选择实现的语义。[虚方法解析](../scripts/original-virtual-receiver-batch.py)在类和父类均无声明时查找最具体的接口默认实现，并检查子接口重新声明为抽象方法、多个默认实现冲突等情况。详见[启动记录](MBEAN_CONSTRUCTOR_LAUNCH.md)。

## 接入链式条目的读取方法和类初始化（v1234）

上轮生成的 37 个方法已经链接进 Windows x64 原生服务端。其中 35 个进入普通方法目录，1 个进入构造函数目录，1 个由类初始化过程调用。两个接口调用共用一张新表，另一处虚调用复用了原来的表。共替换了 23 个方法诊断入口和 1 个类初始化诊断入口。

新增的[链接检查](../scripts/original-initialized-methods-linked.py)把隐式类初始化与可直接调用的方法分开核对。它检查了 `MapMaker.Dummy` 对父类初始化的调用、失败时绕过方法体的分支，以及成功时执行 `<clinit>` 的路径。两个静态引用和一个初始化失败引用都已登记。复核了 22 处方法调用和 108 处分派调用，实际执行位置见[启动记录](MBEAN_CONSTRUCTOR_LAUNCH.md)。

新程序链接 1,509 个目标文件，复核了 7 个变更文件和 49 个保留文件。选入编译的 95,792 个方法中，70,122 个来自 JDK，15,347 个来自依赖库，10,323 个来自原版服务端。新增 33 项测试，整套 3,713 项通过。

[依赖分析器](../scripts/original-entry-call-batch.py)现在能沿着不可再继承的接收者类的父类链查找方法，按每一级的定义加载器解析类，并在遇到首个同签名声明时停止。实际的 `WeakValueReferenceImpl.copyFor()` 通过 `WeakReference` 继承了 `Reference.get()`。新生成的汇编调用已选入的 `boom_m50137`，目标文件也导入了该符号。用新规则重新分析本轮接入的 37 个方法，调用与分派结果保持一致。

## 核对映射条目的读取逻辑，批量翻译接口实现（v1233）

原生程序接入了 `AbstractStrongKeyEntry` 的 `getKey()`、`getHash()` 和 `getNext()`。[链接检查](../scripts/original-interface-leaves-linked.py)核对了两个字段读取操作、一个返回空引用的实现和 21 处调用。7 种接收者中有 4 种沿用默认的 `getNext()`，另 3 种保留自己的实现。检查同时确认了字段地址辅助函数来自 `boom-runtime.dll`。

本次链接 1,507 个目标文件，复核了 4 个变更文件和 50 个保留文件。选入编译的 95,755 个方法中，70,121 个来自 JDK，15,311 个来自依赖库，10,323 个来自原版服务端。实际执行位置见[启动记录](MBEAN_CONSTRUCTOR_LAUNCH.md)。

[接口实现选择器](../scripts/original-interface-implementations.py)从 6 处调用找出 21 个候选实现，沿调用关系扩展到 34 个方法，再加入 `MapMaker.Dummy` 的 3 个初始化依赖。37 个方法均已生成 x64 汇编，两次汇编产生的 COFF 目标文件逐一一致。接入前还需补齐 3 个调用入口、1 个类状态和 2 个静态字段，并替换 23 个诊断入口。这批代码尚未链接或执行。新增 45 项测试，整套 3,680 项通过。

## 接入映射条目的创建与写入方法（v1232）

上轮准备的 14 个 Guava 方法已进入 Windows x64 原生程序。新增的 [链接检查](../scripts/original-mixed-methods-linked.py)核对了 9 个普通或静态方法入口、5 个构造入口和 15 处调用。对于没有下游调用的 5 个方法，检查器逐一比对原始字节码位置、汇编标签和机器码中的位置记录。新增的 `WeakValueReference.clear()` 分派表保留两个接收者。

新程序链接 1,506 个目标文件，检查了 7 个变化文件和 46 个保留文件。选入编译的 95,752 个方法中，70,121 个来自 JDK，15,308 个来自依赖库，10,323 个来自原版服务端。这是编译范围，实际执行进度见[启动记录](MBEAN_CONSTRUCTOR_LAUNCH.md)。

[同一调用方的批量选择](../scripts/original-interface-leaves.py)从 `Segment.getEntry` 的 `getHash()` 调用继续检查偏移 31 和 69 处的 `getKey()` 与 `getNext()`。7 种接收者共享前两个实现，其中 4 种共享第三个实现，另外 3 种各自重写了 `getNext()`。三个共享方法已经生成汇编，尚未接入可执行文件。新增 33 项测试，整套 3,635 项通过。

## 链接原子数组访问入口，合并同一接收者的后续调用（v1231）

8 个汇编入口已替换原有诊断。[链接检查](../scripts/original-entry-array-linked.py)核对了 9 处原始调用、句柄与堆检查、目标类初始化和方法体地址。`lazySet` 和 `setRelease` 的两个调用位置都进入同一个写入入口。新程序链接 1,504 个目标文件，检查了 2 个变化文件和 49 个保留文件。已选方法数保持 95,738 个。

[三次启动](MBEAN_CONSTRUCTOR_LAUNCH.md)均进入 Guava 的 `Segment.put`，在偏移 250 处请求 `newEntry`。翻译器从这一处诊断找到 7 个方法。[批量选择器](../scripts/original-interface-companions.py)检查后续偏移 261 处的虚调用，再核对 `Segment.setValue` 中偏移 13 处的接口调用。两个接口表都包含同一接收者类型，因此可以一起准备它的写入方法。此路径只用于选取候选方法，运行时保留全部接收者及分派规则。

扩展后的 14 个方法包含 5 个构造方法，覆盖 102 个字节码位置。单独编译和扩展编译中重叠的 7 个方法产生相同汇编。后端已完成两次独立组装，接入时还需处理 `WeakValueReference.clear` 的新分派入口和构造方法目录。新增 31 项测试，整套 3,602 项通过。

## 核对并发映射写入的调用路径，生成原子数组访问入口（v1230）

本轮接入 Guava 的 `MapMakerInternalMap.putIfAbsent` 及 `Segment` 的 `put`、`preWriteCleanup`、`expand`、`setValue`。[链接检查](../scripts/original-method-batch-linked.py)将原始字节码、方法目录、异常处理表和实际调用地址逐一对应。新程序链接 1,503 个目标文件，核对了 6 个发生变化的目标文件和 42 个保留文件。

- 5 个新增方法共覆盖 307 个字节码位置和 45 处调用。`Segment.put` 的 5 条异常处理记录按原顺序核对。
- 6 张新分派表包含 40 行。连同原有调用方，检查共覆盖 137 处调用、20 张表和 1,977 行。12 个未实现的接口目标保留诊断入口。
- 已选入 95,738 个方法，包括 JDK 的 70,121 个、依赖库的 15,294 个和原版服务端的 10,323 个。原版服务端有 55,392 个含字节码的方法，已选入部分占方法数的 18.64%，占字节码大小的 22.88%。这些比例只描述服务端代码选择范围。

[三次隔离启动](MBEAN_CONSTRUCTOR_LAUNCH.md)都停在 `AtomicReferenceArray.get` 中的 `VarHandle.getVolatile`。[自动选择器](../scripts/original-entry-auto-batch.py)现在会核对原版类初始化方法、数组字段、访问模式和已选入的 `VarHandleReferences$Array` 方法。[数组访问适配](../scripts/original-entry-array-access.py)为 9 个调用位置生成 8 个汇编入口，其中 `lazySet` 和 `setRelease` 共用同一入口。生成的代码检查句柄、堆归属和对象布局，将原参数传给对应的 Java 方法汇编实现。

新增 39 项回归测试，整套 3,571 项通过。候选代码两次独立汇编的目标文件一致。[原生组件测试](../tests/original_array_access_native.py)使用同一目标文件和受控的堆及 Java 方法替身，96 个用例通过。仍需将这批入口链接进服务端，验证真实数组访问、异常传播和并发行为。

## 自动识别类初始化期间的 Record 调用（v1229）

[启动批次选择器](../scripts/original-entry-auto-batch.py)现在能区分引用类型 Record 的 `ObjectMethods.bootstrap` 和 Lambda 工厂。当外层启动报告指向 `Bootstrap` 时，[Record 分析器](../scripts/original-entry-record-batch.py)从最深的类初始化失败记录取得真正的调用位置，核对原始字节码、常量池、字段布局和已选入的 JDK 方法。多个执行报告必须一致，且每个报告都要来自独立执行。

本轮为 `ResourceKey.InternKey` 接入三处调用。原版方法、异常处理和栈帧保持不变，只有对应的三个诊断入口被替换。汇编后端依次读取两个引用字段，通过原始 `Objects.hashCode` 取得各字段的哈希值，并按 32 位整数规则计算 `31 × 第一个哈希值 + 第二个哈希值`。

| 原始方法 | 字节码偏移 | 常量池索引 | 验证范围 |
| --- | ---: | ---: | --- |
| `hashCode` | 1 | 49 | [三次启动](MBEAN_CONSTRUCTOR_LAUNCH.md)均越过旧停点 |
| `equals` | 2 | 54 | 已链接，组件测试通过 |
| `toString` | 1 | 44 | 已链接，组件测试通过 |

新程序链接 1,500 个目标文件，检查了三个原版调用方到相应汇编入口和 JDK 引用操作的实际调用地址。已选方法仍为 95,733 个，其中原版服务端 10,323 个。三个方法原先已选入，本次补齐的是动态调用。

[启动分派测试](../tests/original_entry_record_batch.py)新增 22 项，整套回归测试共 3,532 项通过。[原生组件测试](../tests/normal_record_native.py)使用同一个目标文件和受控的 Java 调用及堆服务替身，107 个用例通过。

## 接入 Guava 映射查询并验证更多 Lambda 工厂（v1228）

服务端本轮新增 51 个 Guava 方法，包括 `MapMakerInternalMap.get(Object)`、一个构造方法和一个类初始化方法。[分派分析](../scripts/original-lazy-dispatch-batch.py)按接收者类型核对原始类和方法字节码，保留 67 个尚未实现的分派目标。程序一旦调用这些目标就会报告诊断并停止。原有两个诊断入口已由实际实现替换。

原生程序共链接 1,499 个目标文件，替换 5 个，新增 3 个。检查覆盖 110 个调用点，以及 39 张分派表中的 120,969 行。三次[隔离启动](MBEAN_CONSTRUCTOR_LAUNCH.md)都停在 `ResourceKey.InternKey.hashCode()`。

### 单独验证的候选代码

[工厂分析](../scripts/original-entry-target-factories.py)把候选范围从 867 个方法、8 个 Lambda 工厂扩大到 1,018 个方法、15 个工厂。[来源检查](../scripts/normal-lambda-entry-target-source.py)分别记录共享常量池项的各条指令。[汇编生成器](../scripts/normal-lambda-entry-target-runtime.py)支持仅捕获接收者的公开访问方法、同类私有方法，以及同时捕获整数和对象引用的签名。

配对汇编验证覆盖 867 个复用方法和 151 个新增方法。候选代码仍有 657 个导入符号需要解析，整批尚未接入服务端。[原生测试](../tests/normal_lambda_entry_target_native.py)用测试函数记录传参和返回值，47 个新增用例和 20 个已有用例均通过。另有 3,510 项回归测试通过。

## 展开绑定私有方法的 Lambda 依赖（v1227）

[依赖分析器](../scripts/original-bound-lambda-batch.py)从 `MapMakerInternalMap.get(Object)` 的 49 个初始请求继续展开，候选方法从 634 个增至 867 个。它按原始类、调用指令、方法签名和字节码摘要核对目标。直接调用和分派表同时引用一个方法时，重新选择该方法，并保留原有分派。所有待生成的工厂仍保存在原始请求中。

[来源检查](../scripts/normal-lambda-bound-private-source.py)保留 `REF_invokeSpecial` 句柄。只有确认目标是调用类自身不可覆写的私有方法后，[汇编生成器](../scripts/normal-lambda-bound-private-runtime.py)才按普通 Java 方法入口传参。识别函数式接口时，逐项核对原始 `Object` 中可覆写的公开实例方法签名，避免把 `equals(Object)` 当作第二个抽象方法。

| 原始调用 | 捕获参数的处理 |
| --- | --- |
| `LocalCache$LoadingValueReference.loadFuture` | 保留绑定的接收者，核对接口中重复声明的 `equals(Object)` |
| `LocalCache$Segment.loadAsync` | 4 个引用占据对象数据区的前 32 字节，整型放在偏移 32，调用时恢复原参数顺序 |
| `JdkFutureAdapters$ListenableFutureAdapter.addListener` | 校验私有目标、接收者和异常传递 |

867 个候选方法均已生成汇编，涵盖 9,361 个字节码指令位置。逐个比对独立汇编的 COFF 结果，另核对 3 个绑定私有实例的工厂和 5 个静态工厂的代码与异常存储。修正成员校验使用的布局后，重新展开所得方法、工厂和汇编内容一致。

[原生测试](../tests/normal_lambda_bound_native.py)使用真实汇编运行时执行生成的工厂、构造方法和接口方法，目标方法由测试代码记录入参。20 项测试验证整数位模式、空引用和异常传递。[规则测试](../tests/normal_lambda_bound_private.py)覆盖字段布局、成员校验、重选和错误来源拒绝。3,496 项回归测试通过。

对照 v1226 的实际程序，候选方法单独缺少 549 个外部符号。加入 8 个工厂后可解析其中 8 个，同时新增 24 个方法跟踪符号。合并后还缺 565 个符号，包括 384 个调用入口、92 个静态字段、65 个类状态和 24 个方法跟踪符号。候选代码尚未链接进服务端。

## 用汇编查询当前平台线程的监视器归属（v1226）

Guava 的 `LocalCache$Segment.waitForLoadingValue` 在字节码偏移 18 调用 `Thread.holdsLock(Object)`。[生成器](../scripts/thread-holds-lock-source.py)分别核对调用类的常量池索引 102 和旧诊断记录里的索引 29。只有在原始 JDK 21 声明、调用指令、方法签名和跟踪记录一致后，才替换对应的诊断入口。

汇编实现先验证堆对象，再用运行时的监视器表锁保护链表遍历。只有节点的所有者与当前 Windows 线程一致且重入深度大于零时，才返回真。查询不获取被检查的 Java 对象锁。空引用沿用运行时的空指针异常路径，已有异常保持原样。目前仅覆盖平台线程。

[原生测试](../tests/thread_holds_lock_native.py)在实际堆和监视器上验证了 19 种情形，涵盖多次重入、其他线程等待、所有权转移和节点复用。[来源测试](../tests/thread_holds_lock_source.py)检查误绑定、重复安装和诊断还原。两个变更的目标文件通过独立汇编比对。最终程序链接了 1,496 个目标文件，并核对了查询入口、堆检查与线程 ID 的实际调用地址。3,483 项回归测试通过。

从 `MapMakerInternalMap.get(Object)` 的 49 个初始方法请求出发，分析器首次在 472 个候选方法处遇到缺失的持锁查询。接入后，候选方法数扩至 634，仍有 62 个待展开目标。另有两处 `LambdaMetafactory.metafactory` 使用指向宿主私有实例方法的句柄（`REF_invokeSpecial`）。

| 原始调用 | 字节码偏移 | 需要保留的捕获值 |
| --- | ---: | --- |
| `LoadingValueReference.loadFuture` → `Function.apply` | 72 | 当前实例 |
| `Segment.loadAsync` → `Runnable.run` | 17 | 当前实例、键、整数哈希值、加载引用和异步结果 |

这两处调用仅核对到原始类文件，尚未生成或执行相应的实现。[原生服务端启动记录](MBEAN_CONSTRUCTOR_LAUNCH.md)列出了三次实际退出的位置。

## 从新接口调用自动收集实现和构造方法（v1225）

类初始化失败时，进程报告的最外层位置可能是一次静态字段读取。以往[入口分析器](../scripts/original-entry-auto-batch.py)要先在这个位置找到虚调用或接口调用，才能继续分组。这会让 `createSegment(int)` 单独进入待编译列表，遗漏它调用的 `newSegment()` 的六个实现。

现在，当初始请求只有一个方法、方法内只有一次接口调用且需要新分派表时，分析器会从这个方法的原始字节码核对接口成员、调用位置和完整接收者表。随后收集可编译的实现及其直接依赖，保留已有实现、原生声明、继承关系和错误行。运行时仍按对象类型分派。

[依赖分析器](../scripts/original-direct-virtual-batch.py)单独报告超出批次上限的情况。遇到这种情况，入口分析器保留原始请求及全部接收者。方法签名、表内容或编译请求不一致时仍会报错。

用上轮三份原生进程报告重跑自动入口，初始请求从一个方法扩展到 22 个。类初始化分析又补入四个方法。最终程序中的 34 处调用、三张新表的 20 行和一张已有表的一行均通过核对。实际启动结果见[原生服务端启动记录](MBEAN_CONSTRUCTOR_LAUNCH.md)。

下一批依赖分析还遇到一种继承调用。一个 `final` 子类通过自己的类名调用直接父类的包级方法。该方法可以静态确定，原始缓存里没有对应的虚调用表。[调用解析器](../scripts/original-entry-call-batch.py)现在会检查子类是否有自己的声明、直接父类的访问权限，以及两者的包名和定义类加载器是否一致。此次确认了五处这样的调用，分别指向两个父类方法。

新增的[五项分批测试](../tests/original_entry_auto_batch.py)和[四项继承测试](../tests/original_entry_call_batch.py)覆盖嵌套初始化、混合接收者、批次上限、输入不一致、跨包访问、不同类加载器和子类重写等情况。747 项专项测试和 3,475 项回归测试通过，两组范围有重叠。

## 核对由虚调用进入、内部只含直接调用的方法批次（v1224）

Guava 的 `defaultEquivalence()` 由虚调用进入，但本批五个方法内部只有静态调用和构造方法调用。原先的[调用路径验证器](../scripts/original-call-path-linked.py)要求批次内部也存在虚调用，导致这组方法无法通过验证。

验证器现在先核对来自批次外的调用，再按原始字节码检查每个方法的类标识、摘要和全部指令位置。每个直接调用的调用方、字节码偏移、操作码和常量池索引必须与调用记录一一对应。若仍有虚调用、接口调用、动态调用或遗留的虚分派绑定，就不能走这条路径。

最终程序保留了 `MapMaker.getKeyEquivalence()` 的虚调用和分派表的全部三行。四个直接调用均核对到目标地址。七个变更的目标文件通过独立汇编比对，最终链接 1,493 个目标文件。实际停点见[原生服务端启动记录](MBEAN_CONSTRUCTOR_LAUNCH.md)。

[新增的五项测试](../tests/original_call_path_linked.py)覆盖无后续调用的方法、直接调用记录缺失或重复、未记录的分派、方法身份与指令位置不符，以及缺少外部调用等情况。738 项专项测试和 3,466 项回归测试通过，两组范围有重叠。

## 从原始分派表核对生成类的接收者（v1223）

检查崩溃报告依赖时，一张复用的接口表已经包含 192 个生成类的接收者。把这张表再次送入接收者分析会重复处理这些行。[调用路径验证器](../scripts/original-expanded-call-path.py)现在先从字节码核对调用方和被调用方，再从原始表重建生成类的接收者，逐行比较已有汇编和本批新增的数据。接口调用解析到 `java.lang.Object` 时，还会核对生成类是否覆盖了该方法。

本轮核对了 28 个新调用点和 2 个已有调用点。22 张分派表共 13,436 行，其中表 13871 的 192 个新增接收者各出现一次。8 个变更的目标文件均通过独立汇编比对，最终链接 1,492 个目标文件。详见[原生服务端启动记录](MBEAN_CONSTRUCTOR_LAUNCH.md)。

[新增的 5 项测试](../tests/original_expanded_call_path.py)覆盖重复扩展、内部调用记录缺失、接口解析到 Object 等情况。733 项专项测试和 3,461 项回归测试通过，两组范围有重叠。

## 自动补齐同一接口的转发实现（v1222）

[入口分析器](../scripts/original-entry-auto-batch.py)现在能识别将调用转发给同一接口方法的实现。它从原始字节码复核调用方和偏移，比较转发前后的接口成员、分派表、接收者分组及错误行。只有证据一致且待处理目标在批次上限内，才会请求[接口依赖分析器](../scripts/original-retained-interface-batch.py)一起收集其他实现和直接依赖。其他调用方仍沿用原来的默认策略。

新增的 [5 项测试](../tests/original_entry_auto_batch.py)覆盖继承实现、原生目标、错误行、其他实现引入的直接依赖、批次上限和输入变动。716 项专项测试和 3,456 项回归测试均通过，两组范围有重叠。实际构建中，6 个发生变化的目标文件均通过独立汇编比对，最终程序链接了 1,489 个目标文件。三次运行均已进入[原版服务端主方法](MBEAN_CONSTRUCTOR_LAUNCH.md)。

## 补齐方法所属的类并核对混合调用（v1221）

依赖分析可能通过虚方法找到一个实现，却没有遇到触发该类初始化的指令。[方法就绪检查](../scripts/original-method-readiness-source.py)现在能按声明类编号和原始类文件摘要找出缺少的类。选择器补齐这些类后重新分析依赖，直到方法和所属类都齐全。选择类的操作本身不会把类标记为已初始化。

[调用检查](../scripts/original-method-call-plan.py)从原始字节码重新解析每个调用点。继承的静态调用沿父类查找首个声明，验证它是已选中的公开静态方法。原生调用必须有可用实现。字符串拼接会核对引导方法、参数转换和拼接规则。同一常量池项多次出现时，每个字节码偏移都单独核对。

这次用 JMX 查询路径验证了这两项改动。详见[原生启动记录](MBEAN_CONSTRUCTOR_LAUNCH.md)。

## 同时核对接口调用和转发（v1220）

[调用路径验证器](../scripts/original-call-path-linked.py)从本批方法编号查找已经链接的调用方，再从原始字节码和汇编绑定中独立定位本批发出的虚方法与接口调用。如果转发方法再次调用选中它的接口，同一字节码位置必须出现在两次检查中。验证器会将它合并成一条记录，在最终可执行文件和新目标文件中分别核对调用地址。

本次查询还影响了 `ManagementFactory.getProxyNames()`。详见[两张接口表和三次原生启动的核对结果](MBEAN_CONSTRUCTOR_LAUNCH.md)。

## 核对自动加入的类初始化方法（v1219）

[调用计划生成器](../scripts/original-method-call-plan.py)从原始类文件重新解析整批方法，覆盖依赖分析补入的类初始化方法。它逐项核对原请求、方法字节码和调用目标。只有重新解析证明目标不可被覆盖时，才允许把 `invokevirtual` 直接绑定到已有方法或本批方法。只提供旧调用计划的入口仍要求虚调用经过分派表。

本轮从 5 个请求扩展到 7 个方法。详见[原生服务端的启动结果](MBEAN_CONSTRUCTOR_LAUNCH.md)。

## 启动时复用虚方法分派表（v1218）

[启动依赖分析](../scripts/original-entry-diagnostic-batch.py)现在会复用已安装且与原始记录完全一致的虚方法分派表。新表仍展开目标方法，已有表继续保留全部接收类、错误行和未实现方法的诊断入口。独立调用依赖分析工具时，默认仍可展开首层目标。详见[三次原生启动结果和验证范围](MBEAN_CONSTRUCTOR_LAUNCH.md)。

## Windows 文件映射参数与服务端方法统计（v1217）

[原生服务端启动记录](MBEAN_CONSTRUCTOR_LAUNCH.md)列出原版服务端 JAR、JDK 与依赖库各自已选入构建的方法数，并记录文件映射查询和 JFR 注册的验证范围。

## NIO 文件描述符与向量 I/O 限制（v1216）

[原生服务端启动记录](MBEAN_CONSTRUCTOR_LAUNCH.md)说明了三个 NIO 原生方法如何接入汇编运行时，以及原版静态初始化推进到的 Windows 文件映射查询。

## 诊断管理组件与同批原版方法调用（v1215）

[原生服务端启动记录](MBEAN_CONSTRUCTOR_LAUNCH.md)列出了诊断管理对象的构造、静态同步方法的调用检查，以及启动时遇到的 NIO 原生方法。

## 垃圾回收器注册与原版混合调用（v1214）

[原生服务端启动记录](MBEAN_CONSTRUCTOR_LAUNCH.md)说明了如何验证直接调用、接口分派和虚方法分派。普通启动现在到达诊断管理组件的注册入口。

## 汇编堆的管理对象（v1213）

[原生服务端启动记录](MBEAN_CONSTRUCTOR_LAUNCH.md)说明了如何从原版工厂构造内存管理对象、验证数组引用的回收行为，以及三次启动到达的垃圾回收器注册入口。

## 操作系统管理组件与 Windows 初始化（v1212）

[原生服务端启动记录](MBEAN_CONSTRUCTOR_LAUNCH.md)列出原版类初始化、静态同步入口、汇编适配和三次启动的验证结果。下一处缺失的实现是内存管理器枚举。

## 线程管理组件与监测状态查询（v1211）

[原生服务端启动记录](MBEAN_CONSTRUCTOR_LAUNCH.md)说明了线程管理组件的原始调用、汇编状态查询、两次构建的启动结果和下一处原生依赖。

## MXBean 静态字段读取（v1210）

[原生服务端启动记录](MBEAN_CONSTRUCTOR_LAUNCH.md)说明了静态引用读取的分派路径、映射类的初始化状态，以及下一处缺失的线程管理方法。

## JMX 类加载器仓库与 MXBean 映射（v1209）

[原生服务端启动与字段读取](MBEAN_CONSTRUCTOR_LAUNCH.md)记录了两个原版方法的链接结果、初始化异常的来源和新动态类的汇编验证。

## 进入 JMX 类加载器仓库初始化（v1208）

[注册回调与实际启动](MBEAN_CONSTRUCTOR_LAUNCH.md)记录了 15 个回调的链接结果、3 个待补依赖的方法和下一个实测停点。

## 进入 JMX 注册流程（v1207）

[原版注册拦截器与回调验证](MBEAN_CONSTRUCTOR_LAUNCH.md)记录了 125 个新链接方法、接口分派修复和三次无账号启动的结果。下一批 18 个回调实现已生成目标文件，尚未链接。

## 进入第二个 JMX 回调（v1206）

[启动验证与接口实现的批量翻译](MBEAN_CONSTRUCTOR_LAUNCH.md)区分了当前可执行文件中的注册调用、已生成的候选汇编和仍需适配的 JDK 原生方法。

## 通过首个 JMX 回调（v1205）

[启动验证与字符串拼接检查](MBEAN_CONSTRUCTOR_LAUNCH.md)记录了两个特权回调的分派区别、链接后的权限错误文本以及当前停止位置。

## 原生服务端进入 JMX 服务器初始化（v1204）

[启动验证与依赖选择](MBEAN_CONSTRUCTOR_LAUNCH.md)记录了编译前的依赖补全、隐藏 Lambda 接口分派核对和新的启动停点。

## JMX 委托对象创建成功（v1203）

[委托对象初始化与后续调用](MBEAN_CONSTRUCTOR_LAUNCH.md)记录了原生服务端的启动结果，以及自动翻译器如何识别通过接口调用的 `Object.getClass()`。

## 管理类构造方法接入原生服务端（v1202）

[JMX 启动验证与自动翻译](MBEAN_CONSTRUCTOR_LAUNCH.md)记录了三次启动的新停点、主类初始化期间的诊断处理，以及对继承方法的解析。

## 接口签名随类型表扩容，Log4j 初始化完成（v1201）

[原生启动和构造方法翻译](INTERFACE_TEMPLATE_LAUNCH.md)记录了接口签名更新、三次隔离启动和下一批 JDK 构造方法的汇编验证。

## 长整数模板通过初始化，接口签名仍使用旧容量（v1200）

[隔离启动与接口签名对比](INTERFACE_TEMPLATE_LAUNCH.md)记录了三次原生启动的结果、首次错误写入的位置，以及调用方签名和运行时记录的差异。

## 从同一原生镜像读取并翻译动态类（v1199）

[长整数中间值与动态类翻译](INTERFACE_TEMPLATE_LAUNCH.md)记录了如何复核启动时的类定义请求、把三个调用翻译成汇编并检查其机器码。此次沿用 v1198 的启动结果。

## 原生服务端初始化接口调用模板（v1198）

[接口调用模板与下一次动态类请求](INTERFACE_TEMPLATE_LAUNCH.md)记录了重新链接后的启动结果，以及如何区分同一处类定义调用收到的两个不同请求。

## 原生服务端登记接口调用（v1197）

[接口调用与动态生成的隐藏类](INTERFACE_HANDLE_INVOCATION.md)记录了三次无账号启动的结果，以及已完成组装、仍待接入运行时的隐藏类模板。

## 原生服务端解析启动时间查询方法（v1196）

[接口方法句柄解析与分派](INTERFACE_HANDLE_RESOLUTION.md)记录了汇编解析器的修复、无账号启动结果和下一步要接入的接口调用。

## 原生服务端完成日志上下文初始化（v1195）

[管理接口查询与日志初始化](PLATFORM_NAMES_LAUNCH.md)记录了 `Class::isInstance` 汇编适配修复、三次无账号启动结果，以及当前未能解析的接口方法。

## 原生服务端完成管理组件查找类的初始化（v1194）

[平台管理组件列表与接口查询](PLATFORM_LISTS_LAUNCH.md)记录了如何提前选择后续接口实现、核对完整分派表，以及新版本的三次无账号启动结果。

## 原生服务端进入管理组件列表查询（v1193）

[平台管理组件的创建与查询](PLATFORM_COMPONENTS_LAUNCH.md)记录了构造方法和静态字段的接入验证，以及如何合并同一调用点的两个实现。

## 原生服务端加载平台管理扩展（v1192）

[平台管理类与扩展库加载](MANAGEMENT_EXTENSION_LAUNCH.md)记录了原始回调、内置扩展库的加载与卸载，以及下一批构造方法的编译结果。

## 原生服务端将类初始化诊断转为批量编译请求（v1191）

[从类初始化诊断到批量翻译](PLATFORM_INITIALIZER_LAUNCH.md)记录了 JFR 构造方法的链接验证、三次原生启动，以及平台管理服务的七个方法如何从同一条诊断自动进入翻译流程。

## 原生服务端加载管理库并进入服务发现（v1190）

[汇编管理库与服务发现](MANAGEMENT_LIBRARY_LAUNCH.md)记录了管理库加载、七个汇编接口的独立测试，以及 `Main` 类初始化期间的两条退出路径。

## 原生服务端越过 JRT 文件系统初始化（v1189）

[文件系统初始化与管理库异常](JRT_PROVIDER_LAUNCH.md)记录了同一处虚调用的三个字符串返回值，以及管理库加载失败如何导致后续调用退出。

## 原生服务端进入 JDK 运行时文件系统提供程序的构造方法（v1188）

[ZIP 方案查询与批量翻译](ZIPFS_SCHEME_LAUNCH.md)记录了字符串返回值的链接验证和从同一张分派表中自动选择其他实现的过程。

## 原生服务端开始查询 ZIP 文件系统的 URI 方案（v1187）

[ZIP 提供程序实例与三次原生启动](ZIPFS_CONSTRUCTOR_LAUNCH.md)记录了原始构造方法和反射调用表的核对，以及下一处虚调用的定位结果。

## 原生服务端进入 ZIP 文件系统提供程序的构造方法（v1186）

[ZIP 服务加载与三次原生启动](ZIPFS_PROVIDER_LAUNCH.md)记录了模块服务声明的核对、汇编加载器的实际运行结果与待接入的构造方法。

## 原生服务端进入 ZIP 文件系统提供程序加载（v1185）

[原生计时回调与三次启动](SYSTEM_CLOCK_LAUNCH.md)记录了 64 位计时回调的汇编与链接验证，以及如何从虚调用处的错误追溯到缺失的模块类定义。

## 原生服务端越过线程工厂创建（v1184）

[线程工厂与三次原生启动](THREAD_FACTORY_LAUNCH.md)记录了布尔字段的汇编读写验证，以及原版计时回调所需的原生方法入口。

## 原生服务端进入线程工厂创建（v1183）

[线程异常处理器与三次原生启动](THREAD_HANDLER_LAUNCH.md)记录了两处共享调用的链接验证，以及创建线程工厂时遇到的布尔参数问题。

## 原生服务端进入线程池初始化（v1182）

[64 位字段更新与三次原生启动](LONG_FIELD_UPDATE_LAUNCH.md)记录了新方法的链接验证和线程池回调的两个原始调用位置。

## 64 位回调接入原生启动（v1181）

[回调链接与三次原生启动](LONG_UNARY_LAUNCH.md)记录了实际 x64 指令核对、原版服务端的新停点和下一批自动翻译结果。

## 64 位整数回调（v1180）

[LongUnaryOperator 的生成与隔离执行](LONG_UNARY_CALLBACK.md)记录了原版回调、x64 参数与返回值校验，以及进入服务端实跑前的待办项。

## 数组复制接入原生启动（v1179）

[数组复制与三次原生启动](PROVIDER_CLONE_LAUNCH.md)记录了数组类型解析、实际调用核对和新的 64 位整数回调停点。

## JDK 构造器与整数数组重置（v1178）

[三次原生启动和数组写入检查](PROVIDER_CONSTRUCTOR_LAUNCH.md)记录了构造器接入后的实跑结果，以及下一处缺失方法 `MD5.clone()` 对数组复制入口的依赖。

## 浮点数组回调接入原生启动（v1177）

[三次原生启动和类初始化失败记录](STATIC_CONSUMER_LAUNCH.md)说明了回调接入结果，以及 Guava 向 JDK 请求哈希函数时遇到的构造器缺口。

## 接收引用参数的静态 Consumer（v1176）

[浮点数组回调](STATIC_REFERENCE_CONSUMER.md)记录了原版目标方法、汇编桥接和分派表的验证结果。尚未在新程序中运行该回调。

## 类栈遍历中的隐藏 Lambda 帧（v1175）

[隐藏帧验证与三次原生启动](STACK_WALK_HIDDEN_LAMBDA.md)记录了调用者查询的修复，以及原版 `ayo` 初始化中尚未接通的 `Consumer`。

## Windows 卷信息和磁盘空间查询（v1174）

[四个磁盘查询接口和栈遍历诊断](WINDOWS_VOLUME_INFO.md)记录了原版启动结果和当前被拒绝的隐藏栈帧。

## Windows 卷路径查询（v1173）

[Windows 卷路径查询](WINDOWS_VOLUME_PATH.md)记录了汇编实现、字符串表绑定修正和三次原版启动结果。当前停在 `GetVolumeInformation0`。

## 连续调用中的 64 位整数参数（v1172）

[连续调用中的 64 位整数参数](MH_LONG_ARGUMENT.md)记录了统一编译接口、独立重建和三次原版入口测试。三次均完成 Windows 性能计数器读取，下一步是补齐 `GetVolumePathName0` 的汇编实现。

## 绑定方法句柄的 64 位整数参数（v1171）

[绑定方法句柄的 64 位整数参数](BMH_LONG_ARGUMENT.md)记录了自动生成、汇编调用和原版入口验证。三次运行都越过 `BMH.reinvoke`，下一份 `MH.invoke` 动态类通过了翻译预检，尚未编译接入。

## 特殊方法调用的 64 位整数参数（v1170）

[特殊方法调用的 64 位整数参数](DMH_LONG_ARGUMENT.md)记录了汇编参数传递、自动翻译和原版入口验证。三次运行均进入服务端 `Main`，另三次诊断确认下一个请求是 `BMH.reinvoke(Object, Object, long)void`。

## 保留对象的两次方法句柄调用（v1169）

[两次方法句柄调用与服务端代码覆盖范围](MH_LONG_FILTER.md)记录了中间对象的引用位置和 64 位返回值。三次原生运行都进入服务端 `Main`。另三次诊断捕获到相同的 `invokeSpecial` 请求，其 `long` 参数尚未受支持。

## 绑定方法句柄的 long 返回值（v1168）

已接入 `LambdaForm$BMH.reinvoke` 的 64 位整数返回路径，三次独立诊断均定位到连续两次调用的 `LambdaForm$MH.invoke`。[原始字节码、汇编与启动验证](BMH_LONG_RESULT.md)。

## 从启动报告自动选择方法（v1167）

自动选择器回放了两组真实编译请求，三次独立诊断定位到返回 `long` 的 `LambdaForm$BMH.reinvoke`。[批次验证与当前停点](ENTRY_BATCH_EXPANSION.md)。

## 性能计数器布尔字段读取（v1166）

已在原生程序复核单字节加载和布尔返回值。三次进入原版服务端 `Main`，均在动态定义类时退出。[实际运行与检查范围](PDH_BASE_FLAG.md)。

## OSHI 引用批量释放（v1165）

[OSHI 引用批量释放](OSHI_REFERENCE_CLOSE.md)一次接入八个原始方法。三次无账号服务端运行均进入 `queryCounter()`，停在读取计数器类型的布尔方法。

## JNA 采样时间戳读取（v1164）

[JNA 采样时间戳读取](JNA_SAMPLE_TIME.md)已通过三次无账号服务端验证。启动流程从读取时间戳推进到关闭 OSHI 引用，仍未达到服务端就绪状态。

## JNA 查询句柄读取（v1163）

[查询句柄读取和三次启动记录](JNA_HANDLE_READ.md)确认服务端已添加计数器并采样。下一处缺失的方法是读取时间戳的 `WinDef$LONGLONGByReference.getValue()`。

## 性能计数器路径（v1162）

[路径拼接与启动记录](PDH_COUNTER_PATH.md)核对了五处入口和九处字符串构造调用。三次服务端实测均进入 `PerfDataUtil.addCounter`，随后停在 `WinNT$HANDLEByReference.getValue()`。

## Windows 性能计数器查询（v1161）

[Windows 性能计数器查询](JNA_PDH.md)已接入汇编运行时。三次无账号服务端启动均成功打开并回收查询，随后停在 OSHI 的 `getCounterPath()`。计数器采样已通过独立测试，原版启动尚未执行到采样。

## 性能计数器代理的链接和启动（v1160）

[链接验证和三次启动记录](PDH_STARTUP.md)确认了 9 个接口方法的原始声明和实际入口。三次均已初始化 `Pdh` 代理，后续两次独立诊断定位到尚未支持的 `PdhOpenQueryW`。

## Windows 性能计数器的动态代理（v1159）

[代理来源和接口表检查](PDH_PROXY.md)记录了 `Pdh` 请求的首次失败位置、新代理的 23 个方法和分布在两个类中的 13 条原始调用。候选汇编已通过对照，尚未替换运行中的程序。

## 性能计数器接口的字段读取（v1158）

[接口方法批量编译与启动记录](PDH_PROPERTY_GETTERS.md)覆盖两处调用、四个字段读取方法。三次均加载 `pdh.dll`，随后 `Pdh` 初始化失败，记录指向 `JavaLangAccess.defineClass`。服务端尚未就绪。

## 虚拟内存查询的枚举方法（v1157）

[批量枚举方法与启动记录](VIRTUAL_MEMORY_ENUMS.md)说明了如何从已解析的静态目标发现同批方法。两个 `values()` 方法均已编译并接入主程序。新停点是 `PagingPercentProperty.getInstance()`，服务端未就绪。

## 性能计数器配置读取（v1156）

[三次启动记录](PERFMON_REGISTRY.md)显示，每次均完成全部 119 项注册表请求，关闭 23 个键。服务端接下来停在 `MethodHandle.linkToStatic`，运行时查找结果尚未确认。

## Windows 性能数据读取（v1155）

[启动记录](JNA_PERFORMANCE_INFO.md)列出了汇编调用和清理结果。三次服务端运行共完成六次 `GetPerformanceInfo` 调用，均在 OSHI 初始化性能计数器配置时退出。

## Psapi 代理初始化与性能查询（v1154）

[启动与调用记录](PSAPI_STARTUP.md)显示，三次原生启动均完成 `Psapi` 代理初始化。两次独立诊断确认下一项待接入的 Windows 调用为 `GetPerformanceInfo`。服务端仍未就绪。

## Windows 性能查询的接口分派（v1153）

[接口分派记录](PSAPI_PROXY.md)列出两个原版调用位置与同一张空表的关系。新汇编已加入 `Psapi` 代理的目标方法，完整链接与启动验证待完成。

## Windows 虚拟内存指标与共享调用（v1152）

[链接与启动记录](VIRTUAL_METRICS.md)显示，三次原生启动均已通过 `getVirtualMax()` 的旧停点，随后在定义 `Psapi` 动态代理时退出。代理的 15 个方法已离线汇编，尚未链接。

## Windows 虚拟内存对象的获取路径（v1151）

[链接与启动记录](VIRTUAL_ACCESS.md)显示，三次启动均通过 `getVirtualMemory()`，随后停在 `getVirtualMax()`。自动分组的 5 个方法已离线汇编，仍待接入。

## 物理内存字段与虚拟内存查询（v1150）

[链接与启动记录](MEMORY_READERS.md)显示，容量与时钟频率的两个原始方法均已接入。三次服务端启动都越过了容量读取，随后停在 `getVirtualMemory()`。该方法已离线汇编，仍需接入 `Supplier.get()` 的调用入口。

## 原生 WMI 查询与结果读取（v1149）

[链接与启动记录](MEMORY_QUERY.md)显示，三次启动均通过第三条 WMI 查询，每次完成 12 次属性读取与清理。容量和时钟频率两个读取方法已离线汇编，下一步替换诊断入口。

## 枚举数组克隆与 WMI 查询（v1148）

[链接与启动记录](ENUM_VALUES.md)覆盖两个原始枚举方法及其数组克隆入口。三次无账号启动都在第三次 WMI 查询时退出。新的汇编语句比较函数已独立验证，等待接入主程序。

## 物理内存查询与连续类初始化（v1147）

[链接与启动记录](PHYSICAL_MEMORY.md)覆盖 13 个原始方法。三次启动均停在 `linkToStatic`，另一次隔离诊断定位到 `PhysicalMemoryProperty.values()`。两组枚举方法已离线汇编，仍需接入数组克隆入口。

## 内存查询工厂的链接与启动验证（v1146）

[链接与启动验证](VIRTUAL_MEMORY_LINK.md)记录了四个工厂的分派表检查。三次原生启动均停在 `WindowsGlobalMemory.getPhysicalMemory()`，下一批 7 个方法已离线汇编，尚未链接。

## 虚拟内存查询的嵌套 Supplier（v1145）

[嵌套工厂与依赖验证](VIRTUAL_MEMORY.md)覆盖 15 个原始方法和 12 个生成方法。已在离线目标文件中找到本批缺少的 28 个符号。尚未重新链接，最近实跑仍停在 `WindowsGlobalMemory` 构造方法的偏移 21。

## 为内存查询创建 Supplier（v1144）

[内存查询工厂的链接与实跑记录](MEMORY_SUPPLIER.md)涵盖无捕获静态方法引用、类状态和构造方法的合并。三次原生启动都从 `WindowsGlobalMemory` 构造方法的偏移 5 推进到 21。下一批三个原始方法已离线组装，服务端尚未就绪。

## Windows 系统内存查询（v1143）

[系统内存查询](PERFORMANCE_INFO.md)的四个原始方法与 `Supplier` 工厂已通过离线组装比对，迁盘后可重新核实旧代理的编译记录。仍需链接类存储和方法跟踪数据，并接入实际查询。

## 64 位显存读取（v1142）

[三次原生启动](GRAPHICS_FIELDS.md)均越过了 `getVRam()`。批量翻译支持区分长整数与引用，新的自动选路能识别本轮的静态 Lambda 工厂。下一批三个内存查询相关方法已离线组装，仍待链接。

## 显示设备注册表读取（v1141）

[三次无账号运行](DISPLAY_REGISTRY.md)均处理了全部 110 次注册表请求，随后停在 `AbstractGraphicsCard.getVRam()`。汇编读取器按句柄区分处理器、显示设备类目录和设备子键，退出后没有遗留打开的键。服务端尚未就绪。

## 进入显卡枚举（v1140）

[三次无账号运行](GRAPHICS_INVENTORY.md)均越过了 `getGraphicsCards()` 的缺失入口，随后在 Windows 注册表读取器中退出。程序已接入 16 个原始方法和 2 个类的初始化逻辑。服务端尚未就绪。

## 批量翻译 CPU 数量读取方法（v1139）

[三次无账号运行](CPU_COUNTS.md)均越过了物理处理器封装数查询，停在 `WindowsHardwareAbstractionLayer.getGraphicsCards()`。同一批次还接入了物理核心数读取方法。服务端尚未就绪。

## 创建处理器信息查询对象（v1138）

[三次无账号运行](CPU_SUPPLIER.md)均越过了 `ProcessorIdentifier` 的动态工厂调用。原版服务端随后调用 `getPhysicalPackageCount()` 时退出，尚未进入世界。

## 执行 JNA 同步清理回调（v1137）

[三次无账号运行](JNA_MEMORY_DISPOSER.md)均越过了 `MemoryDisposer.run()`，完成第二次 WMI 查询后，停在 `ProcessorIdentifier` 构造方法中创建 `Supplier` 的动态调用。已核对捕获的对象及其私有方法，仍需把工厂接入启动程序。

## 在原生服务端进入 JNA 清理回调（v1136）

[三次无账号运行](OSHI_SYSTEM_INFO_CLOSE.md)都从 `CloseableSystemInfo.close()` 进入了 `CleanerRef.clean()`。下一处缺失方法为 `MemoryDisposer.run()`，仍需验证退出前的正常释放。

## 读取 Windows 系统信息中的联合体（v1135）

[三次无账号运行](JNA_SYSTEM_INFO_UNION.md)都越过了 `UNION.read()`，返回 OSHI 的 `queryProcessorId` 后停在 `CloseableSystemInfo.close()`。新增的检查工具按字节码位置核对继承的虚方法和父类方法调用。

## 通过汇编查询 Windows 系统信息（v1134）

[三次无账号运行](JNA_SYSTEM_INFO.md)都通过了 `GetNativeSystemInfo` 调用。JNA 随后读取 `SYSTEM_INFO` 中的联合体，三次都停在 `WinBase$SYSTEM_INFO$UNION.read()`。该方法和共用的 `setType` 分派入口还需接入可执行文件并复测。

## 将 JNA 宽字符串读入 Java 堆（v1133）

[三次无账号启动](JNA_WIDE_STRING_READ.md)每次均读到四项处理器注册表数据，并成功构造三个 Java 字符串。接下来需要为 `Native.invokeVoid` 增加 `GetNativeSystemInfo` 支持。

## 通过汇编读取处理器注册表值（v1132）

[三次无账号启动](JNA_REGISTRY_VALUES.md)均成功查询长度并读取第一项处理器信息。当前停在 `Memory.getWideString(long)`，调用链还需要原生接口 `Native.getWideString`。

## 原生服务端枚举处理器子项（v1131）

[三次无账号启动](JNA_REGISTRY_ENUMERATION.md)均通过 `HKEYByReference.getValue()` 取得句柄，每次成功枚举 32 个子项。两次独立诊断确认下一处未支持的调用为 `RegQueryValueExW`。

## 通过汇编运行时打开处理器注册表项（v1130）

[三次无账号启动](JNA_REGISTRY.md)都成功调用 `RegOpenKeyExW` 并在退出时关闭句柄。当前停在 `HKEYByReference.getValue()`。这个方法和 4 个新增调用点的汇编已离线生成，仍待接入启动程序。

## 原生服务端通过 Advapi32 代理初始化（v1129）

[三次无账号启动](ADVAPI32_STARTUP.md)均已越过代理定义和初始化，随后在 JNA 的 `Function.invoke` 中退出。另两次独立诊断均确认未获支持的调用为 `Advapi32.RegOpenKeyExW`。

## 生成 Advapi32 接口和代理的加载数据（v1128）

[离线验证](ADVAPI32_PROXY.md)确认 4 个父接口可以复用，补入了原始接口及动态代理的类定义。42 个目标文件通过双次汇编比对。尚未重新链接，最近一次实际启动见 [v1127](JNA_HANDLE_SET_POINTER.md)。

## 接入 Windows 句柄赋值并定位动态代理请求（v1127）

[三次原生启动和四次单独诊断](JNA_HANDLE_SET_POINTER.md)确认 `WinNT.HANDLE.setPointer` 的旧停点已越过。`Advapi32` 的动态代理已整批编译，仍需安装运行时数据并重新链接。

## 读取逻辑处理器的物理封装编号（v1126）

[三次原生启动](CPU_PACKAGE_ID.md)均越过了读取封装编号的位置，在查询 Windows 处理器信息时停下。三份报告均指向 `WinNT.HANDLE.setPointer`。

## 链接处理器缓存排序函数并重新运行服务端（v1125）

[三次无账号启动](CPU_CACHE_LINK.md)均越过了先前的工厂调用，停在 `LogicalProcessor.getPhysicalPackageNumber()`。该方法已单独翻译为汇编，尚未装入本次运行的程序。

## 为处理器缓存排序函数生成运行时数据（v1124）

[运行时校验](CPU_CACHE_RUNTIME.md)已核对构造方法、工厂和 `apply` 的跟踪记录、方法表和分派入口。排序函数仍需接入下一次实际构建，最近一次启动结果见 [v1122](JNA_WBEM_VT_TYPE.md)。

## 从实际启动记录编译处理器缓存排序函数（v1123）

[静态 Lambda 编译入口](CPU_CACHE_SORT_KEY.md)已根据上轮三份报告生成排序键方法、三个调用入口和工厂的汇编。四组目标文件通过校验，新增类的运行时数据尚未接入。本轮没有新的启动结果。

## 检查 WMI 返回值类型并解析处理器缓存排序函数（v1122）

[三次原版启动](JNA_WBEM_VT_TYPE.md)都已通过 `getVtType`，随后停在 OSHI 创建处理器缓存排序函数的位置。翻译器已核对原始 Lambda 以及它依赖的 `Enum.ordinal` 和三处虚调用。

## 通过两次接口调用读取 WMI 属性值（v1121）

[三次原版启动](JNA_WBEM_VALUE.md)均已越过 `WmiResult.getValue`，下一处缺少 `getVtType`。翻译器校验了同一方法复用旧入口和新增入口时的全部分派行。

## 读取 WMI 属性类型（v1120）

[三次启动记录](JNA_WBEM_CIM_TYPE.md)均显示原版服务端越过了属性类型检查，随后停在读取属性值的 `WmiResult.getValue`。校验工具现在能同时核对一个方法中的接口调用和指向已编译 Java 方法的直接调用。

## 在原版调用位置完成 COM 反初始化（v1119）

[三次启动记录](JNA_COM_UNINITIALIZE.md)均确认原版主动完成 COM 反初始化，退出时未释放的监视器降为零。下一处缺少原始方法 `WmiResult.getCIMType` 的汇编实现。

## 原版查询主动释放三类 WMI 接口（v1118）

[三次启动记录](JNA_WBEM_RELEASE.md)均显示查询已读到末尾，结果对象、枚举器和服务对象各由原版主动释放一次。下一处停在 JNA 无返回值调用。

## 由原始调用释放 WMI 属性值（v1117）

[汇编运行时与启动记录](JNA_WBEM_VARIANT_CLEAR.md)显示，三次原版服务端启动均成功调用 `VariantClear`，随后在读取 COM 函数指针时停止。服务端尚未就绪。

## 复用原有调用点完成 WMI 字符串字节复制（v1116）

[原有调用点的复用和字节数组读取](JNA_POINTER_BYTE_ARRAY.md)记录了数组分配和复制的实跑结果。三次均通过字符串读取，随后遇到一次尚未支持的 JNA 调用。

## 从仍持有的 WMI 返回值读取字符串长度（v1115）

[BSTR 读取和边界测试](JNA_WBEM_BSTR.md)记录了所有权检查及原版入口的复跑结果。三次均通过长度读取，在调用 `Pointer.getByteArray` 时遇到未编译的方法。

## 按原始继承关系读取 WMI 类型编号（v1114）

[IntByReference 的继承调用与接收类型](JNA_INT_REFERENCE_GET.md)记录了类型编号读取和原始方法分派的验证。三次启动均通过原有停点，随后停在 BSTR 字符串的长度读取处。

## 通过汇编调用 WMI 属性读取方法（v1113）

[WMI 属性读取和结果清理](JNA_WBEM_PROPERTY.md)记录了查询与属性调用的分派、三个缓冲区和返回值的释放。三次无账号启动都成功读取属性，随后在原始 IntByReference.getValue() 调用处退出。

## WMI 查询结果对象与属性方法地址（v1112）

[WMI 查询结果的接口读取](JNA_WBEM_ROW_READ.md)记录了汇编读取器如何核对线程、对象归属和原始调用。三次无账号启动都读到了接口虚表和 Get 方法地址，随后在六参数调用的分派处退出。

## 线程局部变量的原始初始化方法（v1111）

[线程局部变量的初始化与调用验证](JNA_THREAD_LOCAL_VALUES.md)记录了四个原始方法、同步入口和两个对象分配流程。三次无账号启动均越过上一版的初始化停点，随后在读取 Windows 系统信息的过程中退出，服务端尚未就绪。

## JNA 指针比较与接口分派（v1110）

[本轮记录](JNA_POINTER_EQUALITY.md)说明如何核对两次 `getClass` 调用以及指针和映射的比较。三次测试都通过了之前的指针比较，`VARIANT` 的两条初始化错误消失，随后在创建线程局部变量的初始值时退出。

## 联合体指针构造方法（v1109）

[本轮记录](JNA_UNION_POINTERS.md)说明 5 个联合体构造方法如何保留原始字段名和两次虚调用。三次无账号测试均通过了上轮的 `DECIMAL` 构造方法，随后停在 `PointerType.equals(Object)`。

## 直接传递指针的构造方法（v1108）

[本轮记录](JNA_POINTER_FORWARDING.md)说明如何把父类依赖完整的 74 个构造方法一起接入。三次测试均越过 `BRECORD(Pointer)`，随后停在需要设置联合体活动字段的 `DECIMAL` 构造方法。

## 从已有构造方法补齐写入调用（v1107）

[本轮记录](JNA_WIN32_ACCESSORS.md)说明如何从已链接的构造方法找到 3 个缺失的写入方法。三次启动均通过上一处错误，随后停在 `BRECORD(Pointer)`。

## Windows 引用类型与静态初始化（v1106）

[本轮记录](JNA_WIN32_REFERENCE_LINKS.md)说明如何核对 Windows 引用类型的 62 个方法。3 次无账号启动均越过上一处构造方法，停在写入 64 位整数的 `LONGLONGByReference.setValue`。

## JNA 引用方法与 Windows 类型（v1105）

[本轮记录](JNA_REFERENCE_LINKS.md)说明如何从最终程序核对构造方法和虚调用。新增的 19 个方法已接入，3 次无账号启动的错误都移到了 Windows 的长整型引用构造方法。

## 主类初始化与 JNA 引用类型（v1104）

[本轮记录](MH_REFERENCE_FILTERS.md)说明如何保留重复的引用参数转换调用。6 次无账号测试都进入原版服务端主方法，随后停在同一个 JNA 构造方法。已找到相关的 19 个原版方法，尚待链接。

## 组合方法句柄的服务端复测（v1103）

[本轮记录](MH_DOUBLE_ARGUMENT_LINK.md)记录了从动态类请求自动生成汇编的过程。3 次常规启动中，1 次进入主方法后停在 JNA 构造方法，2 次在主类初始化期间退出。

## 组合方法句柄的双精度输入（v1102）

[本轮记录](MH_DOUBLE_ARGUMENT.md)说明如何从原始调用顺序自动生成签名和参数表。组合入口已通过独立汇编与受控原生执行检查，等待服务端验证。

## 绑定方法句柄的服务端复测（v1101）

[本轮记录](BMH_DOUBLE_ARGUMENT_LINK.md)说明怎样核对上一版的特殊调用签名。绑定方法句柄已经接入服务端，三次常规运行都进入了 Main，后续组合方法句柄仍待链接。

## 绑定方法句柄的双精度输入（v1100）

[本轮记录](BMH_DOUBLE_ARGUMENT.md)说明如何保留绑定字段和双精度参数。原始入口和类初始化方法已通过汇编及受控执行检查，服务端链接待验证。

## 双精度输入的服务端验证（v1099）

[本轮记录](DMH_SPECIAL_ARGUMENT_LINK.md)记录 24 处原始调用的链接检查。三次常规运行都进入服务端 Main，诊断时捕获了新的双精度输入绑定方法句柄。

## 特殊方法调用中的双精度参数（v1098）

[本轮记录](DMH_SPECIAL_ARGUMENT.md)说明如何区分 Java 局部变量槽位与汇编调用参数。捕获的双精度输入、无返回值入口已通过独立汇编和受控执行，尚待接入服务端。

## 组合方法句柄的服务端链接（v1097）

[本轮记录](MH_COMPOSED_LINK.md)说明如何从汇编和目标文件自动核对 24 处调用。常规构建三次启动中有两次进入 Main，一次在类初始化时提前退出。

## 两次方法句柄调用间的对象引用（v1096）

[本轮记录](MH_COMPOSED_DOUBLE.md)说明如何在两次调用之间保留对象引用并返回双精度值。新生成的汇编已完成独立验证，等待服务端链接。

## 绑定方法接入原版服务端入口（v1095）

[本轮记录](BMH_REINVOKE_LINK.md)核对了 16 处原始调用。三次无账号启动均进入原版 Main，仍在读取 Windows 硬件信息时退出。下一处缺口是两个方法句柄的组合调用。

## 绑定方法的双精度返回值（v1094）

[本轮记录](BMH_REINVOKE_DOUBLE.md)说明如何从 `Species_L` 读取目标方法，并在汇编调用中保留双精度返回值。已通过独立验证，尚未链接进服务端。

## 将双精度动态调用接入服务端（v1093）

[本轮记录](DMH_SPECIAL_LINK.md)说明动态类和栈保护如何一起链接。三次测试均进入原版服务端 `Main`，新诊断定位到 `LambdaForm$BMH.reinvoke`，仍未进入世界。

## 翻译返回双精度值的动态方法（v1092）

[本轮记录](DMH_SPECIAL_DOUBLE.md)说明动态方法 `invokeSpecial` 的双精度返回值、引用表和受控汇编测试。新模板已单独编译和执行，尚未链接进服务端。

## 批量接入 JNA 无参构造方法（v1091）

[本轮记录](JNA_DEFAULT_CONSTRUCTORS.md)说明 525 个构造方法的批量翻译与链接验证。3 次运行都进入服务端主方法并越过 `DATE()`。独立诊断捕获了一个返回 `double` 的 `invokeSpecial` 隐藏类请求。

## 接入 JNA 联合体的字段顺序（v1090）

[本轮记录](UNION_FIELD_ORDER.md)说明 5 个新增方法、汇编栈检查复用和静态字段校验。6 次无账号运行有 5 次进入服务端主方法，均在 `OaIdl.DATE()` 构造处受阻，另 1 次在动态类定义阶段退出。

## Java 深层调用的栈空间检查（v1089）

[本轮记录](JAVA_STACK_BUDGET.md)说明深层调用的栈检查和 7 次无账号启动结果。4 次进入服务端主方法，均越过原来的 128 帧限制，下一处缺失的方法是 `Union.getFieldOrder()`。另 3 次在动态类定义阶段提前退出。

## 批量接入 JNA 构造器（v1088）

[本轮记录](JNA_POINTER_BATCH_LINK.md)说明如何核对 60 个构造器和 120 个调用点。3 次启动均遇到 Java 栈溢出，单独捕获的调用栈确认程序触及 128 帧上限。

## JNA 联合体构造器（v1087）

[本轮记录](JNA_UNION_CONSTRUCTOR.md)说明如何核对跨两层继承的 `read()` 调用。6 次无账号启动均停在 `CURRENCY(Pointer)` 的初始化过程中。自动筛选找到 60 个可共用原分派表的候选构造器。

## 静态字段读取与服务端验证（v1086）

[本轮记录](LAMBDAFORM_GETTER_LINK.md)说明如何核对链接后的 48 个调用点。6 次无账号运行都进入服务端主方法，类初始化失败记录指向 JNA 的 `__VARIANT(Pointer)`。

## 静态引用字段读取（v1085）

[本轮记录](LAMBDAFORM_STATIC_GETTER.md)说明如何把两次诊断中捕获的同一个动态类翻译成汇编，保留原版类初始化和类型检查。候选运行时尚未链接到服务端。

## JNA 结构体构造器（v1084）

[本轮记录](JNA_VARIANT_CONSTRUCTOR.md)说明如何验证构造器的两次调用。6 次无账号服务端运行的类初始化失败记录均指向 `ClassDefiner.defineClass`。

## 类初始化失败位置（v1083）

[本轮记录](CLASS_INITIALIZER_CAUSES.md)说明如何在原版类初始化失败时找回内层方法。6 次运行均定位到 JNA 结构体的同一个构造器。

## WMI 结果对象读取（v1082）

[本轮记录](JNA_WBEM_NEXT.md)说明真实取行、JNA 指针读回及 COM 对象清理。6 次运行中有 5 次进入原版 Main 并完成取行，另 1 次提前退出。

## WMI 枚举器读取（v1081）

[本轮记录](JNA_ENUMERATOR_READ.md)说明如何验证查询结果枚举器和读取取行方法地址。6 次无账号运行均通过这两次读取，取行调用尚未接通。

## JNA 整数引用写入（v1080）

[本轮记录](JNA_INT_REFERENCE_SET.md)说明整数写入方法的两处分派、原版服务端实测和下一处接口读取停点。

## 本机 WMI 查询（v1079）

[本轮记录](JNA_WBEM_QUERY.md)说明原始查询、结果枚举器管理和新的 Java 停点。6 次无账号运行都取得并释放了结果枚举器。

## WMI 服务接口读取（v1078）

[本轮记录](JNA_SERVICES_READ.md)说明服务对象、方法表索引及汇编读取路径。6 次无账号运行都读到了查询方法地址，实际查询调用尚未接通。

## 本机 WMI 服务的代理设置（v1077）

[本轮记录](JNA_PROXY_BLANKET.md)说明原版 `CoSetProxyBlanket` 调用、汇编适配和实际返回值。6 次无账号运行均完成设置，后续读取 COM 接口时停止。

## WMI 服务接口构造方法（v1076）

6 次无账号启动均越过服务接口构造方法，随后遇到另一处未支持的整数调用。详见[反射入口与父类调用验证](JNA_SERVICES_CONSTRUCTOR.md)。

## 原版主动释放 WMI 定位器（v1075）

6 次无账号启动均连接本机 WMI 并主动释放定位器，随后停在服务接口构造方法。详见[调用边界和运行结果](JNA_LOCATOR_RELEASE.md)。

## 原版 JNA 主动释放 BSTR（v1074）

6 次无账号启动中，5 次在 WMI 连接后由原始调用方释放字符串，1 次在主方法前退出。详见[主动释放和退出清理](JNA_INVOKE_VOID.md)。

## 本机 WMI 连接（v1073）

6 次无账号启动均成功连接本机 WMI，并在退出时释放服务接口。详见[调用来源、资源归属和实际停点](JNA_WBEM_CONNECT.md)。

## WMI 定位器接口读取（v1072）

6 次无账号启动均完成定位器接口表和方法地址读取，随后有一次整数调用尚未支持。详见[读取边界和运行记录](JNA_LOCATOR_READ.md)。

## JNA 指针返回与 BSTR 生命周期（v1071）

6 次无账号启动中，5 次实际调用 Windows 分配字符串，1 次在主方法前退出。详见[原生调用和资源释放记录](JNA_INVOKE_POINTER.md)。

## JNA BSTR 构造方法与反射入口（v1070）

6 次无账号启动都越过宽字符串构造方法，停在 `Native.invokePointer`。详见[反射入口、直接调用和下一处原生依赖](JNA_BSTR.md)。

## JNA 宽字符串写入（v1069）

3 次无账号启动进入服务端主方法，各向原生内存写入 22 字节。另 3 次在进入主方法前退出。详见[写入验证和两处停点](JNA_WIDE_STORE.md)。

## JNA 宽字符串转换与接口分派（v1068）

6 次无账号启动均越过 `WString.toString()`，停在 `NativeString` 构造方法中的宽字符串写入。详见[两种调用方式与原生写入依赖](JNA_WSTRING_DISPATCH.md)。

## JNA 参数转换与同步方法入口（v1067）

已链接两个原始 Java 方法。5 次无账号启动越过原先的参数转换停点，另 1 次复现进入主方法前的类定义错误。详见[启动结果和两处停点](JNA_ARGUMENT_MAPPER.md)。

## OleAuto 代理与数组链接（v1066）

6 次无账号测试均完成 OleAuto 动态代理的加载和初始化。新增构建步骤按字节码自动生成数组绑定，并在链接后核对类型和类加载器。详见[运行结果及下一处停点](OLEAUTO_PROXY.md)。

## JNA 原生指针读取（v1065）

6 次无账号测试均进入服务端主方法。汇编运行时已读回 WMI 接口指针，下一处停止发生在 OleAuto 动态代理的类匹配阶段。详见[指针读取和代理编译验证](JNA_POINTER_LOAD.md)。

## JNA 输出指针的 Java 读取路径（v1064）

已链接原始方法 PointerByReference.getValue。6 次无账号启动中有 5 次到达原生指针读取请求，另 1 次提前退出。详见[调用路径及运行记录](JNA_POINTER_GET_VALUE.md)。

## 本地 WMI 定位器（v1063）

6 次无账号运行中，5 次进入服务端主方法，成功创建和释放定位器，随后停在读取接口指针的调用。另 1 次提前退出。详见[原版调用、汇编实现与两种停止位置](JNA_WBEM_LOCATOR.md)。

## JNA 原生指针写入（v1062）

6 次无账号运行均完成两次空指针写入。另两次诊断确认当前缺口为 Ole32.CoCreateInstance。详见[写入边界、独立测试和实测结果](JNA_POINTER_STORE.md)。

## JNA 指针引用的虚调用（v1061）

接入两个 Java 方法和两个虚调用点。6 次无账号运行都越过了上轮的构造方法，停在 Native.setPointer。详见[方法分派与实测边界](JNA_POINTER_REFERENCE.md)。

## COM 进程初始化与 JNA 指针写入（v1060）

6 次无账号运行均完成了 CoInitializeEx、CoInitializeSecurity 和同线程清理，随后定位到缺失的 PointerByReference.setValue 方法。自动翻译出的两个方法还需补齐虚调用分派才能接入。详见[本次启动和翻译结果](JNA_COM_PROCESS.md)。

## COM 线程初始化与释放（v1059）

6 次普通启动均完成了 CoInitializeEx 和同线程清理。2 次独立诊断把下一处调用定位到 CoInitializeSecurity。详见[线程绑定与实测结果](JNA_COM.md)。

## Ole32 代理初始化（v1058）

6 次普通启动均完成代理初始化，随后在调用 Windows COM 时退出。4 次独立诊断中有 2 次在进入主方法前退出。详见[启动记录与未支持的调用](OLE32_PROXY.md)。

## Windows 处理器查询与动态代理（v1057）

补上枚举方法后，6 次普通启动有 5 次进入服务端主方法，1 次提前退出。两条路径都停在定义类的过程中。详见[实测结果与上版诊断更正](PROCESSOR_PROXY.md)。

## 启动依赖与原生库加载（v1056）

本轮接入 135 个原始方法。6 次无账号启动都进入服务端主方法，另两次诊断使用了不同的临时目录，库加载错误仅出现在该诊断环境中。详见[依赖展开与实跑记录](ORIGINAL_ENTRY_CLOSURE.md)。

## 可序列化比较器与处理器 ID 查询（v1055）

接入捕获一个 `Function` 的比较器后，最新候选版连续 6 次无账号启动都进入了服务端 `Main`，均在 OSHI 调用 `WmiQueryHandler.queryWMI` 时退出。详见[汇编实现与实跑记录](SERIALIZABLE_COMPARATOR.md)。

## 处理器拓扑查询与比较器工厂（v1054）

接入三个 OSHI 函数工厂后，6 次无账号启动中有 5 次停在 `Comparator.comparing()`，1 次在进入 `Main` 前退出。详见[调用位置与实跑记录](TOPOLOGY_LAMBDAS.md)。

## 处理器缓存与动态调用（v1053）

接入 OSHI 的 7 个方法后，7 次无账号启动中有 6 次到达逻辑处理器信息查询中的 Lambda 工厂，1 次在进入 `Main` 前退出。详见[实跑与验证](PROCESSOR_CACHE.md)。

## JNA 哈希方法与同类批量编译（v1052）

接入 3 个 JNA 哈希方法后，6 次无账号启动均到达 OSHI 的 `ProcessorCache.hashCode()`。下一批已自动编译同类的 7 个方法。详见[实跑与验证](JNA_HASH_CODES.md)。

## Windows 处理器组关系读取（v1051）

接入 `GROUP_RELATIONSHIP.read()` 后，6 次无账号启动均到达 `Structure.hashCode()`。自动翻译器已为下一批 3 个方法生成汇编，尚未链接。详见[实跑与验证](GROUP_READ.md)。

## Windows 处理器组信息构造器（v1050）

已接入 `PROCESSOR_GROUP_INFO(Pointer)`。6 次无账号启动均进入原版 `Main`，随后在 `GROUP_RELATIONSHIP.read()` 退出。已生成下一方法的汇编，尚缺一个虚调用入口。详见[实跑与验证](PROCESSOR_GROUP_INFO.md)。

## NUMA 节点读取与构造器定位（v1049）

接入 `NUMA_NODE_RELATIONSHIP.read()` 后，6 次无账号启动均到达 `PROCESSOR_GROUP_INFO(Pointer)`。另 3 次诊断运行中有 1 次在 `Main` 前退出。详见[实跑与验证](NUMA_READ.md)。

## NUMA 节点字段筛选与自动编译请求（v1048）

接入 `getFieldList()` 后，6 次无账号启动中 5 次到达 NUMA 节点的 `read()`，1 次在 `Main` 前退出。下一批编译请求已根据实际停点自动生成。详见[实跑与验证](NUMA_FIELDS.md)。

## 结构体数组转换与 NUMA 节点字段（v1047）

接入 `Structure.toArray(int)` 后，6 次无账号运行都进入了原版 `Main`，停在 `NUMA_NODE_RELATIONSHIP.getFieldList()`。详见[实跑与验证](STRUCTURE_ARRAY.md)。

## 结构体数组的条件读取（v1046）

已接入 `Structure.conditionalAutoRead()`。6 次无账号运行中，5 次到达 `Structure.toArray(int)`，1 次在进入 `Main` 前退出。详见[实跑与验证](CONDITIONAL_READ.md)。

## 处理器关系与字符串常量（v1045）

已接入 4 个原始 JNA 方法并核对字符串常量。6 次无账号实跑中，5 次到达 `Structure.conditionalAutoRead()`，1 次在进入 `Main` 前退出。详见[实跑与验证](PROCESSOR_RELATIONSHIP.md)。

## 指针共享与继承方法的批量翻译（v1044）

已接入 `Pointer.share(long)`。6 次无账号服务端运行中，5 次到达 `PROCESSOR_RELATIONSHIP.read()`，1 次在进入 `Main` 前退出。批量翻译器已为下一步生成 4 个方法的汇编。详见[实跑与验证](POINTER_SHARE.md)。

## 处理器组构造器与指针共享（v1043）

已接入 `GROUP_AFFINITY(Pointer)` 并核对数组字段写入。6 次无账号服务端运行中，5 次到达 `Pointer.share(long)`，1 次在进入 `Main` 前退出。详见[实跑与验证](GROUP_AFFINITY.md)。

## Windows 处理器查询与原版重试（v1042）

6 次无账号服务端运行均按系统返回长度重试成功，随后停在 `GROUP_AFFINITY(Pointer)`。详见[汇编入口与验证范围](PROCESSOR_RETRY.md)。

## 无参构造器与 Windows 处理器查询（v1041）

批量工具已支持单独接入构造器。6 次无账号服务端运行均越过 `DWORDByReference()`，停在 `GetLogicalProcessorInformationEx`。详见[实跑记录与 Windows 对照](PROCESSOR_QUERY.md)。

## 处理器查询参数与服务端启动阶段（v1040）

接入 `DWORDByReference.setValue()`，修正启动阶段判定。8 次无账号运行都进入原版服务端 `Main`，两次独立跟踪确认下一处停止位置为无参构造器。详见[运行与对照记录](DWORD_REFERENCE.md)。

## Windows 版本检查与处理器计数（v1039）

接入 Windows 处理器计数依赖和 `PointerType.setPointer()`，并修复缺少应用清单导致的版本误判。最终程序 6 次运行中，5 次停在 `DWORDByReference.setValue()`，1 次在进入 `Main` 前退出。详见[对照测试和实跑记录](PROCESSOR_COUNTS.md)。

## 处理器查询函数与 Windows 处理器计数（v1038）

6 次无账号服务端实跑均越过 7 处动态调用，停在 `WindowsCentralProcessor.initProcessorCounts()`。下一批 33 个方法已完成汇编核对，仍缺 43 个链接符号。详见[实际启动与后续依赖](PROCESSOR_SUPPLIERS.md)。

## JNA 原生值转换与处理器信息初始化（v1037）

6 次无账号服务端实跑均越过 `NativeMappedConverter.fromNative()`，停在 OSHI 处理器构造器的第一处动态调用。7 个查询函数及 167 个相关原始方法已完成候选编译，仍待接入服务端。详见[运行记录与验证范围](JNA_NATIVE_MAPPED.md)。

## JNA 指针取值与继承调用（v1036）

7 次无账号服务端启动中，6 次进入原版 `Main`，执行汇编 `getInt` 后停在 `NativeMappedConverter.fromNative()`。另 1 次在类定义时提前退出。详见[指针取值与继承调用](JNA_VALUE_DISPATCH.md)。

## JNA 标量读取（v1035）

接入 7 个汇编读取器及其 14 个原始 Java 调用方法。6 次无账号启动均停在 `Pointer.getValue()`，尚未调用新增读取器。详见[原生测试、启动记录与剩余依赖](JNA_SCALAR_LOAD.md)。

## JNA 结构体读取（v1034）

接入 `Structure.read()` 等 4 个方法。7 次无账号启动中，1 次在进入 `Main` 前退出，随后 6 次都在 `Pointer.getValue()` 停下。详见[调用点核对、启动记录与下一批依赖](JNA_STRUCTURE_READ.md)。

## JNA 布尔值转换（v1033）

接入原始 `W32APITypeMapper$2.fromNative()`。6 次无账号启动均越过该转换，停在 `Structure.read()`。详见[返回分支、分派表与启动记录](JNA_BOOLEAN_RETURN.md)。

## JNA Windows 版本检查（v1032）

6 次无账号启动均通过汇编 `VerifyVersionInfoW` 调用，随后停在 `W32APITypeMapper$2.fromNative()`。详见[实际调用、系统对照及并发测试](JNA_INVOKE_INT.md)。

## JNA 接口方法与类字面量（v1031）

批量接入 3 个 `nativeType()` 实现。6 次无账号运行都停在 `Native.invokeInt()`，独立观察定位到 Windows 版本检查。详见[类常量核对、启动结果与原生调用来源](JNA_CLASS_RETURNS.md)。

## JNA 结构体指针与分派表（v1030）

修正同一方法同时出现在待替换清单和既有分派表时的处理。6 次无账号运行均越过 `Structure.getPointer()`，停在 `W32APITypeMapper$2.nativeType()`。详见[分派表校验、实际运行与跨盘构建](JNA_STRUCTURE_POINTER.md)。

## JNA 基本类型数组读写（v1029）

接入 28 个 Java 方法和 14 个汇编读写入口。6 次无账号运行均完成 256 字节的字符数组写入，随后停在 `Structure.getPointer()`。详见[实际启动、并发读写验证和下一步](JNA_ARRAY_TRANSFER.md)。

## JNA 数值写入与边界检查（v1028）

接入 16 个原版 Java 方法和 7 个汇编写入入口。7 次运行中，6 次进入 `Main`，每次完成 5 次整数写入后停在字符数组写入。另 1 次在定义类时提前退出。详见[实际写入、并发测试和两种退出路径](JNA_SCALAR_STORE.md)。

## JNA 类型转换与嵌套调用（v1027）

编译器沿接口实现中的虚方法调用找到第 5 个依赖方法。链接这批方法后，6 次无账号运行都进入原版 `Main`，停在 `Memory.setInt()`。详见[调用目标、运行记录和下一批依赖](JNA_MAPPED_CONVERTER.md)。

## JNA 集合方法与接口分派（v1026）

从 3 个直接依赖扩展到 9 个方法并链接后，6 次无账号运行都停在 `NativeMappedConverter.toNative()`。下一批 4 个方法已生成汇编，还缺 2 个分派入口。详见[工厂方法、共享调用点与运行结果](JNA_STRUCTURE_SET.md)。

## JNA 结构体写入与调用分派（v1025）

链接 `Structure.write()` 及其 8 个依赖后，6 次无账号运行都进入了原版 `Main`，停在 `Structure$2.initialValue()`。下一批 3 个方法已生成汇编，尚待链接。详见[运行结果与分派表验证](JNA_STRUCTURE_WRITE.md)。

## JNA 的 64 位原生返回值（v1024）

汇编运行时已接入 `Kernel32.VerSetConditionMask`。七次无账号运行中，六次停在 `Structure.write()`，一次在进入 `Main` 前退出。详见[系统调用、两种退出路径和下一批方法](JNA_INVOKE_LONG.md)。

## JNA 类型转换器与接口分派（v1023）

三个类型转换器方法已链接。六次无账号运行都停在 `Native.invokeLong`，两次独立诊断确认请求的是 `kernel32` 的 `VerSetConditionMask`。详见[接口分派、实际运行与下一处原生调用](JNA_CONVERTERS.md)。

## JNA 函数查找与类型转换（v1022）

已接入 `NativeLibrary.getFunction` 及两条异常处理记录。六次运行均到达 JNA 的 `DefaultTypeMapper.getToNativeConverter`。详见[异常表、接口分派与原版入口验证](JNA_FUNCTION.md)。

## 隐藏类初始化与 JNA 函数查找（v1021）

六次无账号运行均停在 `NativeLibrary.getFunction`。两次独立诊断确认此前缺少的隐藏类已初始化。详见[参数类型校验、启动结果和下一步](JNA_TYPED_LAMBDA.md)。

## JNA 调用与隐藏类定义（v1020）

六次无账号运行均越过此前的 JNA 调用停点。独立诊断定位到一份尚无匹配模板的 `LambdaForm$MH` 类文件。详见[依赖补齐与原版入口验证](JNA_HANDLER.md)。

## 内置类加载器的数组查找（v1019）

六次无账号运行均完成了 `Kernel32` 代理初始化，随后停在 JNA 的 `Library$Handler.invoke`。详见[汇编查找逻辑、实跑结果与后续候选方法](BUILTIN_ARRAY_LOOKUP.md)。

## Kernel32 代理定义与数组类查找（v1018）

六次无账号运行均已定义代理类。两次独立诊断将初始化失败定位到 `ReadFile` 参数中的 `byte[]` 类型查找。详见[生成代码、原始接口和运行验证](KERNEL32_PROXY.md)。

## JNA 符号查找与 Kernel32 代理（v1017）

六次无账号启动都越过了主线程和清理线程的两个停点，成功查找系统函数。运行时接着尝试定义 `Kernel32` 动态代理类。详见[汇编实现、代理编译准备和验证范围](JNA_SYMBOL_LOOKUP.md)。

## JNA 系统库与多线程启动诊断（v1016）

六次无账号启动都打开了系统库，并在退出时回收引用。主线程和清理线程缺失的方法已合并成下一批编译请求。详见[汇编实现和验证范围](JNA_SYSTEM_LIBRARY.md)。

## JNA 类型转换注册与两条启动诊断（v1015）

六次无账号启动均越过类型转换注册。主线程和进程首条诊断指向不同的方法。详见[调用验证、诊断来源和未完成项](JNA_TYPE_MAPPER.md)。

## JNA 指针清零与虚调用入口（v1014）

六次无账号启动均越过了 `Pointer.clear(long)`，随后停在 Windows 类型转换注册。详见[汇编调用路径与运行记录](JNA_POINTER.md)。

## JNA 清理注册与虚调用依赖（v1013）

翻译器从直接依赖中找到了两个额外的虚方法实现。六次无账号启动中，五次越过 `Cleaner.register`，一次在进入主方法前退出。详见[原版方法编译、分派验证及下一处调用](JNA_CLEANER.md)。

## JNA 原生内存（v1012）

汇编实现已接入 JNA 的分配、释放和填充入口。六次无账号启动都越过了内存分配，随后停在 `Cleaner.register`。详见[内存管理与清理回调验证](JNA_MEMORY.md)。

## JNA 字段顺序注解代理（v1011）

修复静态方法句柄签名和跨目标文件的接口分派后，六次独立启动都完成了 `Structure.FieldOrder` 代理初始化，随后停在 `Native.malloc(long)`。详见[三版程序的验证记录与原始调用点](JNA_FIELD_ORDER.md)。

## NativeMapped 接口与类字面量（v1010）

三个 `nativeType()` 实现覆盖了整张接口表的 207 条记录。六次普通启动均进入原版主方法，另行定位到 `Structure.FieldOrder` 的动态代理尚未接入。详见[接口验证与代理请求](JNA_NATIVE_MAPPED_TYPES.md)。

## JNA 整数赋值与虚调用批量翻译（v1009）

一次链接接入了 45 个原版方法。六次独立启动均越过 `IntegerType.setValue(long)`，停在 `IntegerType.nativeType()`。详见[虚调用批量翻译与链接验证](JNA_INTEGER_VALUES.md)。

## JNA 整数构造函数与反射入口（v1008）

52 个原版构造函数及其反射入口已接入汇编程序。六次独立启动均越过 `WinDef.DWORD()` 的旧诊断，停在 `IntegerType.setValue(long)`。详见[批量翻译与反射验证](JNA_INTEGER_CONSTRUCTORS.md)。

## JNA 默认值与构造函数诊断（v1007）

原版 `NativeMappedConverter.defaultValue()` 已接入汇编程序。启动时最早报告的错误指向 `WinDef.DWORD()`，其原始字节码已单独翻译，待链接。详见[虚调用验证与构造函数定位](JNA_MAPPED_DEFAULT.md)。

## JNA 结构体与直接父类调用（v1006）

自研后端新增 44 个原版依赖方法。六次无账号启动均越过 `Structure.setStringEncoding`，停在 `NativeMappedConverter.defaultValue`。后者已在独立验证中生成汇编，尚未链接到这次运行的程序。详见[结构体调用与启动验证](JNA_STRUCTURE.md)。

## JNA 初始化与原版结构体依赖（v1005）

六次无账号服务端启动中，五次进入 JNA 初始化后停在 `Structure.setStringEncoding`，一次在主方法前的类定义阶段退出。另有 43 个原版方法已翻译，待链接。详见[初始化和调用分派验证](JNA_INIT_IDS.md)。

## Windows 文件删除与 JNA 初始化依赖（v1004）

六次无账号服务端启动均生成延后清理标记，随后停在 `Native.initIDs`。已批量翻译 73 个相关原版方法，尚未链接。详见[文件删除与批量翻译验证](WINDOWS_FILE_DELETE.md)。

## JNA 临时库加载（v1003）

六次独立的无账号服务端启动均通过 JNA 临时库加载，随后停在 `WinNTFileSystem.delete0`。两个 ABI 查询入口已单独验证。详见[加载范围与验证记录](JNA_DISPATCH.md)。

## 普通文件输出（v1002）

六次无账号服务端启动都写出了与锁定原包逐字节一致的 JNA 临时库，随后停在库加载阶段。详见[文件写入与退出位置验证](FILE_OUTPUT_REGULAR.md)。

## 独占创建文件（v1001）

五次独立运行在隔离目录创建了空文件，随后停在 `FileOutputStream.open0`。一次更早停在动态类定义。详见[文件与异常路径验证](WINDOWS_FILE_EXCLUSIVE.md)。

## Windows 创建目录（v1000）

六次无账号启动都创建了隔离的 JNA 子目录，下一处缺失方法为 `createFileExclusively0`。详见[汇编实现与原版运行结果](WINDOWS_FILE_MKDIR.md)。

## JNA 文件名过滤器（v999）

已链接原始 `Native$5.accept`，每次开发启动使用独立的临时目录。五次运行停在创建目录，一次更早停在动态类定义。详见[分派地址和启动结果](JNA_FILE_FILTER.md)。

## Windows 目录枚举（v998）

汇编运行时已接入 `WinNTFileSystem.list0`。六次无账号服务端运行都停在 JNA 文件名过滤器，尚未进入世界。详见[目录枚举与实际启动结果](WINDOWS_FILE_LIST.md)。

## JNA 结构体对齐（v997）

已批量接入两个原始方法。六次独立运行中，五次在创建 Windows 处理器时遇到 `WinNTFileSystem.list0`，一次在进入主方法前停在动态类定义。详见[批量接入与两条启动路径](STRUCTURE_ALIGNMENT.md)。

## 处理器和内存查询（v996）

原版服务端已链接 `getProcessor()` 和 `getMemory()`。六次独立运行均进入 Windows 处理器创建流程，首个缺失方法是 JNA 的 `Structure.setAlignType(int)`。详见[处理器查询与字段验证](PROCESSOR_GETTERS.md)。

## 接入硬件工厂（v995）

原版服务端已接入四个捕获当前对象的工厂及 88 个原始方法。六次独立运行均越过之前的构造方法，停在调用 `HardwareAbstractionLayer.getProcessor()` 的位置。详见[服务端链接与首次处理器查询](HARDWARE_LINK.md)。

## 硬件工厂的虚方法调用（v994）

四个捕获当前对象的工厂已通过独立原生测试。七个平台的 28 个原始方法均被实际调用，底层构造方法使用测试替身。服务端入口沿用上轮结果。详见[工厂翻译与验证范围](HARDWARE_FACTORIES.md)。

## 硬件抽象层初始化（v993）

原版服务端已接入硬件查询及其缓存方法。当前停在第一个捕获当前对象的工厂调用。详见[接口分派、两次链接与后续工作](HARDWARE_GETTER.md)。

## 进入硬件信息查询（v992）

服务端已经接入 `Memoizer` 的无捕获工厂。6 次 `nogui` 运行都停在 `SystemInfo.getHardware()` 的调用处。目标方法已翻译，仍需接入接口调用并重新链接。详见[启动验证与下一处调用](SUPPLIER_LINK.md)。

## 服务端启动中的长整数装箱（v991）

已从原始调用生成 `Supplier<Long>` 的汇编适配器，并以受控被调函数验证 64 位返回值和异常路径。服务端尚未链接这批对象。详见[长整数装箱的生成与验证](LONG_SUPPLIER.md)。

## 原版服务端的帮助与正常启动路径（v990）

原版服务端的帮助命令已能正常返回。传入 `nogui` 后，最新程序 6 次运行中有 5 次停在 OSHI 的 `Memoizer` 初始化，另 1 次在主类初始化完成前退出。详见[原版服务端参数与启动验证](SERVER_NOGUI.md)。

## 断词器复制与文本设置（v989）

沿嵌套分派表批量翻译了 31 个原版方法。最终程序的 8 次测试中，7 次运行到帮助文本排版时请求 `BreakIterator.first()`，另 1 次在进入主方法前退出。
详见[两批代码的接入与运行结果](ITERATOR_CLONE.md)。

## 断词资源读取、规则校验与缓存创建（v988）

接入断词资源初始化与读取逻辑后，原版服务端运行到了规则校验。补入校验方法后，8 次独立运行均在创建断词器缓存时调用了尚未接入的 `RuleBasedBreakIterator.clone()`。
详见[两份程序的启动结果与验证范围](RESOURCE_ACTION.md)。

## 区域数据加载与断词资源类初始化（v987）

合并区域数据类定义和动态类模板后，8 次独立运行都进入了原版服务端主方法，在请求初始化断词资源类时退出。
下一批 11 个原版方法及其资源读取操作已通过汇编验证，尚未链接。详见[实际启动结果与候选代码](LOCALE_INITIALIZATION.md)。

## 整数转换和区域数据类加载（v986）

接入整数转换后，运行时在定义 JDK 区域数据类时退出。补齐类定义后，八次服务端测试中有五次请求初始化断词资源类，三次在主方法前退出。
详见[两份程序的启动结果和类加载验证](NUMBER_PROVIDER.md)。

## Gson 数值读取与动态类调用验证（v985）

八次无账号服务端测试中，七次从类型判断推进到整数转换，一次在主方法前退出。
详见[整数转换停点、动态类请求和链接结果](JSON_VALUES.md)。

## Gson 标记读取与生成类的方法分派（v984）

八次无账号启动中，七次越过 `JsonReader.peek()`，回到原版代码后停在 JSON 类型判断。
一次在主方法前退出。详见[原版调用位置、分派表与独立诊断结果](GSON_TOKENS.md)。

## Gson 元素读取与构造器依赖（v983）

八次无账号启动中，六次进入原版主方法并停在 `JsonReader.peek()`，两次停在主方法前的动态类定义。
详见[启动结果、构造器补全和下一个调用点](JSON_ELEMENT.md)。

## Gson 读取方法与动态类联合链接（v982）

合并原版读取方法与两组动态类后，八次无账号服务端启动都进入了原版主方法，
随后在调用 `TypeAdapters$28.read` 时退出。详见[运行结果与链接验证](READER_FLOW.md)。

## Gson 适配器赋值与 JSON 读取（v981）

接入原版 `FutureTypeAdapter.setDelegate` 后，八次无账号启动中四次停在 `TypeAdapter.read`，
四次停在动态类定义。详见[实际启动与两组候选对象](GSON_DELEGATE.md)。

## Gson 类型适配器与服务端启动（v980）

接入 12 个原版适配器工厂及依赖。八次无账号启动中，三次进入原版服务端主方法并停在
`FutureTypeAdapter.setDelegate`，五次停在动态类定义。详见[启动记录与两条待验证路径](GSON_ADAPTERS.md)。

## Gson 类型查找与原版分派表（v979）

四个 Gson 方法已接入汇编程序。八次无账号启动中，四次进入原版服务端主方法并停在
`TypeAdapters$34.create`，另外四次停在动态类定义。详见[启动回执与待接入方法](GSON_LOOKUP.md)。

## 验签数据更新与 Gson 类型查找（v978）

分派扫描器从上次停点找到 16 个相关方法，均已接入服务端汇编镜像。八次常规启动中，两次进入主方法并停在
`TypeToken.hashCode()`，其余六次停在动态类定义。详见[分派扫描与启动验证](SIGNATURE_UPDATE.md)。

## RSA 验签初始化与服务端启动（v977）

服务端汇编镜像接入了验签初始化相关的 17 个方法。六次启动中，三次进入原版主方法并停在
`RSASignature.engineUpdate`，其余三次停在动态类定义。详见[启动记录与分派目标的批量翻译](SIGNATURE_VERIFICATION.md)。

## RSA 签名构造器与服务端启动（v976）

服务端汇编镜像已接入 13 个子类构造器和共用的父类构造器。进入主方法的进程停在
`RSASignature.engineInitVerify`，其余进程停在动态类定义。详见[构造器链接与启动记录](FORWARDING_CONSTRUCTORS.md)。

## SHA-384 类初始化与服务端启动（v975）

服务端汇编镜像已接入两个类的 20 个方法。六次测试中一次进入原版主方法，停在
`SHA384withRSA` 构造器，其余五次停在动态类定义。详见[链接与启动验证](SHA384_INITIALIZATION.md)。

## 静态引用原子更新与启动堆用量（v974）

服务端汇编入口已接入静态字段的 `VarHandle.compareAndSet`。扩大开发入口的堆后，六次启动中两次进入
原版主方法并停在 SHA-384 类初始化，四次停在动态类定义。两个相关类的 20 个方法已翻译并汇编，
尚未链接。详见[调用适配、内存用量与启动验证](STATIC_VARHANDLE_CAS.md)。

## 整数捕获的 Predicate 与服务端启动验证（v973）

原生程序已接入 `DerInputStream` 的 Lambda 工厂。六次启动中，三次进入原版主方法并停在
`VarHandle.compareAndSet`，三次停在动态类定义。详见[调用点与链接复核](INT_CAPTURE_PREDICATE.md)。

## Netty 日志分派与下一处动态调用（v972）

2 次启动越过 Netty 日志调用并停在 JDK 的 Lambda 工厂，另 4 次停在动态类定义。
候选 Lambda 已汇编，等待接入。详见[启动验证与候选代码](NETTY_DEBUG_DISPATCH.md)。

## 服务端启动时的 Netty 日志初始化（v971）

6 次独立运行中，5 次进入原版服务端主方法并创建日志对象，随后停在 `debug(String)`。
另一次停在动态类定义。详见[启动记录与诊断表校验](NETTY_LOGGER_STARTUP.md)。

## 核对引用参数顺序（v970）

编译工具从原始字节码推导局部变量和调用参数的位置，逐槽核对生成的汇编。
六次正常运行中，两次进入了原版服务端主方法，四次停在动态类定义。详见[原始字节码与汇编参数检查](LOOKUP_FLOW_REFERENCE_OPERANDS.md)。

## 按实际模板数量检查链接结果（v969）

来自六次诊断的三组请求已编入程序。两份同样大小、调用位置相同的类文件仍保留不同的参数顺序。
服务端仍在静态初始化阶段停止。详见[链接结果与参数顺序检查](LOOKUP_FLOW_LINK_PLAN.md)。

## 从请求清单自动编译 LambdaForm（v968）

同一构建入口已完成两种新模板的准备、翻译和汇编，并将结果交给后续链接步骤。
服务端仍在初始化阶段停止。详见[自动编译流程及实际启动记录](LOOKUP_FLOW_COMPILATION.md)。

## 批量汇编和独立对象比对（v967）

两种同长度的 `Species_LLL` 模板已经编入本版程序，前三批模板也能用同一流程重建。
服务端仍在静态初始化阶段停止。详见[汇编检查与实际启动记录](LOOKUP_FLOW_ASSEMBLY.md)。

## 从字节码提取 LambdaForm 调用记录（v966）

编译器自动识别重复使用的常量池条目，并在链接后核对新旧调用地址。
本轮新增的两个模板均已编入汇编程序。服务端仍在静态初始化阶段停止。
详见[调用记录生成与实际启动结果](LOOKUP_FLOW_CALL_PLAN.md)。

## 连续翻译隐藏类与旧调用验证（v965）

引用参数和数组展开两份模板已经编入当前镜像，前一批的调用也在新程序中通过了核对。
三次正常运行都创建了空日志，仍未完成服务端入口类的静态初始化。
详见[类文件、调用记录与实际启动结果](LOOKUP_FLOW_HISTORY.md)。

## RandomAccessFile 普通文件读写打开（v964）

3 次正常启动中有 2 次创建了空的 `logs/latest.log`，另一次在创建日志目录前停止。
三次都在动态类定义处退出，尚未完成服务端 `Main` 的静态初始化。
详见[打开模式、汇编验证与下一次类请求](RAF_REGULAR_OPEN.md)。

## Windows 目录创建与日志文件打开（v963）

原版服务端启动流程已调用新增的 `CreateDirectory0` 汇编实现。6 次正常运行中有 5 次创建了 `logs`，
另一次在类定义处停止。独立诊断确认文件服务拒绝了读写打开模式。
详见[目录创建、原生调用及停止位置](WINDOWS_NIO_CREATE_DIRECTORY.md)。

## 隐藏类批量翻译与目录创建停点（v962）

两组 `LambdaForm$MH` 一同接入汇编程序。5 次免登录运行均越过上一轮的类定义停点，在服务端
`Main` 静态初始化期间停在尚未实现的 `WindowsNativeDispatcher.CreateDirectory0`。
详见[调用位置与映像验证](BOUND_METHOD_HANDLE_SPECIES.md#v962-的两组隐藏类与目录创建)。

## 动态类的长整数返回值（v961）

已将读取 `Species_LI` 整数和引用字段的隐藏类编入汇编程序。5 次免登录运行均在游戏 Main 前的类定义处停止。
独立诊断捕获了两种不同的隐藏类请求，详见[长整数调用与运行结果](BOUND_METHOD_HANDLE_SPECIES.md#v961-的长整数返回值与启动结果)。

## 动态生成类的字段查询（v960）

`Species_LI` 的三个字段已接入查询。三次免登录运行均完成该类初始化，随后停在类定义。
独立诊断定位到一个尚未接入的返回 long 的隐藏类。
详见[字段解析与启动结果](BOUND_METHOD_HANDLE_SPECIES.md#v960-的字段解析和启动结果)。

## 两种隐藏类接入启动映像（v959）

两种模板已链接。三次免登录运行中，两次停在成员解析，一次停在类定义。游戏 Main 尚未进入。
独立诊断确认 `Species_LI` 的实例字段读取超出原始类查询范围。
详见[运行记录和字段解析边界](BOUND_METHOD_HANDLE_SPECIES.md#v959-的三次免登录运行)。

## 两种隐藏类的运行时元数据（v958）

类和字段元数据已生成并完成独立汇编。46 个候选对象通过符号检查，尚未链接到实际启动映像。
详见[验证范围和剩余工作](BOUND_METHOD_HANDLE_SPECIES.md#v958-类和字段元数据)。

## 隐藏类目录与已有签名（v957）

候选对象已包含两个新模板和相应的类型表。新旧调用签名及隐藏类目录均已在目标文件中核对。
实际启动映像仍为 v954，尚未装入这些对象。详见[运行时表和旧签名](BOUND_METHOD_HANDLE_SPECIES.md#v957-运行时表和旧签名)。

## 两种隐藏类的联合编译（v956）

两种 `LambdaForm` 已分配独立编号，生成 32 个方法的汇编并通过受控原生检查。
该阶段保留 v954 的实际启动映像。
详见[联合编译与验证范围](BOUND_METHOD_HANDLE_SPECIES.md#v956-两种隐藏类的联合编译)。

## 返回对象引用的静态方法句柄（v955）

两种隐藏类的原始请求均已复核。自研后端已为返回引用的 `LambdaForm$DMH` 生成汇编，
受控执行验证了完整指针、参数和异常状态。新代码尚待接入 v954 启动映像，另一种
`LambdaForm$MH` 已通过来源检查。详见[输入与执行范围](BOUND_METHOD_HANDLE_SPECIES.md)。

## 带名 Species 在原版入口完成定义和初始化（v954）

三次无账号启动均确认 `BoundMethodHandle$Species_LI` 已完成定义和初始化，17 个既有代理类也全部通过检查。
程序仍在 `defineClass0` 请求处退出，尚未进入主菜单。独立诊断复跑发现两种缺失的隐藏类，
分别是 `LambdaForm$DMH` 和 `LambdaForm$MH`。详见[运行时接入和复跑记录](BOUND_METHOD_HANDLE_SPECIES.md)。

## 带名 Species 的汇编翻译与隔离执行（v953）

自研后端已翻译原始 `BoundMethodHandle$Species_LI` 的全部九个方法。
隔离测试执行了生成的汇编，核对了八个实例字段的地址、六种调用的实参、异常位置和显式回收。
父类构造器、变换助手及方法句柄的最终调用使用测试替身。当前启动映像仍为 v951。
详见[带名 Species 的来源、布局与测试边界](BOUND_METHOD_HANDLE_SPECIES.md)。

## DMH long 返回整图接入与下一 Species 请求（v951／v952）

原始 DMH long 返回代码接入983对象映像。70个变更对象、完整命名重定位闭包、155段引用根、
Class目录、BSS及8份完整签名键完成实际PE核对；5项只读故障拒绝和85模板／680槽容量复核通过。
原版入口自然退出70，仍为kind20／UID47313／PC57、System111／Main000；17个既有具名类及完整VM报告通过。
一次独立采集确认新DMH类已定义并初始化，下一请求为2697字节的带名 `BoundMethodHandle$Species_LI`，
含9个方法、混合引用／int字段和NULL ClassData。离线整理器的NULL假设已修正，未重跑采集。
新增编译器历史来源核验及12项回归，448项当前输入与3份旧源码快照分别校验，不改写旧回执或冒充全图重编译。
完整原版、主菜单、世界、Vulkan与游戏内多核／GPU／内存收益均未验收。
详见[静态方法句柄的 long 返回](DMH_STATIC_LONG_RESULT.md)。

## 原始 DMH long 返回：汇编构建、执行与元数据接入（v948／v951）

新构建的自研编译器通过113项相关回归；原始900字节 Classfile 的8个身份、16个方法完成
实际／对照发射及独立 COFF 构建。520项原始代码受控汇编执行、23项支持来源检查及16项接入检查通过。
23组基础元数据／容量配对构建和11个成员、查询、常量池、引用根及帧目录使用方的来源核对完成。
修正旧批次字段混入新候选的问题并复跑，原有隐藏类和具名类身份保持；旧候选没有接入实际游戏图。
完整链接、PE、原版入口及游戏性能验收仍待完成，当前实际映像继续为 v945。
详见 [静态方法句柄的 long 返回](DMH_STATIC_LONG_RESULT.md)。

## DMH 静态调用 long 返回：来源与后端验证（2026-12-12）

新增独立原始 DMH long 返回来源规则，并将自研后端的精确 J 返回限定在 kind2 静态调用。
3项来源接受、22项拒绝及69项后端测试通过；其中一项测试含152个受控汇编执行用例，
覆盖64位高位、符号位、int／long 参数、入口／方法体及错误传播。MSVC 辅助查询和环境初始化补上无窗口标志。
本轮尚未为该原始 Classfile 完成完整签名键绑定或新游戏映像接入，没有重新执行原版入口。
当前实际映像仍为 v945；主菜单、世界、Vulkan、游戏内性能和启动器完整流程均未验收。
详见 [静态方法句柄的 long 返回](DMH_STATIC_LONG_RESULT.md)。

## 当前推进（v945，long 调用与四份原始输入整图接入）

原始 long 参数请求与三份已准备输入一起，经自研后端生成64个方法并接入981对象映像，84模板／672槽。102项来源与支持绑定、10项批次重放、11项路由、15项签名检查及3360项受控汇编执行通过，其中568项覆盖 long 的64位值和错误传播。76个变更对象的完整PE与重定位闭包、154段根及16项只读故障拒绝通过。

原版入口PID63496自然退出70，仍为kind20／UID47313／PC57，System111／Main000；17个具名类与完整VM报告通过，未推断新方法体执行完成。构建恢复复用已经验证的配对，没有重跑旧游戏观察；离线模块复用不计作游戏优化。完整原版、世界、Vulkan、游戏内多核／GPU／内存收益和启动器完整流程仍未验收。详见 [long 调用与验证范围](MH_LONG_DATAFLOW.md)。

## 当前推进（v943 候选，long 数据流来源检查）

新增独立 Object/int/long 动态类来源规则，按真实 JVM 双槽局部变量、逻辑操作数和引用根处理原始 `invoke(Object,Object,long)Object`。66项槽位、类型与拒绝检查及12项实际来源检查通过；原有 Object/int 规则保持。尚未为该输入生成汇编或执行新游戏映像，64位调用绑定、机器执行与整图接入待完成，当前实际映像仍为v941。完整启动、世界、Vulkan、游戏性能与启动器完整流程仍未验收。详见 [long 数据流检查与范围](MH_LONG_DATAFLOW.md)。

## 当前推进（v941，原始展开类接入与构建视图）

1279字节原始动态类的16个方法接入973对象汇编映像，80模板／640槽；70个变更组件、全部命名重定位与150段引用根完成实际PE核对。31项新输入来源、14项批次来源、32项基础回归、1016项受控汇编及4项只读故障检查通过。416个父图Java符号对象中403个原样保留，13个更新元数据，已有Java过程源码保持。

原版入口PID41664自然退出70，仍停在kind20／UID47313／PC57；17个具名类及完整VM报告通过，System111／Main000，没有据此推断新方法执行完成。八次预先安排的独立采集取得四份不同原始Classfile，三份准备为83模板／664槽候选，825字节的long参数输入仍被拒绝；未重跑观察。新增离线构建视图及9项测试，实际上下文往返一致，按需恢复原符号列表；本机单次上下文读取由约3.61秒降到1.27秒，属于构建开销，未测游戏性能。合并约10.24 GiB重复文件内容。完整游戏、世界、Vulkan、多核与启动器完整流程仍未验收。详见[启动记录](STARTUP_SPREAD_AND_LOGGING.md)和[构建视图](ASSEMBLY_BUILD_VIEWS.md)。

## 当前推进（v938，日志 lambda 整图接入）

原版日志 lambda 实现 UID221430 与一个普通生成类接入971对象汇编映像。72个变更组件完成配对构建和实际PE字节、重定位、调用目标及引用根核对；已有414个Java符号对象中的原过程源码保持，400个对象原样保留。新增成员导入前缀兼容工具的6项测试通过；此前来源测试保留原范围。

本轮原版入口PID47152自然退出70，仍为动态类定义终态kind20／UID47313／PC57；17个具名类和完整VM报告通过，System111／Main000。没有据链接成功推断日志lambda方法体执行。另一个独立采集进程PID59804取得新的1279字节原始Classfile，138+12 Code，与79个现有模板均不同；已通过数组展开来源规则，准备为80模板／640槽候选，尚未接入。两条时间线分别保留。完整游戏、世界、Vulkan、游戏内多核性能及启动器完整流程仍未验收。详见[动态类接入与日志启动](STARTUP_SPREAD_AND_LOGGING.md)。

## 当前推进（v936，动态类接入与日志 lambda 现场）

实际捕获的1259字节Classfile通过既有数组展开规则，16个生成方法接入968对象汇编映像；70个变更组件完成配对汇编与完整PE核对，3491项当前输入复核通过。31项生成来源、14项批次来源、32项基础回归、1000项受控汇编及4项只读故障检查通过。

原版入口的一次实际运行到达LogQueues.getOrCreateQueue的UID221428／PC76，因未接入lambda而自然退出86；System111／Main000。独立只读观察自然退出70、未命中预定目标，其自身完整报告仍为动态类定义终态；不重跑或合并两条时间线，不推断新隐藏类状态和方法体完成。清理约2 GiB重复副本。完整游戏、世界、Vulkan与游戏性能仍未验收，日志lambda候选尚未接入。详见[动态类接入与日志启动](STARTUP_SPREAD_AND_LOGGING.md)。

## 当前推进（v933，原版日志依赖与静态句柄接线）

原版静态句柄编译根发现工具通过35项来源与相关回归，并核对两份真实观察。五个原版日志方法及类状态、分派、字段、异常表和栈信息完成配对汇编，接入966对象图；完整PE、1628项输入和17个具名类的原版入口回归通过。

实际入口仍为System111/Main000，自然退出70；未取得下一份Classfile，也不推断新日志方法体执行完成。完整启动、世界、汇编Vulkan与整游戏性能仍未验收；失败候选和未实现lambda保留明确记录。详见[静态方法句柄缺口与日志启动依赖](STATIC_HANDLE_STARTUP_GAPS.md)。

## 当前推进（v931，完整计划结果核算与四份原始请求接入）

新增无窗口并行采集工具，16个实际进程的10份原始捕获与6份自然未命中结果完整保留；技术错误停止后续调度，元数据冲突改用隔离副本后只继续未完成序号。四份新原始请求的64个方法译成汇编，78模板 / 624槽接入964对象映像。95项新输入来源、14项结果核算来源、6项路由回归、3504项受控原生及16项只读故障拒绝通过；172项既有来源结果保留，未重跑。

真实入口与17个既有具名类回归通过，System 111 / Main 000；Class状态与方法体执行继续分别记录。独立采集自然退出但未取得下一份Classfile；未命中原因尚未证明，继续检查终态和目标写入路径。完整启动、世界、Vulkan与多核性能尚未验收。详见[批量采集结果与原版接入](HIDDEN_OUTCOME_COLLECTION.md)。

## 当前推进（v929，两份原始请求自动接入与部分采集核算）

两份实际类型化/数组展开请求按原始指令流选择已有来源族，32个方法译成汇编，74模板 / 592槽接入956对象映像。52项新输入来源案例、6项路由回归、1584项受控原生及8项只读故障拒绝通过；172项未修改 API 的既有来源证据保留。本次采集五次得到请求、一次自然退出但未命中目标，另外两次未启动；所有已发生结果均保留，没有重跑失败观察补齐。

17个既有具名类与真实入口回归通过，System 111 / Main 000；新增 Class 状态与方法体执行继续分开记录。下一实际请求为1139字节、84+12 Code。完整启动、世界、Vulkan与多核性能尚未验收。详见[自动接入与运行观察](HIDDEN_AUTOMATED_INTAKE.md)。

## 当前推进（v927，实际动态类采集与混合批处理）

新增无窗口多进程采集、完整输入分流及混合来源批处理：八次独立实际采集与上一份真实请求共九项观测，去重为三份类型化调用与一份数组展开 Classfile。两族各自的完整资格、预留、CP 与签名检查保持；64 个方法译成汇编，72 模板 / 576 槽接入 952 对象映像。98 项新来源案例、3344 项新受控原生案例、1000 项旧数组夹具回归与 172 项既有来源案例分别保留范围。

真实原版入口与 17 个既有具名类回归通过，System 111 / Main 000；两个独立观察未见本批新 Class 提交，不声称新方法体已经执行。下一实际请求为 1118 字节、63+12 Code，既有类型化规则已识别，仍需接入。完整启动、世界、Vulkan 与多核性能尚未验收。详见[动态类采集与混合批处理](HIDDEN_MIXED_BATCH.md)。

## 当前推进（v925，数组展开与原版静态调用整图接入）

原始 136+12 Code 数组展开请求已通过自研后端生成汇编；Object[] 保留原版数组身份，静态检查直接绑定已选入的原版 Java 方法，不用替身实现。新增 16 个生成方法接入 944 对象映像，70 个改动组件及完整重定位闭包通过核对。68 项新来源案例、1000 项受控原生案例及 172 项既有来源回归分别保留范围。

17 个既有具名类与完整 VM 报告通过，System 111 / Main 000。同进程首错观察到 Class116295 已定义并初始化；独立方法体观察未命中，不据此声称展开方法执行完成。新的实际 1176 字节、102+12 Code 请求已被既有通用翻译器识别，下一步继续自动准备与接入。完整原版、世界、Vulkan 与多核性能仍未验收。详见[数组展开与原版静态调用](HIDDEN_SPREAD_ORIGINAL_CALLS.md)。

## 当前推进（v923，容量绑定批处理接入 67 模板实际银行）

512 模板的实际汇编能力已通过独立证据绑定接入准备、预留、合并、完整重放和数据银行；既有入口默认 64 及所有结构步长保持不变。四份实际原始变体的 64 个方法译成汇编，67 模板 / 536 槽接入 942 对象映像，76 变更组件完成 COFF/PE、重定位和代际核对；397 个父图 Java 符号对象中的原过程保持。19 项容量绑定来源、48 项实际 Code 来源、2528 项受控原生及 172 项耦合/既有来源案例分别保留验证边界。

17 个保留具名类及完整 VM 报告通过，System 111 / Main 000。只读首错观察中新 Class116263 已定义和初始化，不据此声称其入口方法执行。新的实际 1259 字节、136+12 Code 数组展开请求与先前保留未覆盖项相同；下一步补齐原版静态检查与 Object[] 的严格来源/绑定。完整游戏、世界、Vulkan 与多核性能尚未验收。详见[容量绑定批处理](HIDDEN_CAPACITY_BOUND_BATCH.md)。

## 当前推进（v921，1176 字节原始变体整图接入）

v920 候选的 102+12 Code 原始变体已接入 934 对象映像，8 个隐藏 Class、16 个 Java 方法保持各自原始 Code/CP/PC 和引用图来源。70 个组件、132 个根区和 6 个 epoch 物理消费者完成完整 COFF/PE、私有重定位和代际校验；396 个父图 Java 符号对象中，383 个原样保留，13 个仅重组有来源约束的元数据，Java 过程不变。63 模板 / 504 槽已经实际链接，512 模板汇编校验内核另做新映像绑定；PE 导出集合未扩大。

17 个既有具名类、完整 VM 报告和四项只读故障拒绝通过；保留该原始变体的 12 项来源与 776 项受控原生案例，另有 172 项本轮来源案例。System 111 / Main 000；同进程首错观察中新增八个 Class 尚未定义，不据此声称其方法体执行。下一份实际请求又是一份不同的 1139 字节、84+12 Code 变体，严格来源核对通过。未推断运行间差异原因，完整游戏、世界、Vulkan 与多核性能仍未验收。详见[整图接入与下一缺口](HIDDEN_ORIGINAL_TYPED_INTEGRATION.md)。

## 当前推进（v919，真实汇编内核扩容与入口回归）

HDCP6 原生校验内核从 64 个模板上限扩至 512，4096 槽上限、所有 64 字节结构步长、策略检查及其他汇编过程保持不变。独立配对 COFF、完整变更对象的 PE 物化与重定位闭包、12 项来源测试和 44 项受控原生容量案例通过；932 对象图仅替换一个原生对象，Java 身份、代码、epoch 与根区不变。实际数据银行仍为 62 模板 / 496 槽，现有准备入口的 64 模板规划门槛尚未扩大，不把合成容量案例写成完整游戏或 512 份真实 Class 已接入。

原版汇编入口的 17 个既有具名类与 VM 报告回归通过，System 111 / Main 000。独立同进程采集观察到保留模板 61 的 Class116247 初始化完成，另捕获 1176 字节、102+12 Code 的新原始请求并通过严格类型化来源核对；未认定其方法体已执行，也未把运行间差异归因为扩容。完整启动、世界、Vulkan 与多核性能仍待完成。详见[汇编容量与验证范围](HIDDEN_TEMPLATE_CAPACITY.md)。

## 当前推进（v918，多来源隐藏类整图接入）

两份原始变体逐组接入成员、五组查询、CP、帧与独立根区；42 个耦合组件配对汇编，完整 72 组件进入 932 对象映像，COFF/PE、私有重定位、六个 epoch 消费者及八项只读故障拒绝通过。26 项新增耦合来源测试通过，保留 1232 项受控原生案例。全部父图 Java 过程来源保持，32 个方法按各自原始 Classfile 和编译器谱系记录；未使用 JVM 回退。

原版入口的 17 个旧具名代理和完整 VM 报告通过，System 111 / Main 000；新增两个模板在同进程首错观察中均未定义。下一份实际请求是另一份 1139 字节、84+12 Code 的原始变体，入口 Code/成员序列与已接入来源不同，未做错误别名或推断其上游差异原因。完整游戏、世界、Vulkan 与多核性能未验收。详细范围见[批处理与整图接入](HIDDEN_VARIANT_BATCH.md)。

## 当前推进（v917 候选，实际隐藏变体批处理）

新增长期批处理准备、运行时投影和整图尺寸工具。来自同一 v916 映像的实际请求去重为两份不同原始 Classfile，分别保留两个与五个调用及各自字段来源；32 个方法由当前自研后端双路生成，四个 Code/支持对象和 23 个元数据组件完成成对汇编。59 项来源案例、1232 项新受控原生案例通过。所有旧身份和汇编过程保持，捕获父图与参数未重写。

62 模板、496 槽及 27 组件仍是候选，成员、查询、CP、帧、JRT 与整图闭包接入待完成，当前实际图仍为 v916。另两次采集实际观察到旧模板 59 初始化 Class116231，不据此推断新批次执行。完整游戏、世界、Vulkan 与多核性能未验收。详见[批处理与验证范围](HIDDEN_VARIANT_BATCH.md)。

## 当前推进（v916，隐藏模板链接与跨进程请求差异）

六参数引用返回模板接入 928 对象映像，70 个变更组件及六个 epoch 消费者完成完整 COFF/PE、重定位和代际核对。原版入口重跑后，17 个旧具名代理及完整 VM 报告仍通过；新增模板的八个预留 Class 在本次观察中均未定义，未推断其方法体已经执行。193 项本轮来源案例及三项只读 PE 故障拒绝通过。

当前请求是另一份 1081 字节、45+12 字节 Code 的原始隐藏类。独立对照也证明同一个 v914 EXE 能产生不同请求，故下一步需覆盖同族动态变体，具体上游差异原因尚未定位。System 111 / Main 000；完整原版、世界、Vulkan 游戏渲染与多核性能仍未完成。详见[实际映像与请求差异](REFERENCE_TEMPLATE_IMAGE.md)。

## 当前推进（v915 候选，六参数引用返回隐藏类）

原版真实请求的两个方法保留完整 78 字节 Code，八个候选槽经当前自研后端双路生成与成对汇编。12 项来源案例、648 项受控原生案例通过，核对四次原始调用、中间引用和最终返回；新增长期构建视图工具，只去除同一证据引用的重复出现，9 项案例确认仍拒绝不同观测和原始参数变化。

当前实际映像仍是 v914 的 926 对象、17 个具名代理，System 111 / Main 000。60 模板、480 槽是候选容量，尚未接入原版图，不等于游戏启动或性能完成。详见[引用返回隐藏类的验证边界](REFERENCE_RETURN_COMPOSITION.md)。

## 当前推进（v914，PluginAttribute 原始代理接入）

原始代理的 19 个方法、889 字节 Code、50 条异常表记录和 16 个静态 Method 字段经当前自研后端双路生成与成对汇编，接入 926 对象实际映像。100 个变更组件完成完整 COFF/PE 与重定位闭包核对；全部 17 个具名代理已在原版汇编入口中定义并初始化，完整 VM 报告及 193 项来源案例通过。原有 Java 方法过程与隐藏模板保持。

下一真实边界为已有 Code 的 ClassDefiner 调用者 UID47313 所发起的隐藏类请求。原始 Classfile 与全部 59 个旧模板逐一比较均不相等；六个 Object 参数、Object 返回的完整 78 字节 Code 已通过现有共享数据流来源资格，尚未接入。System 111 / Main 000；完整游戏、世界、Vulkan 游戏渲染与多核性能验收仍未完成。详见 [PluginAttribute 接入与下一隐藏类](PLUGIN_ATTRIBUTE_PROXY_INTEGRATION.md)。

## 当前推进（v913，Constraint 原始代理接入）

Constraint 代理的全部 8 个方法、334 字节 Code 与 17 条异常表记录经当前自研后端双路生成及成对汇编，接入 907 对象实际映像。93 个变更组件、六个 epoch 消费者和原有两个平台 JRT 行完成来源、完整 COFF/PE 与重定位闭包核对。391 个旧 Java 符号对象中，378 个字节保留，13 个仅按来源重建入口/运行时数据，原有汇编过程保持。

原版汇编入口定义并初始化全部 16 个具名代理，完整 VM 报告及 193 项来源案例通过。下一干净请求为实现 PluginAttribute 的 jdk/proxy2/$Proxy16，具有 19 个方法、16 个字段、889 字节 Code，继续按真实声明接入，不沿用小代理的固定数量。System 111 / Main 000；完整游戏、世界、Vulkan 游戏渲染及多核性能验收仍未完成。详见[Constraint 接入与下一类](CONSTRAINT_PROXY_INTEGRATION.md)。

## 当前推进（v912，Required 原始代理与完整元数据延续）

原始 Required 代理的 8 个方法保留完整 Code、PC、常量池与异常范围，经当前自研后端双路生成及成对汇编，接入 894 对象实际映像。92 个变更组件完成完整 COFF/PE 与重定位闭包核对；原有 JRT 定义与两行运行时模块目录保留，六个 epoch 消费者全部重新绑定。新增长期来源工具核对旧定义服务与独立 JRT 汇编扩展的完整逆变换，不将旧服务资格直接套到不同对象上。

原版汇编入口已真实定义并初始化全部 15 个具名代理，完整 VM 报告回归通过；146 项原版/资源来源案例及 47 项代理准备/投影案例通过。独立首错与干净请求确认下一项是实现 Constraint 注解的 jdk/proxy2/$Proxy15，而非调用者 UID50646 缺少 Code。System 111 / Main 000，完整游戏、世界、Vulkan 游戏渲染与多核性能验收仍未完成。详见[Required 接入与下一真实边界](REQUIRED_PROXY_INTEGRATION.md)。

## 当前推进（v911，基础区域方法批次与真实返回）

新增原始资源方法来源工具，完整扫描限定模块/包范围、重新读取 Class/Code 并核对 ResourceBundle 继承链。5 个基础 getContents 方法共 28450 字节 Code 经当前自研后端双路重翻译及 8 次独立汇编，接入 881 对象实际图；旧接收者表、定义目录、epoch、命名空间和根容量保持。4 个变更对象的完整 COFF/PE 与重定位闭包通过，137 项来源测试/案例及完整 VM 报告回归通过。

只读硬件执行断点在原版调用链中观察到 FormatData_zh 和基础 FormatData 正常返回非空 Object[][]，分别为 658/657 行，类型、行数与原始分配核对；未替换调用或写入 Context/Java/代码。下一真实停止点为字节匹配器，独立干净请求确认 jdk/proxy2/$Proxy14（Required 注解、加载器2/模块66）尚未接入，不将已选中调用者 UID50646 误报为缺少方法体。System 111 / Main 000，完整游戏、世界及性能验收仍未完成。详见[批量接入与真实返回](CORE_RESOURCE_BODY_BATCH.md)。

## 当前推进（v910，原始区域方法与真实父类闭包）

FormatData_zh 的 17549 字节 getContents 经当前自研后端双路重发射、完整原始 Class/Code/PC 核对及独立成对汇编，接入 880 对象实际映像。新增普通方法就绪工具完整核对 entry/body 哈希并只退休对应诊断；字段来源工具按原始 owner/声明槽建立完整双射，修正将引用优先内存排列误作字段声明顺序的问题，不改布局或偏移。

独立首错进程确认 FormatData_zh、ListResourceBundle、ResourceBundle 均已真实提交 E1 并初始化。10 个变更对象的完整 COFF/PE、所有重定位、1099 行定义目录和六个 epoch 消费者通过核对；14 个具名代理和完整 VM 报告回归通过。下一实际诊断为基础 FormatData.getContents（UID149227），不是 Context 中已经执行的调用者 UID64989。新翻译的中文方法体尚无实际进入证据；System 111 / Main 000，完整游戏与性能验收未完成。详见[当前实测与来源边界](RUNTIME_MODULE_CLASS_DEFINITION.md)。

## 当前推进（v909，JRT 真实定义与原生用例）

独立 JRT 汇编入口完成 879 对象接入，8 个变更对象的完整 COFF/PE 与重定位闭包通过。真实原版入口提交并初始化 LocaleDataProvider，三个新增 bootstrap 依赖亦完成 E1；12 个真实 VM 正负例、14 个具名代理及完整引用/线程/监视器/资源报告回归通过。

查询协议已按原始来源重新核对。871 个保留对象（含 388 个 Java UID 对象）字节及历史编译器来源保持；不将新生成器与旧版声称等价。独立首错解码到 FormatData_zh：定义目录缺失，构造 Code 已选中，17549 字节 getContents Code 尚待翻译。System 111 / Main 000，完整游戏、世界与性能验收仍未完成。详见[真实执行与下一边界](RUNTIME_MODULE_CLASS_DEFINITION.md)。

## 当前推进（v908，独立汇编 JRT 获取入口）

新增独立汇编服务与来源绑定工具，按真实加载器/名称路由到合格 JRT 行，保留真实模块、非空 PD、原始 bootstrap 依赖及既有定义事务。原始 defineClass1 的 21 个过程保持，归档仅增加未命中且尚未持锁时的独立路由，不写死目标 ID，不新增 oop 根。

11 项新来源绑定测试和 8 个单元、16 次成对汇编通过；当前全部 878 对象的来源 epoch 字节与源码核对，5 个数据所有者共 12 处旧值均已覆盖。448 项当前编译器输入与 110 项 Rust 测试通过；原版重放工具字节一致，生成代码工具二进制不同，保留重验证待办。尚未完成查询协议模型重绑定、旧生成代码重验证或新入口真实 VM 执行；实际图仍为 v906，System 111 / Main 000。详见[汇编实现、验证范围与下一接入](RUNTIME_MODULE_CLASS_DEFINITION.md)。

## 当前推进（v907，平台 JRT 类来源与定义候选）

新增平台运行时模块来源工具，按锁定映像、原始 module-info、包归属和普通非空保护域配方核对原始类，不再将平台 JRT 与应用 JAR 归档混为一条路径。LocaleDataProvider 及三个原始 bootstrap 依赖完成两次独立来源核对，定义/字节目录候选 1092 → 1096；全部旧定义策略和字节保留，7 个原始 Code 方法均已选中，本轮没有新增 Java Code 或名义 ID。

70 项来源测试/案例与实际候选的 10 项损坏拒绝通过。真实首错观察确认平台加载器、模块和非空保护域已建立，目标 Class 根仍为空。候选未接入实际映像，JRT 汇编定义入口和全量 epoch 重绑定仍待实现；实际图仍为 v906，System 111 / Main 000，完整游戏与性能验收仍未完成。详见[来源闭包、实际事实与下一实现](RUNTIME_MODULE_CLASS_DEFINITION.md)。

## 当前推进（v905–v906，原版资源类构造函数批次）

新增长期来源工具自动发现、读取并核对资源类构造函数及父类闭包：682 项候选中，680 项符合当前规则，2 项保留为待处理形态。经当前自研后端双路重翻译、8 次独立汇编、4 个变更对象的完整 COFF/PE 与重定位闭包核对后，整批接入 878 对象实际映像。原版方法选择 92506 → 93186，STE 94854 → 95534，名义 ID、类状态和静态根容量未扩张。

真实入口已越过原先 FormatData 构造函数停止点，独立首错观察把后续错误归到共享归档引擎 csar_error，由 boom_class_shared_archive_find 调用；尚未确认具体缺失条件，不把仍已选中的 ConcurrentHashMap.putVal 误报成缺少 Java Code。完整 14 个具名代理和 VM 报告回归通过，System 111 / Main 000。完整原版、世界、Vulkan 游戏渲染与多核性能验收仍未完成。详见[批量实现与实际边界](RESOURCE_CONSTRUCTOR_BATCH.md)。

## 当前推进（v903–v904，MH 引用中间值与整数参数组合）

共享类型数据流规则已覆盖原始 `MH.invoke(Object,Object,int)V`：保留两个 Species_LL 引用字段、Object 中间值、两份独立 invokeBasic 签名和真实 void 返回，不按固定 PC/指令序列改写。经现有自研后端生成汇编并完成 877 对象接入；真实原版入口已定义并初始化 Class 116220，保留全部 14 个旧具名代理及完整 VM 报告回归。

26 项数据流、18 项支持绑定拒绝、584 项受控汇编、23 项准备器结构及 10 项观察绑定拒绝、25 项完整集成检查通过。69 个变更对象完成完整 COFF/PE 与重定位闭包核对；本轮没有修改 Rust 后端或汇编运行时。System 111 / Main 000，完整原版、世界、Vulkan 游戏渲染与性能验收仍未完成。详见[实现与下一真实边界](MH_TYPED_COMPOSITION.md)。

## 当前推进（v901–v902，BMH 整数参数汇编接入）

原始 `BMH.reinvoke(Object,Object,int)V` 已按完整类型数据流绑定原版 Species_L 字段、invokeBasic 签名和 ClassData 初始化，经现有自研后端生成汇编并接入 875 对象映像。真实原版入口已定义并初始化 Class 116212，保留全部 14 个具名代理及线程/GC/监视器/资源报告回归。

27 项数据流、18 项支持绑定拒绝、520 项受控汇编、23 项准备器结构及 10 项观察绑定拒绝、25 项集成检查通过；69 个变更对象通过完整 COFF/PE 与重定位闭包验证。int 参数位值、类型向量和非引用根映射分别核对，void 不返回残留 RAX；没有修改 Rust 后端或汇编运行时。System 111 / Main 000，完整游戏与性能验收仍未完成。详见[实现与下一真实边界](BMH_TYPED_LAMBDAFORM.md)。

## 当前推进（v899–v900，DMH special 汇编接入）

原始 `invokeSpecial(Object,Object,Object,int)V` 的完整类型数据流、MemberName 控制尾参和真实 void 返回已通过自研后端生成汇编，并完成 873 对象整图接入。68 个变更对象通过完整 COFF/PE 与重定位闭包核对；真实原版入口已定义并初始化 Class 116204，保留全部 14 个具名代理及线程/GC/监视器/资源回归。

456 项受控汇编、23 项数据流、17 项支持绑定拒绝、23 项准备器结构与 10 项捕获绑定拒绝、24 项集成、16 项查询检查通过。新旧全量签名消费者已登记，查询与帧投影保留原始过程。System 111 / Main 000；完整游戏、世界、Vulkan 游戏渲染、多核性能与玩家启动流程仍未完成。详见[实现、实测范围与下一边界](DMH_SPECIAL_LAMBDAFORM.md)。

## 当前推进（v898，整图与真实入口）

int 返回引用组合已接入 871 对象汇编映像，68 个变更对象完成完整 COFF/PE 物化与重定位闭包核对。真实入口已定义并初始化 Class 116196；全部 14 个旧具名代理、线程/GC/监视器/资源回归通过。32 项声明驱动集成检查通过，保留原有 552 项受控汇编证据；本次没有修改 Rust 后端或汇编运行时。

下一份原始请求为 `LambdaForm$DMH.invokeSpecial(Object,Object,Object,int)V`：941 字节 Classfile，18 字节入口与 12 字节初始化 Code，仍待按既有 special 调用域核对和接入。System 111 / Main 000，完整原版、世界、Vulkan 游戏渲染、多核性能及玩家启动流程均未完成。详见[int 返回组合的真实接入边界](INT_REFERENCE_LAMBDAFORM.md)。

## 当前推进（v897，翻译与候选元数据阶段）

新增精确 int 返回的引用数据流规则：按原始字节码推导调用、局部变量类型和 GC 引用映射，不以固定 PC 或指令序列套模板。实际捕获的 `invoke(Object,Object)I` 已保留 Object 中间结果、两份独立 invokeBasic 签名及 ireturn，经原有自研后端生成汇编并通过 552 项受控原生执行。

30 项源码拒绝、2 种合法整数局部变量流、2 份旧 Object/void 输入回归、19 项支持绑定拒绝、23 项准备器结构及 10 项观察绑定拒绝通过。候选身份和元数据已准备，尚未完成完整映像接入或新的原版入口执行；实际运行图仍为 v896，不将候选预约记作 Class 定义成功。完整游戏、Vulkan 游戏渲染、多核性能及玩家启动流程仍未完成。详见[int 返回组合的实现与边界](INT_REFERENCE_LAMBDAFORM.md)。

## 当前推进（v896）

代理投影流程已按实际声明推导方法、字段、根、帧、MHCT 与观察队列数量；不同于上一份 8 方法代理，本次 `PluginConfiguration` 的 7 方法、4 字段、286 字节 Code 和 14 条异常记录完成原始汇编翻译与整图接入。25 项推导结构测试、22 项准备器结构测试及 163 项源码回归通过。

实际原版入口已定义并初始化全部 14 个具名代理，并继续到新的 int 返回隐藏类请求。该请求与当前 55 份模板均不同，既有 void 规则不适用，尚未预约或接入；完整游戏与性能验收仍未完成。详见[声明驱动的投影与执行边界](NAMED_PROXY_PROJECTIONS.md)。

## 当前推进（v895）

原版 `PluginElement` 动态代理的 8 个方法、334 字节 Code 和 17 条异常表记录已保留并经自研后端翻译，完成 856 对象汇编映像接入。实际原版入口定义并初始化了新增代理，原有 12 个代理也通过回归；下一次请求是 `PluginConfiguration` 代理，仍待接入。

新增按当前状态、原始声明和实际加载器/模块准备编译输入的通用具名代理工具，22 项结构测试及 163 项源码回归通过。本阶段没有修改 Rust 后端或汇编运行时；完整原版、世界、Vulkan 游戏渲染、多核性能及玩家启动流程仍未完成。详见[实现与执行边界](PLUGIN_ELEMENT_PROXY.md)。

## 当前推进（v894）

新增按当前实际状态推导容量的引用组合准备器及 23 项结构回归；一份三调用 void 隐藏类完成自研后端翻译、536 项受控汇编执行和 843 对象映像接入。真实入口仍停在动态代理类定义；同进程首错观察中的 8 个新隐藏槽均未使用，不将映像接入记作这次启动已执行新 Class。完整原版、世界、Vulkan 游戏渲染与多核性能验收仍未完成。

下一请求已取得完整的干净 native 参数、原始 Classfile、实际应用类加载器及模块：`jdk/proxy2/$Proxy12`，接口为 Log4j 的 `PluginElement`，仍待翻译及闭包接入。准备器边界见[自动准备说明](REFERENCE_VOID_INTAKE.md)，真实执行范围见[void 引用组合记录](VOID_REFERENCE_LAMBDAFORM.md)。

## 当前推进（v892）

汇编运行时已修复 JDK 实例字段偏移的有符号 int 投影兼容，11 组实际堆/GC/数组/原子测试及 12 组静态内存回归通过。Java EXE 保持字节相同并选择新汇编 DLL；实际入口已捕获下一份 969 字节隐藏类请求，完整游戏启动仍未完成。详细边界及复跑差异见 [字段偏移修复记录](UNSAFE_FIELD_OFFSETS.md)。

## 当前推进（v890）

三字段、三次引用调用的原始 LambdaForm 已接入 841 对象汇编映像，重复 CP 逐次记录及旧输入回归共 1,480 项受控执行通过。首错同进程观察确认新 Class 116178 已提交并初始化；原版仍为 System 111、Main 000。当前阻塞是已翻译字段 setter 在 Unsafe.putReference 的偏移域兼容问题，非完整原版启动；详细边界见 [void 组合翻译与启动边界](VOID_REFERENCE_LAMBDAFORM.md)。

## v888：void 参数顺序变体已完成映像接入

同一规则完成两种参数顺序的翻译，832 项受控汇编回归通过；同进程入口观察捕获新的三字段、三调用闭包，未将新增槽的未使用状态记作类初始化成功。详见[void 引用组合](VOID_REFERENCE_LAMBDAFORM.md)。

## v886：void 组合翻译与同进程启动边界

已接入 Object 中间结果与 void 尾调用的泛化汇编翻译；关联观察表明首个原版失败点仍需另一字节码变体注册，不将独立初始化复跑当作启动推进。实现、验证与范围见[void 引用组合](VOID_REFERENCE_LAMBDAFORM.md)。

## v884：原版 void 字段写入隐藏类已整图接入

真实原版汇编入口已定义并初始化 setter 隐藏类，保留全部旧图并推进至新的 void invokeBasic 组合请求；完整原版启动仍未完成。实现、实际执行范围与回归见[字段读写 LambdaForm](ORDINARY_FIELD_LAMBDAFORM.md)。

## 普通字段 LambdaForm 真实接入（v882）

已完成 832 对象整图链接及 69 个变更组件的 PE 核对。原版真实执行新增隐藏类的 12 字节初始化方法，ClassData 发布成功，继续到新的 void 字段写入 LambdaForm；完整游戏尚未启动。详见[当前验证](ORDINARY_FIELD_LAMBDAFORM.md)。

## 普通字段 LambdaForm 汇编翻译（v881）

已补齐原版静态字段读取绑定与引用/long 类型流分析，8 个定义槽完成自研后端翻译，352 项受控原生检查通过；候选仍待完整图接入，实际启动状态未推进。详见[实现与验证](ORDINARY_FIELD_LAMBDAFORM.md)。

## 反射字段汇编初始化（v880）

已接入原版 Field 到 MemberName 的汇编元数据初始化，真实入口越过旧停点，捕获下一份隐藏 LambdaForm 请求；204 项源码回归及 60 项原生服务检查通过。完整游戏与游戏性能验收仍未完成，详见[实现与验证](REFLECTIVE_FIELD_INITIALIZATION.md)。

## Class 泛型签名汇编查询（v879）

已补齐真实 Classfile Signature 到汇编 String 查询，原版入口越过旧缺失原生方法，继续到 MethodHandle 初始化边界；完整游戏、世界与游戏性能验收仍未完成。详见[实现与验证](CLASS_GENERIC_SIGNATURE.md)。

## PluginVisitorStrategy代理与加载器请求限定 v878（2026-12-11）

实际汇编入口已完成十二类代理的定义和初始化，越过Log4j代理卡点到Class.getGenericSignature0原始native缺口。新增应用/引导请求域限定工具与受GC跟踪的字符串银行，15组163项检查通过；827对象图核对86个变更对象。完整原版、客户端/世界及游戏内性能验收仍未完成，详见[Log4j代理接入](PLUGIN_VISITOR_PROXY_INTEGRATION.md)。

## Target代理与查询代际门控 v877（2026-12-11）

实际汇编入口已完成十一类代理的定义和初始化；新增8个生成方法，类型/名称/epoch门控在链接前阻止旧查询数据进入新图。13组142项测试通过，814对象图核对85个变更对象；下一处为应用加载器的PluginVisitorStrategy代理。完整原版、客户端/世界及游戏内性能验收仍未完成，详见[Target代理接入](TARGET_PROXY_INTEGRATION.md)。

## Documented 动态代理接入 v876（2026-12-11）

当前自研汇编入口已真实定义并初始化十个代理。接入7个动态生成方法及原始Documented接口，修复导入前缀写入和有限JRT查询旧命名空间/epoch联动；127项工具测试通过。

当前802对象图已核对85个变更对象，下一处为原版实际生成的Target代理。完整原版、客户端/世界及游戏内性能验收仍未完成，详见[动态代理启动链接入](DOCUMENTED_PROXY_INTEGRATION.md)。

## 资源策略原版代码批量接入 v875（2026-12-11）

新增231个原版方法、478个完整汇编过程，补齐资源族及完整接收者表目标。方法批次保留既有Class、静态根、UFST和构造库，避免无变化存储的重复编译；12项边界回归通过。

实际映像及入口已验证，完整原版、客户端/世界和游戏内性能验收仍未完成。详见[资源策略代码批量接入](RESOURCE_STRATEGY_CODE_BATCH.md)。

## 语言资源原版代码批量接入 v874（2026-12-11）

新增2,495个原版方法、5,049个完整汇编过程，26块独立配对汇编并补齐原版分派、Class状态、异常表和堆栈。实际入口继续核对语言资源依赖。

完整原版、客户端/世界及游戏内性能验收仍未完成；17项工具回归通过，生成产物保持忽略并去重。详见[语言资源代码批量接入](LOCALE_RESOURCE_CODE_BATCH.md)。

## CLDR日历代码批量接入 v873（2026-12-11）

新增15个原版方法、48个汇编过程及AVAILABLE_IDS状态，补齐静态存储、分派与堆栈。762对象映像的7个变更对象完成PE核对，实际入口越过getFirstDayOfWeek，继续到LocaleData.getCalendarData（150623）。

空构造批次保持原库的10项回归通过；新增未实现工厂与构造回调均保留明确诊断，去重约258MB。Main及完整游戏/性能验收仍未完成，详见[CLDR日历代码批量接入](CLDR_CALENDAR_CODE_BATCH.md)。

## 语言服务动态工厂批量接入 v872（2026-12-11）

新增8个静态Lambda工厂及配套24个生成方法、6个引用捕获字段；761对象映像的68个变更对象完成PE核对，实际入口越过toLocaleArray的CP202，继续到CLDR日历提供器getFirstDayOfWeek（149645）。

目录前缀兼容9项、Class查询15项及STE10项回归通过；去重约950MB。Main及完整游戏/性能验收仍未完成，详见[语言服务动态工厂批量接入](LOCALE_INTFUNCTION_FACTORY_BATCH.md)。

## 日历构建批量原版Code v871（2026-12-11）

新增28个原版方法与JulianCalendar状态，补齐静态字段、分派、构造目录及堆栈记录。759对象映像的7个变更对象完成PE核对，实际入口继续到toLocaleArray的CP202动态工厂停点。

构造回调在LINK前自动闭合，新增9项回归通过；去重约268MB。清理正常、native error为零，Main及完整游戏/性能验收仍未完成，详见[日历构建批量接入](CALENDAR_BUILDER_CODE_BATCH.md)。

## 语言服务批量原版Code v870（2026-12-11）

新增402个原版方法、13个原版Class状态及配套静态存储、分派、构造调用和堆栈记录；758对象映像的8个变更对象完成PE核对，实际入口继续到Calendar.Builder.setLocale（62399）。

清理正常、native error为零，Main仍未进入；构建扫描14项回归通过并去重约293MB。完整游戏及游戏内性能验收未完成，详见[语言服务批量接入](LOCALE_SERVICE_CODE_BATCH.md)。

## JRE 日历服务批量接入 v869（2026-12-11）

新增46个原版方法与13个捕获工厂，原版日历getter及工厂已在汇编入口实际执行；类加载查询随目录版本扩展重新验证，修正陈旧版本绑定。最终756对象映像的71个变更对象完成PE核验，清理正常，下一处为CalendarProviderImpl.isSupportedLocale（149998）。

Main仍未进入，完整游戏及性能验收未完成；已去重约1GB重复汇编。详见[日历服务与捕获工厂](JRE_LOCALE_PROVIDER_FACTORIES.md)。

## 原版语言服务代码 v868（2026-12-10）

原版JRELocaleProviderAdapter.getLocaleServiceProvider（150151、451字节）与13张完整分派表已接入合流镜像，真实入口执行该方法后继续到getCalendarProvider（150163、诊断54218）。补齐四个明确lazy停点，STE增加一行，MHCT在真实Code资格后更新。

752对象合流镜像的5变更对象完整PE通过；原版入口自然退出86、清理标志7，Main仍未进入。27根自动Source探测另有47方法候选与13工厂协议待接入，不计作运行成功。详见[原版语言服务代码接入](JRE_LOCALE_PROVIDER_CODE.md)。

## 原版平台类定义提交 v867（2026-12-10）

CLDR原版提供类21048与必需接口16818在真实汇编运行中提交定义，phase2、Core加载项和规范Class根两次一致。仅更新两个数据对象，保留原保护域检查与Java Code；原版入口继续至未选入的JRELocaleProviderAdapter.getLocaleServiceProvider（150151、诊断54210）。System返回，Main仍未进入，完整游戏及性能验收未完成。

两变更对象的完整PE及原版入口验证通过；自然退出86，清理标志7。本轮整理重复汇编与无引用输出释放126,830,565字节。详见[JRT类查询与直接缓冲区定义](RUNTIME_IMAGE_CLASS_DEFINITION.md)。

## JRT 查询与直接缓冲区定义 v866（2026-12-10）

原版启动链已通过有限 JRT loaded-query 继续执行自身模块与保护域路径，并实际调用新的汇编 `ClassLoader.defineClass2`。真实租约复制出的8,810字节与原 CLDR 提供类完全相等，当前停在缺少该平台类记录的严格字节匹配器。Main仍未进入；完整游戏、世界及性能验收未完成。

40项来源测试、62项独立汇编用例和751对象合流镜像的8个变更对象完整PE检查通过；原版入口自然退出70、清理标志7。具体范围、回执和后续定义条件见[JRT类查询与直接缓冲区定义](RUNTIME_IMAGE_CLASS_DEFINITION.md)。

## ClassLoader 断言快照候选（2026-11-26）

原始 ClassLoader 的两个 native 已由汇编实现登记与无覆盖规则的断言快照。九组候选执行及正式第 23 包的八组冷测覆盖原始初始化、四种启动默认值、八个 OS 线程、错误／重复调用、真实堆耗尽及正常根图 GC；两个配置单元测试通过。正式 source 选择由依赖纳入 AssertionStatusDirectives 及标准失败根，没有 scratch。详见[正常 ClassLoader 实现与验收](CLASS_LOADER_ASSERTIONS.md)。

开发拥有进程已实际从 ClassLoader.registerNatives 推进到 WeakHashMap.isEmpty 的源方法选择缺口，Phase1 返回、Phase2 进入及清理标志均有原生报告。它保留旧入口及未完成的选择／GC 根合流范围，完整游戏仍未启动；正式 22 包启动链继续单独验收。

正式 22 包启动链完成独立来源／ASM／COFF 校验和实际执行：4,055 类、37,546 个选入 Java 方法；Phase1 返回、Phase2 调用后停在尚未接入该镜像的 41548。两名后台工作者原始 exit 和回收成功，共享等待域关闭，失败状态与监视器持有均为零，清理标志为 7。第 23 包正式冷测已另行通过，完整原生初始化进程继续合流；Python 322 项、Rust 200 项单元检查通过。

## 正常 BootLoader 模块发布 v145（2026-11-26）

正式汇编 provider 已接入原始 BootLoader.setBootLoaderUnnamedModule0，原 Java 冷初始化完成，五个静态字段与正常 JCLS 模块根保持一致。八个 OS 线程并发冷初始化只发布一个 Module，重复调用及错误参数检查通过。编译器在末尾追加 bootstrap unnamed 槽，保留已有模块编号与所有普通 Java COFF；完整派生批次及正式源码／ASM／COFF 验证通过。详见[正常 BootLoader 模块发布](NORMAL_BOOTLOADER_MODULE.md)。

320 项 Python 与 200 项 Rust 单元测试通过。21 个旧 provider 已按新批次、帧和当前工具重新验证，与新增 provider 合成同一 22 包输入；原始平台 Thread.start／join()／exit 以及空队列 TimerThread 的受控关闭已在同一 22 包清单选择出的源镜像中验证；完整原生启动链与 NIO 的后续合流继续分别验收。独立 BootLoader 测试的 System 准备仍有缺口，不能据此记为完整 System 或游戏启动。保留普通 Java COFF 的开发进程已实际从 BootLoader 推进到 ClassLoader.registerNatives，完整选择证明另行执行。

## 等待与窄字段原子操作合流 v143（2026-11-26）

原生 v141 进程进入 System.initPhase2 后，在 Module.enableNativeAccess 的原始 Java 窄字段 CAS 算法中停下。UFMP ABI2 现用独立虚拟字段槽保留该 Java 对齐算法，同时以汇编 byte/word CAS 更新实际字段，避免误选字段或访问对象尾部以外的存储。四种真实源布局、32 项原始 Java byte/short 用例、九项错误视图/ABI 检查以及八个 OS 线程的 2,048 次成功竞争更新通过；原始 Module.implAddEnableNativeAccess 已在存储夹具中真实返回。详见[窄字段原子操作](NARROW_FIELD_ATOMICS.md)。

正常监视器加入共享等待集，原始有帧 Object.wait0、Thread.interrupt0 与真实 InterruptedException 构造器已接入。原始 Object.wait 的 finally 和 PipedInputStream 的 typed catch 在源镜像中执行，受控停止使用独立线程令牌。原始平台 Thread.start／join()／exit 和空队列 TimerThread 受控关闭已在 v145 源镜像中验证，完整初始化进程合流继续单独验收。详见[监视器等待](MONITOR_WAIT.md)。

派生批次保持 53,660 个原始类和 498,179 个已生成 Java 方法，仅重汇编字段池单元；线程计数器及类初始化核的依赖刷新分别保留兼容证明。整批独立验证已通过。VM 目录属性保留原始声明值和原始 Properties 索引/汇编/COFF 摘要；失败的验证尝试日志保留。309 项 Python、199 项 Rust 单元测试通过，新旧字段 ABI 的 C# 开发宿主均执行了基本读写和 CAS。

首个完整 Minecraft 启动及世界创建仍未完成，游戏侧性能尚无完整运行测量。

## 原生模块初始化与后台线程退出 v139（2026-11-26）

同一原生进程中的原始 System.initPhase1 正常返回，随后调用原始 System.initPhase2。镜像纳入 20,266 个 Java 方法和 2,527 个类，主线程实际走到 `jdk/internal/module/SystemModules$default.moduleDescriptors()`，自动纳入程序已验证这个已生成汇编的方法及其原始声明类。完整 VM 引导、Minecraft 主入口、图形界面与世界创建仍待验证。

原始 Unsafe.ensureClassInitialized0 与 shouldBeInitialized0 通过源类镜像连接到汇编类初始化器。WinNTFileSystem.initIDs 已在原生执行中完成 File.path 的字段注册，并从操作系统取得可选路径函数。原始 Reference.waitForReferencePendingList 进入真实阻塞等待，进程关闭时发出并消费一次经过线程与 Context 身份验证的停止信号。两个原版工作者均执行 Thread.exit 并被回收，本次最终持有监视器为零，堆、线程登记和原生帧均已清理。后台终结线程当前停在尚未绑定的 Object.wait0，正常 Java run 完成数为零。

88 份源文件的汇编运行时通过独立 COFF、PE 和源码摘要核对。引用服务的原始带帧入口通过一次发布唤醒、八个真实 OS 等待线程取消和监视器释放测试。逐上下文来源诊断允许分别记录主线程与首个后台缺口。已通过校验的汇编目标文件可直接用于原生 EXE 链接，校验重试保存子进程日志及退出码。

`scripts/test-winnt-file-ids.py` 在隔离进程中验证原始带帧入口的八线程注册、偏移为零的 File.path 字段、真实 Unicode 文件句柄，以及类初始化失败后的缓存状态。原生启动回执通过两段摘要和实际二进制报告核对。独立 FFI 准备中的未完成阶段及其监视器持有单独记录，完整启动进度采用原生进程的执行结果。

玩家 `play --dry-run` 已接入本地锁定客户端 JAR 的入口检查。原版 Main.main 的访问标志、方法描述符、类与字节码摘要均与锁定输入核对，三个 Rust 启动预检回归通过。由 Main 到 GLFW 创建窗口的静态 Java 调用链已有汇编产物，末端 JNI 原生调用仍待接入。

## 终结策略与引用传输 v127（2026-11-26，完整游戏未启动）

新增[原始终结策略查询](FINALIZATION_POLICY.md)，保留默认启用配置及原始终结线程。原生 EXE 实际越过 Finalizer.isFinalizationEnabled，两个工作者应用优先级、请求原始 run 分派，并完成原始 Thread.exit 和回收。分派请求计数不能证明子类 run 方法体已执行。首个缺失绑定记录推进到 Object.notifyAll（42393）；正常 run 完成数为零，仍有工作者来源诊断失败。报告 ABI 6／272 字节新增工作者首个 Context，但其 method／pc 均为零，仍需独立诊断行。

本轮停止留下一个监视器，清理标志为 6，堆由隔离进程退出回收，未通过完整显式清理。下一步接入正常 Object 通知绑定及真实 VM 停止／监视器展开。全部 295 项 Python 检查与三种锁定 JVM 策略对照通过。Java ASM／COFF、当前运行时 DLL 均未重建，15 个旧提供者复用。

另已完成[引用待处理传输汇编内核](REFERENCE_PENDING_RUNTIME.md)的独立测试及实际 COFF／PE 校验：真实阻塞等待、128 次发布唤醒竞争、8 个发布者、16 个停止唤醒等待者、根租约与实际堆收集、双池隔离和清理通过。它目前单独链接测试，原版 Reference 绑定和 Java 停止展开尚未接入，不计作原版运行或游戏内存优化完成。

## 正常线程优先级 v126（2026-11-26，完整游戏未启动）

新增的汇编注册表服务在锁内保护源线程记录和 OS 句柄，原始私有 `Thread.setPriority0(I)V` 已独立绑定。新工作者通过正常字段映射读取继承的 holder.priority，在原始 Java run 分派前应用。1,020 次实际 OS 优先级查询、4,000 次设置／脱离竞争和已有 512 个发布工作者回归均通过；全部 291 项 Python 检查通过。实现与证据见[正常线程优先级](NORMAL_THREAD_PRIORITY.md)。

两份新原生 EXE 分别验证普通线程生命周期和原始 System 前缀。前者以非空的原始主 Thread 作为 Runnable，完成原始公开构造器、start／runWith／接口分派／exit，观察到一次优先级应用、一次工作者回收，Context 和工作者失败状态均为零，清理标志为 7。该 Runnable 自身没有实际任务，不计作游戏负载或多核性能验收。

System 映像保留 5,370 个 Java 方法，实际越过 setPriority0 并启动引用处理工作者，优先级应用、run 分派请求、原始 Thread.exit 和回收各观察到一次。主线程最终停在尚未实现的 `Finalizer.isFinalizationEnabled()Z`（50096），工作者另有失败状态 2；该计数不能证明子类 run 方法体执行或完成。清理标志仍为 7。后续需实现终结策略查询、引用队列与等待、监视器等待／中断及真正的 VM 停止协议。

沿用 v122 的 Java ASM／COFF，只重建修改过的汇编线程内核及两个适配模块，13 个未变模块和帧视图重新通过源码校验。完整 System、VM、Minecraft、世界及游戏侧多核／GPU／自动内存管理均未完成，稳定发布产物未更新。

## 系统启动继续接入 v125（2026-11-26，完整 System 未完成）

`normal-windows-startup-v1` 已绑定原始私有 `Win32ErrorMode.setErrorMode(J)J`，调用既有汇编 Windows 服务，保留低 32 位参数及无符号返回扩展。来源、声明、类初始化前提、精确 ASM 和实际 COFF 已通过校验；两轮独立原生 EXE 实际越过该调用，进入原始引用处理线程的启动路径。最终 5,370 个 Java 方法选入映像，实际停止于尚未绑定的 `Thread.setPriority0(I)V`。引用处理线程构造后取得 Java ID 3，下一 ID 为 4；信号线程退出／脱离及三项清理仍全部通过。沿用 v122 Java 批次和 v124 汇编运行时 DLL，未重新生成整套 Java 汇编。

独立闭包校验改为一次建立类描述符、异常表和分派数据的位置索引，再逐段比较原始字节及摘要；重复标识、异常范围和全部分派行仍检查。相同已验证映像的校验结果与旧记录完全一致。JDK 元数据读取可复用 JMOD 中与锁定来源 SHA256 一致的类字节；25,681 项命中，另 23 项读取原始链接镜像。反射构造器与调用两组各 67,407 条记录均与原来完全一致。全部 287 项 Python 测试通过，13 组现有提供者重新完成来源校验，新 Windows 提供者使家族数增至 14。构建工具读取优化不计作游戏多核优化。

## 原始线程与信号传输接入 v123／v124（2026-11-26）

独立汇编 EXE 已实际完成原始 `Thread.start/run/exit`，并另行通过原始公开构造器传入非空 Runnable，执行原始 `runWith`／接口分发及退出回收。v124 把真实 Windows 信号传输与正常构造的 Java 分发线程接通：附加成功后才发布，退出时在同一 OS 线程执行原始 Thread.exit 后脱离。原始 System.initPhase1 四轮运行越过 Signal.handle0，最终到达缺失的 Win32ErrorMode.setErrorMode；四轮堆／注册表／Java 帧清理均通过。

没有投递 Java 信号，Signal.dispatch 进入次数仍为零，真实 VM BREAK 线程转储也未实现。完整 System／VM／Minecraft、世界及游戏侧多核／GPU／自动内存回收仍未完成。确切原生进程和验证范围见[正常线程引导](NORMAL_THREAD_BOOTSTRAP.md)。

## 工作线程发布协议 v122（2026-11-26，尚未绑定原版 start0）

汇编注册表新增 `Start88/2`，在实际创建 OS 线程前调用 VM 字段发布回调，创建失败时撤销发布并保留 OS 错误码；原来的 `Start64/1` 行为保留。非零栈参数按预留大小传递。回调只能进行不抛错的 VM 存储，不能在注册表锁内等待、分配、调用 Java 或重新进入注册表。

512 个真实 OS 工作者通过执行前 peer／状态／当前身份检查及退出清理，另验证一次真实创建失败的回滚和三种非法协议头。原有 66 个原生 AOT 任务及错误／退出回归、64 组 JVM 差分、6,147 条并发 ID 记录继续通过。这个测试使用明确的 VM 存储夹具，不是原版 `Thread.start/run/exit` 的执行证据。协议与确切测试路径见[正常线程引导](NORMAL_THREAD_BOOTSTRAP.md)。

当前 86 份汇编运行时源中仅 `thread_registry.asm` 改变。新编译器及服务端完整批次通过全部 1,011 个汇编单元和独立源码／ASM／COFF 校验；普通 Java 生成量仍为 498,179／498,906，缺少定义仍为 727。198 项 Rust 库测试通过，201 份 PowerShell 脚本通过语法解析。尚未把这份运行时接到正常 Thread 生命周期提供者，现有原版子线程构造执行检查点为 v121；完整游戏和游戏侧多核／GPU／内存优化仍未完成。

## 正常权限上下文与原生子线程构造 v121（2026-11-26，完整游戏未启动）

新增独立的正常 `AccessController` 汇编提供者，绑定原始三个 native 声明，使用正常 ACC／Thread 字段布局、源 ABI3 帧和显式保护域表。未知应用域保持错误，域表读写由汇编锁保护。构建与独立校验重建三个原始声明、501,044 条源帧视图及 109,945 个类型槽，并核对精确汇编、实际 COFF 与来源散列；修复了 MASM 默认公开内部辅助过程的问题。

复用 v120 完整服务端翻译批次和现有十组提供者的 ASM／COFF，经当前完整来源校验后加入新家族。独立汇编 EXE 一轮完成主线程／线程组／ACC 及公开子线程构造，退出码 0，无语义停止；直接观察主线程 ID 1、子线程 ID 2、下一 ID 3、子线程 NEW 状态及真实当前主线程身份。116 个管理对象和三项清理均核对通过。十项新增边界测试及全部 255 项 Python 测试通过，详细证据见[原生启动记录](NATIVE_VM_ENTRY.md)。

本轮清理了 26 个旧独立翻译／重复基准目录，实际释放约 163 GiB；当前批次、种子链依赖、原始输入及摘要日志保留。未重建完整原版批次，未更新 v116 归档或 v70 分发。普通线程启动／退出、信号 Java 分发、完整 System／VM、Minecraft、世界和游戏侧多核／GPU／内存优化仍未完成。

## 实际路径自动选择 v100（开发诊断，完整游戏未启动）

新增独立进程诊断：保留原始函数与完整分派表，记录实际到达的未选入目标，自动选入该声明类中已有 Java 方法的汇编并重试；未提供原生、动态协议及旧 ABI 依赖保持停止。已复用 v99 完整批次运行原始 System、Float、Character 初始化，并实际进入 System.initPhase1。详细范围及明确对象形状夹具见[诊断启动设计](DIAGNOSTIC_STARTUP.md)。

方法异常表现在随原函数完整选择并独立校验。Runtime79 的 unwind.asm 增加 VM 异常池的空指针／magic／ABI 检查，失败类再次使用会保留原始错误种类。诊断汇编的停止记录不会被 Java catch 吞掉；这些机制不作为平台接口实现，也不宣称完整 Throwable、System、世界或游戏优化完成。

## 原始 Class 基础引导 v99（2026-11-25，完整游戏未启动）

schema 15 为原始 Class 提供 registerNatives、getPrimitiveClass、desiredAssertionStatus0 三个静态 native，普通入口保留真实类初始化。独立原生表确认十项已有 AOT 目标；剩余声明保持未提供，Class 完整原生注册和模块引导仍未完成。源 native 提供量由 19 增至 22，普通 Java 方法数保持 498,179／562,769。

两侧均从零状态运行原始 Class 初始化器，实际生成两个不同的静态空引用数组，并执行七个原始包装类初始化器及 Class.getName／getComponentType。每侧九种基础类型与 JVM 对照，29 次显式源调用／初始化入口、8,192 次并发请求、26 项错误检查和回收后保持通过；静止回收实际释放 128 个未保留对象。C# 宿主没有预置 Class 初始化完成状态。

正常 String 构造／初始化、原始断言 Java 包装器、完整异常、模块／System 引导和游戏仍未完成。Rust 191、Python 107 项测试通过，fmt／clippy 通过；汇编运行时增加 java_class_bootstrap.asm，共 79 个源。详细协议与限制见[原始 Class 基础引导](NORMAL_CLASS_BOOTSTRAP.md)，发布目录仍为 v70。

## 正常 String 拼接批量展开 v98（2026-11-25，完整游戏未启动）

schema 14 增加 StringConcatFactory 专门展开器及正常布局汇编内核。共享规则一次生成服务端 9,991／客户端 10,387 个适配器，各新增两个拼接单元。两侧 Java 方法单元分别为 877／951，完整批次的汇编与独立来源、ASM、COFF 校验通过。普通 Java 方法数仍为 498,179／562,769，源 native 声明仍为 19 个。自动调度报告区分已实现规则与仍待预检的协议。

619 组内核 JVM 差分以及每侧 128 个实际源适配器的 384 组差分通过；内核及两侧适配器各运行 8 工作者、8,192 次并发调用，并验证元数据、异常保留、OOM、静止回收和重试。适配器测试明确使用 VM 已准备的 bootstrap 类夹具，验证初始化失败门禁；未执行原始 bootstrap 初始化、对象／浮点源转换或 String 构造／初始化。Rust 189、Python 101 项通过，fmt／clippy 通过。[执行与未完成范围](NORMAL_STRING_CONCAT.md)保留详细边界。

全输入兼容任务家族由 408／578 降为 407／577，待提供请求由 41,262／47,820 降为 31,271／37,433。System.initPhase1 直接扫描仍为 2,698 个 Java 方法、765 个前沿，605 个已有分派展开动作与 160 个缺失请求均未变；不宣称该启动入口已推进到下一阶段。实际源拼接扫描能选入原始 bootstrap 类及初始化器，随后在尚未展开的接口现场保留前沿。

运行时增加 java_concat.asm，共 78 个汇编源；新内核不使用旧 opaque String 服务、JVM 或 Rust 游戏运行时。发布目录仍为 v70；完整异常、活动根、自动内存回收、System 引导、Minecraft 与世界，以及实际游戏侧多核／GPU 优化仍未完成。

## 正常 SystemProps.Raw 属性家族 v97（2026-11-25，完整游戏未启动）

schema 13 的共享生成器提供原始 platformProperties／vmProperties 两个 native 的包装入口、正常源 String／String[] 池、根和冻结配置。Windows 查询与分配、复制、缓存及并发发布均为汇编，原始 Raw 构造器和 getter 保留源函数体。独立校验从锁定 JDK 原始常量重建 39 槽映射，核对默认 VM 配置、精确 MASM、实际 COFF 及运行时来源。服务器／客户端的 877／951 个完整单元全部汇编且通过完整独立校验，普通 Java 方法生成数仍为 498,179／562,769；已提供源 native 为 19 个。

两侧实际原始入口各通过 39 项 JVM 属性对照、13 对 VM 配置、41 次原始 Java 调用、8 个测试工作者的 8,200 次调用、11 项错误检查和四组特殊 UTF-16 复制。Raw 类准备及原始构造器／getter 执行完成；String 构造器与类初始化没有执行。属性根数为 109／111，显式静止回收后保持 94／96 个对象；该集合只是本探针的活图，不表示整版根管理完成。VM 配置另与锁定的 classpath、natives 及输出目录核对。详见[正常属性协议](NORMAL_PROPERTIES.md)。

原始 getter 的越界路径发现未绑定异常池的空地址读取。`unwind.asm` 增加 Context／池 magic／ABI 检查，失败时保留原错误；两侧现仍以未物化 kind 5 传播该越界。已有绑定 VM160 的开发后端另通过 4,422 次 JVM 差分、39 项真实 JVM 栈对照及 12,294 条并发记录，旧属性 ABI1 也回归通过。这些旧宿主证据不代替正常批量映像的完整 Throwable 实现。

Rust 182 项、Python 95 项以及格式／clippy 检查通过。直接 System.initPhase1 扫描的静态前沿从 767 降为 765，只移除了原始 Raw 的两个 native 请求；已生成分派的 605 个展开动作仍保留。全输入任务为 408／578 家族、41,262／47,820 请求；它们包含可选功能，均不是剩余补丁数或启动进度。实际 System.initPhase1/2/3、Minecraft、世界、自动 GC 与游戏多核／GPU 优化没有因此完成。

## 正常 String.intern 与共享身份 v96（2026-11-25，完整游戏未启动）

schema 12 新增原始 String.intern 实例 native 的源绑定，不计作 Java Code 方法生成。游戏执行由 `java_string_intern.asm` 完成，使用正常源 String 的 byte[]／coder 字段，不连接旧 opaque String 对象。源码生成器核对原始 final java.base String、字段来源和 native 的精确签名／访问位，生成池、唯一根、入口和来源索引；独立验证重新核对原始声明、精确 MASM、实际 COFF 与内核散列。两侧全量批量生成及独立验证通过，普通 Java 方法仍为 498,179／562,769，已提供的 System／Class／String native 共 17 个。

服务先查找按 UTF16 排序的原字面量池与 Class 名字池，共用其构造／发布状态。尚未解析的条目直接采用调用者，随后 ldc 或原始 Java Class.getName 返回同一对象；已有构造者与驻留者并发时只发布一个规范身份。未知静态内容进入开放寻址动态表，按完整 UTF16 区分散列冲突。动态表的引用前缀保留 String，后续 DWORD 区保存散列，一条显式根保留当前表；扩容先构造完整新表再换根，旧表在显式回收中释放。输入内容检查与散列在锁外完成，竞争使用按地址等待，释放时唤醒一名竞争者。详见[正常 String 驻留设计](NORMAL_STRING_INTERN.md)。

正式服务端／客户端对象分别链接新 native 和未改写的原始 Class.getName 方法。每侧执行 274 次静态条目的采用／重复调用、16 次常量／名字工厂竞争、8,196 组动态输入及 8 工作者 8,192 次并发动态驻留。JVM 差分对照逐项核对 8,196 组采用身份、重复规范身份和 UTF16 hash，覆盖 NUL、代理项、碰撞与 70,001 单元长字符串。测试还用 VM 准备的双编码源形状验证内容身份；未执行 Java String 构造器或 String／Class 初始化，不据此证明这些路径已经接通。

动态表增长到 16,384 槽并填至扩容边界后，实际耗尽游戏堆，验证扩容失败不换根、不改容量、不留锁；旧规范值在 OOM 下仍可查找。提供完整根区并静止回收后，重试成功扩至 32,768 槽，第二次回收释放旧表，全部原规范值继续返回自身，热查找不新增游戏堆分配。每侧八项输入／上下文／OOM 检查通过。当前动态表明确采用强引用保留，弱驻留、类卸载、活动根／同步点和自动回收仍未实现，不能把这一内存策略视为完整运行时完成。

服务器全类型 Class 名字／根区回归和客户端六枚举／四常量类初始化回归通过。Rust 182 项、Python 69 项及 fmt/clippy 通过；运行时增加到 76 个汇编源，dist 保持 v70。完整 Class／模块／System 引导、Minecraft、世界、自动启动流程和实际游戏优化仍未完成，目标保持 active。无 Computer Use、无账号读取、无 JVM 回退。

## 原始 Class.getName 与根区枚举 v95（2026-11-25，完整游戏未启动）

schema 11 增加正常源布局 Class 的 `initClassName` native，原始 Java `getName()` 沿已有字段访问与新汇编服务执行。所有已提供类型的名字、UTF16、Java 散列及与原字符串字面量的精确关联一次生成，不逐个处理类。服务器／客户端分别提供 109,803／123,477 个名字，其中 2,349／2,736 个直接共享原字面量规范对象；其他名字由独立规范池生成。名字初始为 null，冷创建使用既有汇编 String 工厂，CAS 发布源 name 字段，已有异常及错误引用拒绝。没有把旧 opaque String 对象用于这个服务，也没有把一般 String.intern 标为完成。来源与 ABI 见[正常 Class 镜像设计](NORMAL_CLASS_MIRRORS.md)。

正式全量生成、真实 COFF 和独立校验通过；九个 Class／Object 核心 native 单独计数，Java 方法生成量仍为 498,179／562,769。两侧原始 Java `getName()` 实际执行 329,417／370,439 次，包含八线程同一冷镜像竞争、全部类型的冷／热调用，以及回收后的全部缓存复查。普通类、基本类型、void、多维数组、与常量的共享身份均逐项核对；名字热调用不新增游戏堆分配。原有 676 个 JVM 赋值对照与三个 Java 字段 getter 继续通过。加载器／模块仍是经汇编准备的源形状，没有执行其完整构造与引导。

实际客户端测试发现三个完整根区合计 1,120,185 个槽位，超过旧平面接口的 1,048,576 上限；服务器为 1,046,727。新增 `heap_root_spans.asm` 接收 `{cells,count}` 根区表，由汇编在静止条件下过滤 null，只为非空引用建立原生临时快照并调用原有标记／回收内核。临时内存以 VirtualAlloc／VirtualFree 管理，不分配游戏对象，不把未列入的有效根省略。原接口与上限不变，新接口仍最多接收一百万个非空根，根区与槽位数量另有明确边界；还不是活动线程同步点或自动回收。两侧经三个实际根区回收后分别保留 329,474／370,496 个对象，均释放三个无根测试对象，全部 Class 名字缓存保持有效。每侧六个名字错误／上下文检查和五个根区门禁检查通过。

六个枚举／四个常量类在两侧回归通过，原始 Enum.getDeclaringClass 每侧 54 次；服务器 System 注册、复制与时钟回归通过。直接 System.initPhase1 扫描仍选入 2,698 个 Java 方法，名字 native 已从前沿中消除，直接前沿从 769 降为 768；其中 605 个仍是按请求保留的已生成分派展开动作。兼容任务家族数保持 410／580，请求身份比较确认消除一个声明请求，不能从这一个变化推断实际启动进度。

Rust 181 项、Python 65 项及 fmt/clippy 通过；开发运行时为 75 个汇编源。Class 的 Java 初始化、真实完整原生注册、模块与 System 引导、自动回收、Minecraft 和世界仍未完成，目标保持 active，dist 保持 v70。无账号读取、无 Computer Use、无 JVM 回退。

## 正常 Class 镜像与自动收敛任务 v94（2026-11-25，完整游戏未启动）

新增 `batch_classes.rs` 和 `java_classes.asm`，使用原始 Class 的 116 字节／14 引用字段布局，represented type 放在独立反向索引中，Java 字段缓存保持原语义。数组先创建组件镜像，再发布父镜像。bootstrap 加载器保持 null，其他加载器必须绑定同堆、类型正确的规范对象；模块绑定检查 Module.loader，身份不可替换。仅早期 java.base 可暂缺 module，绑定时修补已有镜像，结束早期阶段须已绑定 java.base。详见[正常 Class 镜像设计](NORMAL_CLASS_MIRRORS.md)。

schema 10 完整批量生成与独立校验通过，服务器／客户端统一提供 8,400／9,089 个 Class 字面量及八个核心 native：Object.getClass，Class.isInterface/isArray/isPrimitive/isHidden/getSuperclass/isAssignableFrom/isInstance。原生声明仍没有 Java Code，不计入 Java 方法生成量；普通方法仍为 498,179／562,769 个。未实现的 Class 注册及其他 native 没有空成功替代。

两侧从正式生成对象链接探针，在 8 个工作者下创建并逐项检查 109,803／123,477 种 Class 镜像、执行 549,015／617,385 次核心查询和 329,409／370,431 次原始 Java Class getter；每侧 676 个 JVM 类型赋值对照通过。原始 getComponentType/getClassLoader0/getModule 方法按原文选择，未用宿主 getter 代替。显式静止回收保留全部镜像、组件、加载器与模块根并释放三个无根测试对象。加载器／模块对象由开发宿主经汇编堆准备正确源形状，没有执行其完整 Java 构造与引导。Class `<clinit>`、真实原生注册和自动回收仍未完成。

六个原始枚举及四个常量类初始化回归通过；每侧 29 个 Java 方法中，Enum.getDeclaringClass 实际调用 54 次，穿过原始 Java、两个新 native 和 Class 字面量服务。System 原始类初始化／数组复制／时钟与客户端标准流根回归通过，System initPhase1/2/3、Minecraft 和世界仍未执行完成。

新增[自动收敛任务程序](AUTOMATIC_COMPLETION.md)，已接入批量调度器。它从全部协议缺口、未提供的分派目标和可选入口扫描生成完整来源任务，区分有 Code 的 Java 缺口、native、bootstrap 与已有规则的继续展开动作。两侧分别归为 410／580 个规则家族；服务器直接扫描的 769 个前沿中，605 个已有分派服务，另 164 个请求完整计入任务。跨轮比较逐项对比请求身份，拒绝不同输入、入口、范围及过期批次扫描；不从计数推断启动完成。尚未实现自动合成缺失语义或方法级增量机器码复用。

Rust 180 项与 fmt/clippy 通过，开发运行时为 74 个汇编源，dist 保持 v70。编译、测试宿主和任务规划可以使用其他语言，游戏执行仍全部汇编；无 Computer Use、无账号读取、无 JVM 回退。

## 自动展开源分派闭包 v93（2026-11-25，完整游戏未启动）

`prepare-class-init-probe.py` 默认继续展开 schema 6 及以后已经生成的虚调用／接口共享表。它从已生成的现场、约束和完整选择表复制原文，自动追踪全部普通和数组目标的方法包裹入口，保留 synchronized、访问约束和原生依赖。不裁剪接收者行，不生成占位方法。类／方法根之外，开发 CLI 可用 `--contract <已验证的调用现场符号>` 指定协议根；`--direct-only --scan` 保留直接符号扫描，便于区分分析范围。

独立闭包校验重新核对所选现场／表与原始批量索引，验证原始 Java Code 身份、函数原文、完整表／约束数据、实际 COFF 定义以及未遗漏的方法依赖。缺少 native、Java 产物或动态协议会明确保留前沿，不因分派外壳已经生成而变为成功。

离线源码选择增加每单元一次的 PROC／ENDP 字节索引，拒绝嵌套、重名、缺失或错配的边界，文本缓存目标为 512 MiB。函数、类描述符和分派数据的索引独立于文本缓存，逐出后仍按文件区间读取原文，避免重复解码大单元或搜索相同描述符；文件大小或时间变化会重建索引，选择期间源变化会拒绝。UTF-8、CRLF、数据完整边界及重复声明通过测试，函数与数据仍与原始输出逐字核对。扫描只保留已访问函数身份，避免保留所有函数副本。相同输入的 System 直接扫描用时 7.838 秒；此前一次运行的目录创建到报告写出约为 123 秒，属本机观测而非正式跨机器基准。692 个类、2,698 个 Java 方法、6 个 native 与 1,136 个前沿的身份和原因保持一致。23 个 native 的单一来源样例从最后发现变为首次访问，不代表调用目标或缺口变化。

通用选择器在两侧从一个原始 ByteBuffer.isDirect 调用现场自动选入一张完整共享表、六条接收者行及四个 Java 方法（含独立的 Object.equals 根），完成汇编、链接和独立校验。每侧实际运行四种 ByteBuffer 源形状、8 工作者 16,416 次 getter、31 项内核错误检查及两次数组 Object.equals。接口表的通用选择已实现，但本执行验证仍是虚调用；没有执行 ByteBuffer 构造或类初始化。源流和原始枚举／常量初始化回归通过。Python 49 项通过；Rust 编译器和 73 源汇编运行时沿用 v92，此轮未修改或重建。

入口选择核对 batch／plan 的输入指纹、实际类计划摘要和所读类来源；新清单绑定 IR 身份，独立校验再次核对。服务端批次误配客户端计划的实际负向测试在选择前拒绝，未发布闭包。该检查不替代完整输入锁／批量校验。

System.initPhase1 的全行保守扫描选入 34,276 个类、327,096 个 Java 方法、7 个已提供 native、219,613 个虚调用／接口现场及 82,139 张完整共享表。优化前后全部前沿记录逐项一致，耗时由 1,494.087 秒降至 597.487 秒。25,532 个前沿包括 5,192 个特殊字面量、1,854 个方法声明／产物、18,157 个动态调用、328 个签名多态及 1 个特殊选择错误，已生成分派不再是未展开前沿。按协议或声明来源类归为 396 个候选组，前四组（Lambda、字符串拼接、Class 字面量、record 方法）涉及 23,310 个现场；分组仍可能包含多个需要实现的行为，不能解释成只剩 396 个简单补丁。

全行展开是锁定映像下的保守静态依赖，可能纳入大量启动不会使用的可选类；其缺口清单不能当作实际启动路径或最终动态可达性。未知 bootstrap／签名多态目标仍未展开。System 各启动阶段、Minecraft、世界、自动回收和游戏侧优化仍未完成。

## 源标准流静态根 v92（2026-11-25，完整游戏未启动）

schema 9 的 System 原生族提供七个原始 native 声明，真实 registerNatives 表仍只有时钟与数组复制三项。新增 setIn0/setOut0/setErr0 为独立原生入口；生成器核对源 public static final 字段索引和 bootstrap 输入／打印流类型，池中直接引用类状态模块的同一静态根单元，不放宽普通 Java 字节码的 final 写入权限。运行时 system_streams.asm 同时接受类型表 ABI1／ABI2，空流可在堆绑定前发布，非空流验证实际源类型和堆归属后以原子交换写入。所有执行逻辑仍是汇编。

服务端／客户端完整批量生成含汇编耗时 192.573／200.265 秒，独立源声明、MASM、COFF 与静态槽校验通过。Java 方法生成量保持 498,179／562,769；原生绑定独立列出，不计为 Java 方法体翻译。

新执行验证链接选定未改写的原始 Java 方法与 native 模块，直接调用 ByteArrayInputStream 的构造器、read、available、reset，与一次性 JVM 对照相符。同步方法进入真实汇编监视器，空闲记录不保留流对象，静止回收会释放该记录。两侧分别验证 180／239 种具体源接收者形状和 187／246 次类型正确的静态发布，以及每侧 8 工作者 8,192 次并发调用、9 项错误／待处理上下文检查。覆盖旧引用后回收 181／240 个对象；清空三个根后释放四对象输入／输出图，两轮另回收两个空闲监视器。没有将普通 C# 引用当作游戏 GC 根。

本次输入流实例方法测试没有执行其依赖 Class 镜像和断言状态的类初始化，也没有执行 PrintStream 构造器、文件或控制台 I/O。输出对象只验证源物理形状、类型与根发布，不能当成完整流对象功能。旧类型表 ABI1 的三个源入口核心测试、源 System 注册／复制／时钟，以及六枚举／四常量类初始化回归通过。旧流程的后续阶段和私有调用门禁未在本次 ABI1 核心测试重跑。

Rust 178 项、Python 校验器 36 项及 fmt/clippy 通过。开发运行时更新为 v92，仍为 73 个汇编源；dist 保持 v70。完整 System initPhase1/2/3、正常 Class 镜像、文件流、动态调用、活动根／自动回收、Minecraft 和世界仍待完成，目标保持 active。

## 原始 System 类初始化 v91（2026-11-25，完整游戏未启动）

schema 8 增加 `batch_system.rs`。它核对原始 final bootstrap System 来源、四个 native 声明的名称、描述符、访问和 Code 身份，生成 Context32 静态调用包裹及原生入口；调用先执行原始类初始化，既有异常不会触发初始化或注册。registerNatives 调用真实汇编 `boom_system_register`，以 CAS 发布完整三槽表：currentTimeMillis、nanoTime、arraycopy。该表参照 [OpenJDK System.c](https://github.com/openjdk/jdk21u/blob/master/src/java.base/share/native/libjava/System.c)，独立 JNI 导出的 identityHashCode、三个标准流 setter 和 mapLibraryName 尚未在这一模块实现。

两侧原始 System `<clinit>` 的生成方法体和类状态函数按字节选择并链接，四个原生声明仍保持“无 Java Code”，没有计入 Java 方法生成量。独立验证核对源声明、内核散列、初始空注册、精确汇编、COFF 定义及导入；执行探针检查 PE 实际 IAT 解析到已有汇编运行时，避免将导入跳板地址误当作实现地址。

实际冷初始化测试由 8 工作者调用新入口，使两个类状态从未初始化变为成功，原始 System 方法执行后注册表才发布。每侧通过 600 组 JVM 数组复制对照，包含八种基本数组原始位模式、协变引用、部分复制后异常、空／类型／边界检查顺序、零长度和重叠；另通过 3,072 次时钟调用、8,192 次并发重叠复制。复制没有游戏堆分配，显式静止回收释放 773 个临时数组。错误检查直接核对 Context32，未声称完成 Java 异常物化。原始六枚举 values()、34 个常量和 49,152 次热初始化回归继续通过。

服务器／客户端完整批量生成含汇编分别为 213.795／218.401 秒；新增 native 模块各 1/1 单元汇编成功，完整独立校验通过。原 Java 方法生成量保持 498,179／562,769。候选未解析符号为 49,810／57,079：四个 native 方法符号得到定义，同时新增五个真实运行时导入，净增一个符号；该闭包没有纳入整个运行时 DLL，不能据此推算游戏进度。

`prepare-class-init-probe.py` 现支持 `--class-root loader:class`、`--entry loader:class:method:descriptor` 和 `--scan`。System.initPhase1 的保守直接符号扫描选入 692 个类、2,698 个 Java 方法及 3 个已绑定 native，收集 1,139 个前沿：605 个虚分派、359 个特殊字面量、98 个方法声明／缺失方法、73 个动态调用和 4 个签名多态请求。虚分派已经生成，但此选择器还未展开其共享表；动态目标也未展开。这是已发现前沿，不是完整动态可达性或 1,139 个独立未实现功能。扫描不输出可链接闭包，也没有执行 initPhase1。

Rust 177 项、Python 校验器 34 项和 fmt/clippy 通过。基础汇编运行时保持 v87 的 73 个源，dist 保持 v70。System 的标准流、类镜像、后续原生族、动态引导、完整启动阶段、Minecraft、世界、自动回收及游戏侧优化仍待完成。

## 批量数组克隆 v90（2026-11-25，完整游戏未启动）

schema 7 增加 `batch_array_clone.rs`。它将成功生成 Java 方法中的数组 clone 请求集中去重，按原始常量池数组所有者、组件定义加载器和数组 ID 生成入口。绑定核对原始 bootstrap Object 的 protected native clone 声明；数组公开 clone 协议单独处理，没有为普通对象 clone 伪造实现。共享池引用真实堆指针和 ABI2 类型表，执行使用既有纯汇编 `boom_array_clone`，基础运行时 DLL 保持 v87 的 73 个汇编源。

| 范围 | 自动生成 clone 现场 | 符号数组类型 | 新增汇编单元 | 全批生成含汇编 | 候选未解析符号 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 服务器 | 2,691 | 1,291 | 1/1 | 145.213 秒 | 49,809 |
| 客户端 | 3,050 | 1,589 | 1/1 | 151.840 秒 | 57,078 |

独立校验重新核对所有现场、原始 Method 常量、加载器、Object.clone 声明、源内核散列、精确汇编和 COFF。每个生成入口均在实际汇编堆与源数组元数据上执行，逐字节核对内容、精确运行时类型、新对象身份和浅拷贝；两侧另有 24/25 个嵌套数组及 272/295 个含非空引用的现场。每侧 8 工作者完成 8,192 次并发复制；内存不足、空引用、非法数组输入和既有异常保持检查通过。显式静止回收精确释放 8,192 个未保留副本，保留图继续通过检查。错误测试直接核对 Context32，未宣称完成 Java Throwable 物化或 catch 路径，也未开启自动 GC。

初始化闭包选择器继续沿真实函数引用自动选择 clone 入口和源池。六个 JDK 枚举的原始 `values()` 成功运行，共返回 12 个互不共享的数组，元素保持 27 个原始枚举对象的身份。独立来源选择校验通过，选入 12 个类、28 个 Java 方法；34 个常量、49,152 次热初始化及静态／字面量／副本根保持回归通过。

开发调度新增 `-ResumeBatch`，先检查编译器、输入锁、IR 身份和隔离目录，再直接重验已有汇编产物。实际两侧完成续验，错误编译器和目录输入拒绝测试通过；这不是跨编译器的机器码复用。Rust 175 项、Python 校验器 31 项、fmt/clippy 通过。dist 仍为 v70，System 启动、完整原版、世界和游戏侧优化仍未完成。

## 自动契约生成 v89（2026-11-25，完整游戏未启动）

新增 `batch_dispatch.rs` 与纯汇编 `batch_virtual_dispatch.inc`，在现有批量后端之后自动生成虚方法／接口调用的现场适配和共享选择表。一次扫描接收者祖先关系，再按已解析声明与调用类型去重选择；现场同时保留符号所有者、protected／数组接收者约束。选中目标使用实际方法包裹入口，保留 synchronized；未生成 Java 方法和 native 声明仍为真实外部依赖。

| 范围 | 自动生成现场 | 共享表 | 接收者行 | 新增汇编单元 | 完整批量生成含汇编 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 服务器 | 321,711 | 107,909 | 1,786,023 | 24/24 | 124.332 秒 |
| 客户端 | 358,825 | 119,555 | 1,911,911 | 26/26 | 127.650 秒 |

两侧独立来源、选择结果、MASM 和 COFF 验证通过，未解析符号分别由 373,848/418,531 降为 52,499/60,127。方法体生成数仍为 498,179/562,769，没有把新适配器算成新增原始 Java 方法。分派引入下游目标后仍存在 143/202 个未生成 Java 目标和各 322 个未绑定 native 目标；其他绑定按来源协议集中到 1,829/4,424 个兼容组。全输入影响排序不证明实际启动可达性。

新增开发调度程序 `Invoke-AutomaticTranslation.ps1`，自动完成锁校验、并行生成、实际汇编、独立验证和兼容汇总；按输入及工具散列管理隔离缓存，复用时重新检查。设计和当前限制见[自动翻译与兼容收敛设计](AUTOMATIC_TRANSLATION.md)。玩家启动器没有新增按钮。

实际执行选定 ByteBuffer.isDirect 现场和完整共享表，包含四个原始 Java 方法（含 Object.equals）、六行接收者选择；每侧四种接收者与 JVM 对照，8 工作者共 16,416 次调用，31 个错误场景及数组上的两次 equals 调用通过。原始方法和源表按字节复制，没有改写或回退；接收者使用汇编堆上的源物理布局，没有执行其 Java 构造器，接口分派也尚未在本次探针执行。热分派无游戏堆分配。服务器六枚举／四常量类的 v88 初始化执行回归保持通过。

Rust 174 项、Python 校验器 27 项及 fmt/clippy 通过。基础运行时 DLL 保持 v87 的 73 个汇编源，新增分派内核编入批量模块；dist 保持 v70。System 启动、完整原版、世界、自动回收与游戏侧多核/GPU 优化仍未完成。

## 静态字段与源初始化路径 v88（2026-11-25，完整游戏未启动）

schema 5 新增 `class-state` 模块。它从逐类重验过的源字段、ConstantValue 和 `<clinit>` 编译结果生成 64 字节 ABI2 类状态描述符、静态单元、失败原因根、初始化依赖与真实汇编入口。引用字段及失败原因位于连续根区；所有字段准备时保持零值，进入初始化后才按声明顺序赋常量，再初始化依赖并直接调用原始 `<clinit>` 方法体。静态物理槽均为 8 字节，以兼容现有宽度及 volatile 访问约定，声明的逻辑宽度另行记录。

常量赋值时机依据 [JVMS 21 §4.7.2](https://docs.oracle.com/javase/specs/jvms/se21/html/jvms-4.html#jvms-4.7.2) 与[初始化过程 §5.5](https://docs.oracle.com/javase/specs/jvms/se21/html/jvms-5.html#jvms-5.5)。父类先于递归枚举的相应接口，接口初始化本身不触发父接口初始化；接口枚举采用目标规范的非 abstract、非 static 方法条件。没有提前把任何有效类的状态设成成功，也没有为缺少原始 Code 的初始化器生成空实现。

| 范围 | 提供类状态 | 静态字段 | ConstantValue | String 常量 | 源初始化器 / 已生成方法体 | 依赖数 | 根单元 | 汇编单元 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 服务器及默认系统模块 | 53,589 | 92,116 | 48,701 | 12,850 | 10,069 / 10,053 | 81,463 | 106,504 | 7/7 |
| 客户端及默认系统模块 | 60,195 | 119,182 | 66,135 | 13,907 | 12,590 / 12,570 | 88,117 | 120,673 | 7/7 |

单个源初始化器尚未生成时仍引用真实未定义方法体；已有 71/84 个类层次缺口继续保留。Java 方法生成量和 727/1,001 个缺少定义诊断没有回归。两侧全量含汇编耗时 109.129/112.677 秒，各用 8 个构建工作者，并行测量不作为性能基准。方法汇编单元仍为 877/951，字符串 37/38、类型与字段元数据 11/12；新增类状态单独计数。连续根区当前最大汇编体约 8.45/9.54 MB，可超过普通方法体的 8 MiB 目标，不把它解释为游戏堆用量。

独立校验复用已检查的源 IR，重建常量位、字段声明、初始化依赖和每个初始化入口，核对状态零值、字段默认存储、根区、注册表、编码指令及 COFF 定义。检查结果不代表全部初始化器已执行。候选符号闭包中的数据/运行时类符号降为 40/44 个，但另外仍有 363,497/404,874 个调用适配、8,400/9,089 个特殊字面量解析以及 1,911/4,524 个方法实现符号；大量符号是同类实例，不能当作同等数量的独立人工功能。

新增依赖选择器从实际生成的函数引用追踪方法、类状态和静态字段。它选取源输出中的完整函数和类描述符，重新组织选定零值单元与根区；不反汇编已有程序，不改写方法体，不填补缺失方法。独立选择校验器逐项比较原始批量汇编、源 Code 散列、描述符、静态单元和 COFF 定义。

实际链接测试选择 StandardCopyOption、StandardOpenOption、LinkOption、AccessMode、FileVisitResult、Thread.State 六个 JDK 枚举，以及 XMLConstants、OutputKeys、Transparency、Connection 四个常量类。每侧自动选入 12 个源类、22 个 Java 方法与 49 个源函数；原始构造器和初始化器创建 27 个枚举实例，34 个数值/String 常量与 JVM 一致。8 个调用工作线程及 49,152 次热初始化检查通过，热路径没有新分配，完整静态/字面量图在显式静止回收后保持身份。此测试不执行 System 启动、String 完整类初始化或 Minecraft。

Rust 172 项、独立 Python 校验器 24 项通过；原有 13 个执行入口保持 755 组 JVM 对照和 1,510 次原生调用，类型检查 16 个入口保持 1,950 组 JVM 对照和 3,900 次调用。汇编运行时 DLL 保持 v87 的 73 个源文件，dist 仍为 v70。新依赖发现明确停在原始 System.registerNatives()V 的原生声明，不能用返回成功的空函数绕过。完整 System 阶段、原生绑定族、调用分派、类镜像、自动回收、实际原版世界与图形客户端仍须继续实现。

## 全量类型与继承字段接口 v87（2026-11-25，完整游戏未启动）

批量后端 schema 4 根据已核验来源生成 TypeDesc、普通 Java 对象布局、运行时堆标记表、按实际接收者查找的字段偏移记录和汇编解析函数。ID 仍是源计划身份，没有当作旧 VM 的小表下标使用。继承字段按声明类和字段索引识别；加入子类引用字段后，父类标量字段位置可以改变，访问时通过实际类型映射取得正确偏移。原始 String 布局和四个 final 字段接口仍由 v86 字面量模块拥有，避免重复定义。

原有类型表 ABI1 的 16,384 类型、65,536 行限制保留用于旧开发路径。ABI2 支持至 1,048,576 个类型/行，以静态槽区建立一次性的堆标记散列表，多个调用者用原子状态与地址等待协调初始化；热查询不分配游戏堆内存。字段公共内核先验证对象形状，再二分查找按源接收者 ID 排列的偏移，并检查负载边界、访问宽度、自然对齐和引用前缀。两个新增运行时文件均为汇编，DLL 从 71 个汇编源扩展为 73 个。

| 范围 | 类型描述符 | 堆标记行 | 字段解析函数 | 接收者字段偏移 | 元数据汇编单元 | 后端含汇编耗时 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 服务器及默认系统模块 | 109,803 | 104,059 | 101,598 | 305,429 | 11/11 | 106.172 秒 |
| 客户端及默认系统模块 | 123,477 | 117,018 | 117,324 | 338,217 | 12/12 | 110.175 秒 |

Java 方法生成量仍为 498,179/562,769，方法汇编单元为 877/951；字符串模块另为 37/38 单元。两侧同时各用 8 个构建工作者，时间不作为严格基准或游戏多核性能证据。不能相加两侧大量重叠的输入。缺少定义的方法仍为 727/1,001，另明确保留 71/84 个层次未完成的类和同数量未完成的数组描述符，不生成虚假的祖先关系，也不擅自安装可选 JAR。

独立校验器从源类清单重建加载器路由、祖先、物理字段布局和数组组件，对照元数据清单、编码 MASM、注册表、解析函数及真实 COFF 导出。未完成类初始化或静态字段不在本模块伪造为成功。生成方法中的初始化调用明确使用 Context32 的 boom_class_ensure32；旧 Context16 状态机不接受这些描述符。

源元数据执行验证在汇编堆上分配相应对象/数组物理形状，核对全部堆标记、实际类型、同类型 cast、字段偏移、96 个生成字段入口、8 线程查询和显式回收。有根时全部保留，移除根后全部回收；查询不分配堆对象。这部分不运行 Java 构造器或类初始化器。

另选取原始 Boolean、Byte、Character、Short、Integer、Long、Float、Double 的构造器及取值方法，连同原始 Number/Object 构造器依赖，从自研后端输出中提取未修改的汇编函数。每侧 1,826 组 JVM 对照、3,652 次直接构造器/取值调用通过，覆盖窄整数、符号扩展、原始浮点位、零和边界值；仍未执行这些类的完整初始化。既有 String 两个方法体和全部源字符串验证继续通过。

大表内核另用 131,071 行、200,000 类型容量的合成元数据验证冷建表争用、全部索引、字段二分查找、错误保持、重复标记拒绝和旧 ABI1 守卫。待处理 Throwable 可查询类型并进入 ABI2 捕获匹配，原始异常根和抛出位置保持。旧类型关系有 9,025 组 JVM 对照，旧方法类型检查 16 个入口有 1,950 组 JVM 对照和 3,900 次原生调用；13 个通用执行入口保持 755 组 JVM 对照和 1,510 次调用。Rust 171 项、Python 校验器 21 项通过。

元数据的连续注册表和 Row40 数据表保持原子生成，当前最大汇编体分别为 8,600,463/9,712,103 字节，超过普通方法体的 8 MiB 目标预算；它们没有被说成符合逐方法拆分上限，也不等于游戏内存用量。候选元数据可独立链接测试，但整批游戏代码仍未最终链接。类镜像、静态状态与初始化、调用分派和动态引导、其余 native、活动根和自动回收、System 启动、Minecraft 世界与客户端图形仍待完成。dist 保持 v70，所有游戏启动与世界标志继续为 false。

## 源字符串运行时接口生成 v86（2026-11-25，完整游戏未启动）

批量后端 schema 3 开始根据已核验的原始常量和 Java 字段布局生成实际运行时接口。每个源字符串常量池项自动获得汇编解析函数，跨源同内容常量按 UTF-16 码元去重，引用同一对象。字面量工厂、Latin1/UTF-16 编码、原子发布、地址等待和失败重试全部为汇编；翻译器只离线生成元数据和代码。字符串加载改为携带 Context32 的调用，避免尚未初始化的外部单元返回空引用。

对象使用原始 java.base String 的四字段布局，负载 14 字节，唯一引用前缀为 byte[] value；字段声明和散列与原始来源绑定。final String 的四个地址映射也由源字段计划生成。现有 VM 的专用 String 对象不参与该路径。字面量缓存按首次使用分配对象，设置两个根单元，显式回收只在所有来宾停止时进行。一般 String.intern、自动回收和原始 String 类初始化仍未完成。

| 范围 | 生成 Java 方法 | Java 汇编单元 | 字符串汇编单元 | 源字符串绑定 | 去重字符串 | 后端含汇编耗时 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 服务器及默认系统模块 | 498,179 | 876/876 | 37/37 | 1,041,357 | 358,555 | 118.130 秒 |
| 客户端及默认系统模块 | 562,769 | 950/950 | 38/38 | 1,068,081 | 374,760 | 121.499 秒 |

两侧并行运行，各用 8 个构建工作线程；时间不作为严格性能基准或游戏多核效果。独立校验对照全部源 IR 字符串、原始布局、编码内容、分页元数据、地址映射、解析函数与真实 COFF 导出。与 v85 同源方法比较没有汇编生成回归，缺少定义仍为 727/1,001。v86 改变字符串加载，汇编体不再声称与 v85 字节相同；生成数量也不代表运行时已全部链接。

实际执行验证把生成的完整字面量模块与汇编堆服务链接，从批量输出中选择两个未改写的原版 Java 方法体 String.value()、String.isEmpty()。服务器 358,555 条、客户端 374,760 条实际源内容均做 JVM 字节/编码/哈希对照；分别执行 717,110/749,520 次原版 Java 方法体，另核对跨常量池身份、8 个调用工作线程和显式回收后的根保持。未执行类初始化包装、完整 String 类初始化或 Minecraft。

底层工厂另通过 2,782,152 次原生调用，覆盖所有 UTF-16 单码元、未配对代理项、最长合法常量、紧凑与非紧凑编码、平面与分页输入、冷缓存争用、无额外分配的热缓存、OOM 清理与重试。171 项 Rust 测试、17 项 Python 校验器测试、13 个既有执行入口的 755 组 JVM 对照和 1,510 次原生调用通过。运行时 DLL 保持 v81 的 71 个汇编源，新工厂和生成模块单独链接测试；dist 保持 v70，启动器没有新增按钮。

该进展只完成一类可复用契约生成及其实际执行闭环。普通 Class 镜像、静态状态和初始化、通用字段/运行时类型表、调用分派和动态引导、native 函数族、活动根和自动回收、System 启动、Minecraft 入口及世界测试仍须继续实现。全部游戏启动和世界标志保持 false。

## 系统模块与有界汇编单元 v85（2026-11-25，完整游戏未启动）

批量流水线新增 `ClassInputs` 提供器，读取旧 java.base 清单或 `prepare-jdk-classes` 生成的默认系统类清单。原始模块图、包归属和定义加载器直接来自锁定 JDK；三个编译阶段复用同一包路由规则，保留 bootstrap、platform 与 application 身份。已解析系统模块包中的缺失类不会落入应用 classpath 查找。旧游戏执行链接器暂不扩大其 VM 适配范围。

两侧默认图均为 63 个模块、772 个包、25,704 个类：bootstrap 16,913，platform 4,381，application 4,410。独立校验器核对来源字节、类覆盖、模块描述符和包归属；开发 JVM 在不初始化类的情况下，对两侧各 25,704 个类的实际模块与加载器逐一核对，全部一致。该对照不执行 Minecraft，也不证明模块访问控制或模块运行时已经完成。

服务器新计划为 53,660 类、530,837 方法，其中 498,906 个含 Code；客户端为 60,279 类、601,772 方法，其中 563,770 个含 Code。类解析与符号 IR 失败均为 0，完整计划和源 IR 独立校验通过。服务器 IR 含 17,599,297 条原始指令，首次生成 97.844 秒；客户端为 19,066,953 条，67.382 秒。生成过程中两侧并行运行，时间受各阶段重叠负载影响，不是严格性能基准。

固定 256 类的源 IR 分片会让少数 JDK 数据类生成约 568 MB 的单个汇编文件，原始全量汇编任务在单个汇编器 CPU 时间超过 1,100 秒后仍未完成，因此主动停止并保留全部原始生成物。批量后端 schema 2 将 IR 分片与汇编单元分开：方法保持完整，按 8 MiB 方法体字节预算分组；公共符号和外部引用在各单元重新声明，通过真实重定位跨单元连接。单个超预算方法保持完整，声明会增加文件大小，不把预算解释为文件总大小上限。

| 范围 | Java Code 方法 | 生成 MASM 方法 | 缺少定义 | 成功汇编单元 | 后端含汇编耗时 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 服务器与默认系统模块 | 498,906 | 498,179 | 727 | 832/832 | 105.776 秒 |
| 客户端与默认系统模块 | 563,770 | 562,769 | 1,001 | 904/904 | 103.796 秒 |

独立校验覆盖全部 210/236 个 IR 分片及全部 COFF 单元，核对每个方法所属单元和精确导出集合，拒绝缺少对象文件或多出的伪方法定义。另对拆分前后全部方法体逐字节计算散列，分别保留 5,525,077,230/5,999,244,246 个原始汇编体字节，没有改写或删除方法。停止的大文件运行不记作汇编成功，也不将这次构建加速解释为游戏性能提升。

与 v84 按同一加载器、类来源与散列、方法名/描述符和 Code 散列匹配，原服务器 369,708 个、客户端 434,572 个 Java 方法全部仍在新输入中。服务器从 367,905 增至 368,981 个可生成方法，消除 1,076 个旧失败；客户端从 431,049 增至 433,571，消除 2,522 个旧失败；没有原先生成、现在失败的方法。另外新增的 129,198 个系统模块 Java 方法均生成汇编，另行统计，不混入旧方法改善量。剩余生成失败均为原始输入中没有定义的类，主要来自可选第三方接口。

170 项 Rust 测试、16 项独立 Python 校验器测试、13 个现有执行入口的 755 组 JVM 对照和 1,510 次原生调用通过。运行时 DLL 仍为 v81 的 71 个汇编源，数值汇编内核不变，dist 仍为 v70。当前候选符号闭包还包含数据、字面量、分派和原生契约，不能把 727/1,001 当作全部运行时缺口。真实 System 启动、原版入口、隔离世界、自动回收和客户端执行仍未完成。

## 批量汇编后端 v84（2026-11-25，完整游戏未启动）

新增 `boom compile-translation`，把持久化符号 IR 接到共享操作数校验器和 MASM 生成器。类、方法、数组和字段声明先取得符号身份，通用层次与紧凑布局规则从旧链接器抽出复用；各分片无需等待被调用函数先生成。原始 class 的散列、继承、字段、nest、方法声明、Code 散列和常量均重新核对，单个方法的能力缺口记录为诊断，其他方法继续处理。

虚调用、动态引导、特殊字面量解析及原生函数保留为真实外部绑定请求；没有占位实现或 JVM 回退。每个 Java 方法记录操作数校验、汇编生成和失败阶段；native/abstract 仅为声明。候选引用槽和 Java 对象布局均不代表已接入活动根、安全点或现有 VM 特殊对象布局。完整 JPMS 访问、额外系统模块、运行时绑定、最终链接和原版启动仍待完成。

补齐纯汇编 frem/drem 内核，使用二进制整数除余处理原始浮点位，覆盖次正规数、无穷和正负零，NaN 采用明确的规范化策略。100,578 组 JVM 对照和 201,156 次原生内核调用通过，其中一轮由 8 个测试工作线程执行。该结果只证明取余内核，不代表游戏或汇编调度器的性能验收。

全量验证发现并修正了两项通用 MASM 输出问题：外部数值阈值显式声明 DWORD/QWORD 访问宽度，长方法描述符注释按行分段。类型检查修正接口数组的校验赋值规则，并将其与控制流合流使用的名义子类型关系分开；合流消除冗余类型并保持交换性、幂等性和循环稳定。JDK 生成的模块方法还需要合法的返回时丢弃剩余栈值规则。相关修复均进入共享后端或通用类型规则，没有逐个改写原版方法。

新增独立批量产物校验器，检查源方法覆盖、Code 身份、散列、引用槽边界和真实 AMD64 COFF 符号，并拒绝外部 JVM/C 运行时导入或把未解析绑定伪装成函数定义。165 项 Rust 测试和 13 项 Python 校验器测试通过。游戏运行时 DLL 仍为 v81 的 71 个汇编源，另加入由生成程序共享的数值汇编内核；dist 仍为 v70，启动器没有新增编译按钮。

真实输入结果（两侧同时运行，各用 8 个编译工作者；耗时含来源校验、代码生成和汇编，不含独立校验）：

| 范围 | 含 Code 方法 | 已生成 MASM 方法 | 缺少定义 | 汇编成功分片 | 耗时 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 服务器与 java.base | 369,708 | 367,905 | 1,803 | 139/139 | 117.831 秒 |
| 客户端与 java.base | 434,572 | 431,049 | 3,523 | 165/165 | 114.712 秒 |

两侧汇编器失败均为 0，独立覆盖、来源、引用槽及 COFF 符号校验均通过。服务器产生约 2.44 GB 汇编、425 MB COFF；客户端约 2.92 GB 汇编、508 MB COFF。生成量不等于执行覆盖，两侧清单大量重叠，不可相加计算进度。共享后端的 13 个可执行入口另通过 755 组 JVM 对照和 1,510 次原生调用。

仅对当前候选对象做符号闭包核对，服务器还缺 501,944 个唯一符号，客户端 609,961 个。大量符号对应按类/字段/常量池生成的数据和适配实例，并非同等数量的人工功能实现；但它们也证明“剩余失败方法数”不能用作全部兼容缺口。服务器分为数据与运行时符号 148,527、调用适配 235,372、字面量 116,865、方法实现 1,180；客户端分别为 185,164、276,619、143,075、5,103。这不是最终链接器或运行时语义验证，实际入口闭包及已有运行时适配后仍需重新核对。

检查点存档为 `.boom/releases/v84-batch-assembly-20261125`，保存编译器、既有汇编运行时、696 个来源文件、汇总和独立校验；大体积候选产物以原始输出目录及散列引用保存。所有游戏启动、世界创建、最终链接和自动回收标志继续为 false。

## 符号 IR 检查点 v83（2026-11-24，完整游戏未启动）

新增与链接无关的符号字节码前端和 `boom lower-translation` 批量入口。它消费 v82 计划并校验原始类和 Code 来源，保存具名类型、字段与方法、原始 bootstrap 与参数、精确数值位模式、UTF16 常量、wide/分支/switch、控制流块和原始异常行顺序。未知类、方法和引导不在这一阶段要求运行时实现；native/abstract 仅保留声明。单个方法失败不会阻止其他方法生成 IR，结果分别记录诊断和状态。

服务器 35,563 类中全部 369,708 个含 Code 的方法生成 IR，含 7,169,397 条指令和 1,084,267 个块；客户端 42,182 类中全部 434,572 个含 Code 的方法生成 IR，含 8,637,053 条指令和 1,278,182 个块。两侧前端失败与类失败均为 0。独立 Python 校验器重新读取原始 class，逐条核对指令、操作数、常量、方法/字段声明、Code 散列、控制流和异常顺序，完整覆盖校验通过。两侧输入大量重叠，数量不能相加作为独立完成量。

首次运行曾有 3,801 个方法因错误复用接口静态调用的 Java 8 版本检查而失败；修正通用 InterfaceMethodref 符号解析并加入 Java 6 回归后，整组失败被消除，无逐方法重写或占位返回。真正的接口静态/special 调用仍保留 Java 8 版本约束。

IR 按 256 类压缩分片，可校验复用与选择性重建。8 工作者首次生成在两侧并行运行，服务器耗时 72.981 秒、客户端耗时 79.926 秒；服务器 139 个分片全部复用耗时 19.368 秒。人为损坏一个 ZIP 分片后，138 个复用、1 个重建，所有类载荷散列一致，耗时 25.404 秒。当前缓存按完整输入计划和编译器身份失效，尚未实现最终机器码缓存或更细的方法依赖失效。

既有汇编后端接入共享指令流，额外核对类型降低消耗的指令边界。修复版通过 158 项 Rust 测试、9 项 Python 校验器测试、755 组 JVM 对照和 1,510 次原生执行；原始 primordial Thread 构造路径的汇编回归也通过。上述 Thread 检查仍只覆盖已定义的 VM attach 配置，不代表普通 Thread.start/exit 或完整系统阶段。

此检查点未将持久化 IR 接到整批类型/布局/访问验证与汇编生成，也未完成 System 启动、Minecraft 入口、世界创建和自动回收。游戏运行时仍为 v81 的 71 个汇编源，未新增 Rust 游戏运行逻辑；dist 仍为 v70，启动器没有新增编译按钮。

## 分析工具检查点 v82（2026-11-24，未新增游戏代码生成）

主线改为[批量翻译流水线](TRANSLATION_PIPELINE.md)，当前完成第一阶段全量清单与依赖计划。`boom plan-translation` 使用锁定输入、Java 21 multi-release 选择和定义加载器身份，并行扫描原版、依赖与 java.base，分别记录类、字段、方法 Code 散列、调用和特殊接口。单个方法的结构问题会进入清单，不再阻止其他方法扫描；来源散列或锁损坏仍直接失败。

真实服务器输入：35,563 类、388,692 方法、369,708 个含 Code 的方法全部完成结构扫描；类解析失败为 0，8 工作线程耗时 78.295 秒，输出 215,215 个批次、4,066 个审查组。客户端输入：42,182 类、459,627 方法、434,572 个含 Code 的方法完成结构扫描，类解析失败为 0，耗时 95.466 秒。两侧清单存在大量重叠，虚调用使用保守源图，不能据此推算真实启动覆盖或尚欠工作量。

独立 Python 校验器检查产物散列、完整方法归属、定义加载器身份、依赖图、强连通分量、调度顺序、根可达性及审查组。150 项 Rust 测试和 4 项校验器测试通过；校验器能拒绝散列损坏、方法漏项和已重新计算散列的错误批次。fmt 和 clippy 通过。

此阶段没有类型/布局/链接验证结果，也没有生成新增游戏汇编；后续需完成符号 IR、通用布局及批量后端接入。游戏运行时与其验证范围仍为 v81 的 71 个汇编源，System 完整启动、Minecraft 入口、世界创建和自动回收仍未完成。启动器未新增玩家编译按钮，dist 仍为 v70。


## 开发检查点 v80–v81（2026-11-24，完整游戏未启动）

Class.classValueMap 使用 CVAL64/1 的按类型引用单元，不改变八字节 Class 镜像布局。字段操作仅接受来源匹配的原始 java.lang.ClassValue 包调用者，校验原始 transient 字段声明；模块内的运行时类型回调验证非空值确为 ClassValueMap。每个引用单元均进入静态根，读写为对齐的汇编引用访问，初始化锁和发布栅栏仍由原始 Java 路径另行承担。

原始 ClassValue.<clinit>、getCacheCarefully 与 ClassValueMap.getCache 经后端生成汇编并执行。6 组 JVM 对照覆盖 Object、String、两个基本类型、引用数组及 null。8 线程执行 8192 次 VM 字段写入和 8192 次原始 Java 读取，未出现撕裂或热游戏堆分配；错误值类型、外来堆、非法接收者和已有异常均拒绝，显式回收后缓存图保持。测试使用明确的 VM Map 对象夹具，未执行原始 ClassValueMap 构造器与 initializeMap 写入路径，不代表完整 ClassValue 或弱引用回收已完成。

新增 shutdown.asm 和来源校验的 beforeHalt/halt0 绑定。SHUT32/1 记录原子退出通知，halt0 以完整 32 位状态调用 Windows ExitProcess，不正常返回。原始 Shutdown.<clinit>、Lock 构造和 halt 监视器路径在本项目创建的 7 个子进程中执行，0、1、23、255、-1、INT_MIN、INT_MAX 与 JVM 的退出码一致。8 线程的 8192 次原生通知没有游戏堆分配，已有异常、错误元数据和缺失状态参数不能触发退出。原始 Java beforeHalt 调用者和 runHooks 未在此次测试执行，JFR 不受支持。

绑定边界参考锁定系列的 [OpenJDK 21.0.13 native 桥](https://github.com/openjdk/jdk21u/blob/jdk-21.0.13%2B3/src/java.base/share/native/libjava/Shutdown.c) 与 [VM 退出入口](https://github.com/openjdk/jdk21u/blob/jdk-21.0.13%2B3/src/hotspot/share/prims/jvm.cpp)。未引入其 C/C++ 游戏运行时，实际绑定由本项目 MASM 实现；Java hook 顺序仍归原始 Shutdown 代码。

当前构建为 71 个汇编运行时源。Class 名称与启动类查找回归通过，fmt、clippy 和 145 项 Rust 测试通过。真实 System.initPhase1 编译分析已推进到 SecurityManager.addNonExportedPackages 所调用的 ModuleLayer.modules。完整阶段尚未链接或执行，游戏与世界创建未完成，dist 保持 v70。


## 开发检查点 v79（2026-11-24，完整游戏未启动）

新增 ClassLoader.findBootstrapClass 私有 native 的来源校验与汇编服务，复用 FNAM96/1 的加载器目录、哈希碰撞比较和规范 Class 镜像。它使用 bootstrap 可见性，不初始化查询目标；查找缺失返回 null，已有但缺少可执行映像元数据的目录项仍以 UnsatisfiedLinkError 拒绝，不能伪装成类不存在。锁定 JVM 的 findBootstrapClassOrNull(null) 返回 null；这与 Class.forName0(null) 的 NPE 路径分开实现。

原始 ClassLoader.<clinit>、checkName 和 findBootstrapClassOrNull 经自研后端生成汇编并实际执行。15 组 JVM 对照覆盖核心类型、缺失类、空名称、null、数组形式、斜杠、基本类型名、NUL、Unicode 和平台加载器可见性；8 线程 2048 次预热查询无游戏堆分配。另验证未链接的已存在目录项抛出真实 ULE。原始 Class.forName 回归的 39 组 JVM 对照和 8 线程验证通过，fmt/clippy 及 145 项 Rust 测试通过。

真实 System.initPhase1 编译分析已推进到 ClassValue.getCacheCarefully 读取 Class.classValueMap 的边界。Class 镜像为 VM 自有布局，不能按 JDK 的普通对象偏移读写；下一步需有来源校验的按类型缓存引用表及内存根。完整 System 阶段、Minecraft 启动与世界创建仍未完成。


## 开发检查点 v76–v78（2026-11-24，完整游戏未启动）

UNSF112/3 提供 12 个原始 native 声明及一个经源校验的 Java intrinsic。objectFieldOffset1 只查声明类本地字段，不使用公开反射过滤器；缺失字段抛出 detailMessage 为 null 的 InternalError。BOOI cookie 通过 FLDS144/5 按实际接收类型映射地址，兼容子类引用前缀导致的基本字段位移。布尔 CAS 保留原始 compareAndSetBoolean、compareAndSetByte、bool2byte Java 体，底层 compareAndExchangeByte 以 LOCK CMPXCHG BYTE 实现并返回有符号旧字节。引用字段访问仍未完成。

17 组 JVM 对照覆盖继承、同名字段、布尔数组、字节交换、静态布尔字段、缺失/含 NUL 的名称、null 和无目标初始化。8 线程 960 次独立调用通过；512 轮共 4096 次布尔竞争每轮恰有一个成功者，热循环无游戏堆分配。原始 Module 原生访问授权包装器尚未独立执行验证。

String.getChars 的范围算法与调用顺序通过原始 String/Preconditions Code 和来源校验；范围检查、十进制错误消息与 UTF16 复制均由汇编执行，原始 getChars 和范围辅助 Java 体未执行。48 组 JVM 对照及 2048 次八线程调用覆盖 UTF16、边界、null 顺序和范围消息；helpful NPE 消息未声称完全一致。

Class.getCanonicalName/getSimpleName 根据真实 InnerClasses/EnclosingMethod 生成名义类型元数据。CLNM64/2 使用独立缓存根与锁，区别 getName 别名、null、空名称和新分配缓存 String；不能以驻留模板冒充新名称。73 组 JVM 对照和 2048 次八线程调用通过，另验证显式回收后的身份保持与热查询零游戏堆分配。原始 Class 名称 Java 体未执行；隐藏类、动态新定义类和多个应用定义加载器尚未验证。

同一构建的 Unsafe 启动、Class.isInstance 和 32768 轮 fullFence 回归通过。fmt、clippy 和 145 项 Rust 测试通过，运行时仍为 70 个汇编源。System.initPhase1 的真实编译分析推进到 ClassLoader.findBootstrapClass，尚未完成整个阶段的链接或执行。自动回收、安全点、完整标准库和 Minecraft 入口仍未完成；dist 保持 v70，不标记可启动游戏。


## 开发检查点 v75（2026-11-24，完整游戏未启动）

Unsafe 部分注册表增加原始 public native fullFence，已验证声明的访问标志和描述符。汇编在校验接收者、运行时池及注册状态后执行真实 MFENCE；不读取不存在的偏移参数，不分配游戏对象。UNSF112/2 的新表含 10 个已实现入口，新运行时同时接受旧的 9 入口 ABI2 池。

原始 Java 测试方法中的普通静态 int 存储、fullFence、相反方向读取和复位均由自研后端翻译执行。2 个执行线程完成 32768 轮测试，共 65536 次栅栏操作，没有出现禁止的双方同时读零结果，热执行没有游戏堆分配；锁定 JVM 的同等轮数也没有出现该结果。这仅验证该内存顺序场景，不能记作完整 Java 内存模型或游戏多核优化完成。既有 Unsafe 原子操作、启动和私有入口拒绝回归也通过。

System.initPhase1 编译现阻塞于 Unsafe.objectFieldOffset1(Class,String) 的原生绑定；下一步需补齐实例字段偏移与所需布尔原子操作。原版系统初始化、Minecraft 入口执行、世界创建仍未完成。


## 开发检查点 v74（2026-11-24，完整游戏未启动）

record 的 ObjectMethods.toString 通过源校验后降级为编译器自有字节码，随后由同一后端生成汇编。Record 属性中的组件顺序、常量池 getter、final 实例字段、原始引导方法和生成来源均参与校验。生成代码读取实际字段，不能调用被覆盖的访问器替代；内部类名称取自 InnerClasses，自顶层包含 `$` 的类名与局部类名分别处理。空 record 使用共享常量文本，其他已验证输入执行字符串拼接。12 组 JVM 对照和 2048 次多线程调用覆盖整数边界、boolean/char、String/null、代理项字符、访问器覆盖、空 record 身份与名称；名字不符和 setter 句柄均拒绝且不生成程序。equals/hashCode 引导未实现；一般 Object、Thread、float/double 组件文本没有执行对照覆盖，不能记作完整 record 支持。

Class.isInstance 使用真实类镜像和运行时类型表，在汇编中执行与 instanceof 相同的加载器身份和子类型判定。141 组 JVM 对照及 2048 次多线程调用覆盖 null、基本类型/void、接口、继承、数组协变和目标类不初始化。原始 public native 声明单独校验。测试尚未覆盖多个应用定义加载器。

允许原始 Module.implAddEnableNativeAccess 包装体进入普通 Java 到汇编路径，仍由正常成员访问检查和后续 Unsafe 能力检查约束；没有跳过底层操作。最新 System.initPhase1 编译前沿为缺少汇编绑定的 Unsafe.fullFence，系统阶段仍未编译完成或执行。v73 的稳定开发存档与分项报告保留，发布目录仍是 v70。


## 开发检查点 v73（2026-11-24，完整游戏未启动）

本检查点累计纳入 v72 字段反射工作；稳定发布仍为 v70。交付游戏运行路径保持汇编，Rust 仅生成代码，C#/JVM 仅作开发验证。

- Field 的声明查找、名称、类型、修饰符、所属类、比较与散列由 FLDS144/4 元数据和汇编服务实现。NoSuchFieldException 保留请求名称；查找不初始化目标类。
- 原始 ThreadNumbering 的 Java 初始化、Unsafe.staticFieldBase/Offset 包装和 getAndAddInt CAS 循环实际翻译执行。8 线程产生 8192 个连续且不重复的编号，另验证有符号溢出和静态根回收后保留。尚未将该 Java CAS 循环改写成 XADD。
- Unsafe 绑定扩至 9 个源校验入口，UNSF112/2 支持 int[] 和链接静态基本类型单元的 volatile/CAS；拒绝任意裸地址和引用单元 CAS。
- 字段过滤采用每类型原子注册与首次反射查询快照。已有缓存不会被晚注册追溯修改；显式驱逐夹具后会应用新过滤。仅接受经控制流证明的常量 Class + 两个字面量 + Set.of 形状。完整 Java Set 工厂/注册调用仍受 System 启动门控，SoftReference 自动清理未实现。
- 分派 ABI4 为 Constructor/Field 提供经原始方法校验的 Object.equals/hashCode 和 Member 元数据方法桥接。CCTR160/2 与 FLDS144/4 在离线阶段预计算不可变原始 toString 文本，汇编每次返回新 String；未实现泛型文本或 setAccessible。
- 原始 StringConcatHelper.prepend 使用新的汇编 String.getBytes UTF16 实现；两个复制 ABI 对照 JVM 的空指针、边界、32 位位移回绕和代理项，并在 8 线程下执行 6144 次热调用且不分配游戏对象。Latin1 目标不在当前存储配置范围。
- 虚调用发现使用每方法的新增接收类型游标和已验证类型 ID，避免重复读取每个候选类文件；原始类字节的来源和散列校验保持。元数据定义允许进入类表，原始不透明布局的 Java 方法体继续拒绝执行。

最新 System.initPhase1 编译检查在约 10 秒内定位到 `jdk/internal/misc/ThreadTracker$ThreadRef.toString` 的 `java/lang/runtime/ObjectMethods.bootstrap`；该 record 引导协议尚未实现，检查没有执行 System 启动，更没有启动 Minecraft。报告见项目忽略的 `.boom/current-development-status.json` 和相应测试目录。完整系统阶段、标准库与原版链接、活动栈根和安全点、自动内存回收、客户端图形/音频仍需完成。

更新日期：2026 年 11 月 24 日
主目标：自研 Java 字节码到汇编后端，逐步覆盖 Minecraft Java 版 1.21.1

当前继续推进首个实际可启动版本，并通过启动器的启动流程启动。整数/对象/字符串探针、帮助输出和 JVM 对照不算达标。当前尚未实际启动完整原版，继续优先验证无需账号的部分。

## 当前结果

已经完成 `i32-v2` 和新增 `numeric-v1` 子集的真实编译链：读取 `.class`、解析常量池与方法、解码字节码、检查控制流与局部变量、生成 MASM 汇编、汇编与链接、执行原生 DLL。数值后端现已支持 I/J/F/D、混合参数、转换和整数除零传播。代码生成由本项目 Rust 后端完成，未调用 GraalVM、LLVM 或 C 编译器生成目标算法。

当前 `program-v3` 已在一个输入集合中执行多个直接 Object 子类的具名对象、字段、构造、实例调用、引用数组、静态对象状态和有界递归。后续 program-v4 至 v9 增加了字符串、镜像、类型检查、接口和封闭应用类继承执行；所需标准库及完整游戏链路仍缺失。

用户确定的语言边界为：**游戏逻辑、运行时和游戏侧优化全部使用汇编；翻译器与启动器可以使用其他语言。** Rust 仅用于翻译器、启动编排和开发测试，C# 仅用于启动器及独立测试宿主。新增 `native/runtime/parallel.asm` 以汇编实现多核调度；独立 `native/probe/main.asm` 可与生成的计算内核直接链接为 EXE，无需其他语言的执行宿主。

目标方法的运算在生成的汇编机器码中执行；JVM 只承担独立对照。当前还未实现完整类、完整 Java 运行时或整个 Minecraft 程序，**没有成功启动完整游戏**。

## v71 开发线：原版启动依赖

`inet_address.rs` 从锁定 java.base 校验 InetAddress、Inet4Address、Inet6Address 的原生声明、类来源、字段布局和构造器方法身份，生成 IADR80/1、IADR80/2 元数据。汇编核对类初始化线程、类型、字段边界、构造器身份并发布缓存。IPv4/IPv6 的 init 只缓存构造器，不调用构造器体；没有将 JNI 元数据缓存记成网络后端完成。独立原始 classfile 校验包含父类字段布局和构造器 Code 摘要。

网络能力查询由汇编实际调用 WSAStartup、socket、closesocket 和 WSACleanup。每个映像缓存一次 IPv4/IPv6 结果，并读取原始 InetAddress Java 属性快照；10 组设置与 JVM 对照、8 线程 10,240 次查询通过，查询不分配 Java 堆对象。暂时在首次查询探测，完整 libnet 加载时机、DNS 和 TCP/UDP 尚未完成，不能将此项记成完整网络兼容。

原生版本明确采用禁用 finalization 的策略，绑定记录 `finalization_policy=disabled`。原始 Finalizer.<clinit>/getQueue 及队列构造器已编译成汇编并实际执行；8 线程 1024 次调用保持同一队列，静态字段和显式静止回收检查通过。启用 finalizer、自动回收和安全点仍未实现。

`BootLoader.setBootLoaderUnnamedModule0` 的汇编服务核对真实 Module 字段，并向模块表的独立 GC 根发布规范对象。编译器为 bootstrap 未命名模块分配表项，加载服务返回同一对象。测试实际执行原始 Module 构造器，另外使用明确的 BootLoader 描述符与根表夹具验证初始化线程、8 线程 1024 次发布、身份冲突、根表边界及回收后存活；没有执行完整 BootLoader Java 初始化。

启动编译检查依次越过 InetAddress.init、IPv6 查询、Finalizer 查询、BootLoader 模块发布和 Inet4/Inet6 元数据初始化。String.replaceFirst 接入原始 Java 包装体与 Pattern/Matcher 依赖；桥接体及全部方法属性的原始字节一致性已验证，正则执行尚未验证。放宽早期 1024 方法/类预算，方法图上限为 65536、源类上限为 8192；运行时的类型表、回溯表和深度限制仍独立检查。包含 1101 个方法的完整程序通过 8 线程 8816 次执行检查。翻译器复用 JAR 中央目录，每次取类仍校验原始 SHA-256；新增测试覆盖多版本条目、不同 JAR、错误摘要与缺失条目，Rust 测试合计 145 项。

最新 System.initPhase1 发现阶段阻塞在 Thread$ThreadNumbering.<clinit> 的 Class.getDeclaredField("next")。后续还需相应 Field 元数据、Unsafe 静态字段基址/偏移和原子访问。Minecraft 原始服务器 main 的独立编译仍被 System.setErr 的完整启动阶段约束拒绝。这些检查没有执行游戏入口。此开发线尚未替换 dist 的 v70 检查点；系统启动阶段、Minecraft 游戏启动与世界创建均未完成。

## v70：CharSequence 替换和内部字符串编码

新增 `string_sequence_replace.asm`，复用已生成的 CharSequence.toString 汇编分派。45,388 组 JVM 对照检查长度、内容哈希、对象身份、自定义回调顺序、null 返回、异常和实参别名；65,536 组检查全部 UTF-16 输入码元。合计 221,848 次原生对照执行。空字符串配空目标的结果必须是新对象，已据原始 StringBuilder.toString/new String 的行为修正。原始 String.replace(CharSequence,CharSequence) Java 包装体没有执行，回调的实际 Java 体由本后端生成汇编并执行。

完整汇编 DLL 另通过 VM 对象夹具检查该服务、原始回调 Throwable/PC、8 工作线程的 1024 次替换、1024 次满堆无匹配零分配、OOM 和显式回收恢复。内部 String.coder 的固定 UTF-16 属性经原始 StringConcatHelper.mix/checkOverflow 的 80 组 JVM 对照，参考 JVM 关闭 compact strings；null 和溢出检查原始 Throwable 与方法来源。相应 API 的原始声明、调用常量池和源码摘要保留在产物中。

旧 join、Class.forName、存储配置/位转换和 Java 桥接回归通过，144 项 Rust 测试、fmt/clippy 通过。Constructor.class 的独立 Class.forName 检查仍触发 System 属性启动限制，只保留依赖检查记录；没有把它记作初始化完成。运行时新增一个文件，共 68 个汇编源。真实 System.initPhase1 编译推进到 java.net.InetAddress.init；系统启动、完整游戏与世界创建仍未完成。

## v69：固定字面量 replaceAll 等价优化

`literal_regex.rs` 从调用方法的原始字节码证明两个替换实参，确认控制流无法跳过任何字面量加载，再生成 `boom_string_replace_literal_chars` 调用。汇编适配器使用独立参数区，复用已有字符替换内核，不修改 Java 操作数槽。Locale 的固定分隔符调用因此继续推进，其他未证明的正则仍明确拒绝。

65,995 组 JVM 对照和 131,990 次原生执行覆盖所有 UTF-16 输入码元、内容和对象身份、null、BMP 与代理码元输入、ldc/ldc_w。独立 classfile 校验核对 9 个调用点、2 个宽常量加载及所有分支/处理器入口。7 类不满足证明条件的调用被拒绝，包括元字符、相同替换、代理模式、替换转义、空模式、动态实参和绕过字面量的分支。完整运行时 DLL 另检查原生适配器、pending 上下文、null、满堆 1024 次无匹配零分配、OOM 和显式回收恢复。

原字符替换和反射构造回归、143 项 Rust 测试、fmt/clippy、monitor ABI、启动器无界面检查与独立多核汇编探针通过。运行时仍为 67 个汇编源文件。原版 System.initPhase1 已推进至 HexFormat.escapeNL 的 String.replace(CharSequence, CharSequence)；系统启动、完整游戏和世界创建仍未完成。

## v68：反射构造和 UTF-16 字符串操作

新增 `reflect_constructors.rs` 离线元数据规划和 `reflect_constructors.asm` 游戏运行时。175 个原始构造器声明经独立 classfile 校验，29 个构造器生成实际汇编调用工厂，14 个 API 调用点核对原始声明。75 组 JVM 对照覆盖无初始化查找、参数和异常类型副本、泛型与注解元数据保留、17 参数调用、八种基本包装类型及拓宽限制、引用类型、private/nestmate/同包访问、枚举拒绝、构造异常包装和初始化失败链。八线程执行 1024 次冷构造，只初始化一次且对象身份独立。另检查 pending 上下文、外堆/损坏令牌、未链接构造器、满堆 OOM 不被包装以及显式回收后恢复。

完整汇编运行时 DLL 通过 VM 调用点描述符夹具执行相同构造服务，实际调用生成的目标 Java 构造器并检查 InvocationTargetException 与回收后的对象图。Class/Constructor API 的原始 Java 包装体没有执行，VM 对象表示也不是 OpenJDK 私有字段布局；setAccessible、安全管理器、通用反射和自动回收仍未完成。

String.codePointAt 通过 67,292 组 JVM 对照和 134,584 次原生执行；regionMatches 两个重载通过 266,511 组 JVM 对照和 533,022 次原生执行。覆盖代理对、孤立代理码元、Unicode 大小写、区段边界、负长度和极值索引、null 与短路顺序。所有游戏侧实现均为汇编。

142 项 Rust 测试、fmt、clippy、旧 Class.newInstance、完整 char[] 字符串构造、Runtime 处理器/堆查询、通知和 monitor ABI 回归通过。启动器已重建并通过无需桌面的验证，独立多核汇编探针覆盖 65,539 例及 1/2/4/8 工作预算。运行时为 67 个汇编源文件。原版 System.initPhase1 编译已推进到 Locale 初始化的 String.replaceAll；原版仍未启动，也未创建世界。

## v67：处理器与对象堆资源查询

新增 runtime_resources.asm 与 RUNT64/ABI1，执行 Runtime 的四个资源 native 查询。原始 Runtime.getRuntime、单例初始化器和私有构造器实际执行，八线程首次调用只创建一个单例。native 接收者经过同堆所有权和精确类型校验；错误类型、外堆、null、待处理上下文和非法策略分别验证。派生 Runtime 的覆写分派仍未完成。

处理器查询通过 28 组 JVM 对照，测试进程和独立 JVM 子进程使用相同的 1/2/4/8/16 个逻辑处理器及原始亲和性设置；八线程另执行 1024 次冷调用。实现查询实际 Windows 进程与 Job 组信息，没有把编译机核心数写入产物。改变 Job 组限制和多处理器组硬件尚未测试，报告中单独保留该范围。

内存三个查询以实际对象区容量、完整分配块跨度和回收后的计数为基准，不与 JVM 的不同布局逐字节比较。1024 次并发分配/查询、满堆零分配读取和显式回收恢复通过，Runtime 单例保持静态根身份。未捕获 null 调用生成真实 NPE，保留原始 PC=1；三个入口的原始 native 声明、常量池和源码摘要有独立校验。相同资源查询在完整汇编 DLL 中再次执行。

140 项 Rust 测试、clippy、空等待集通知和原 monitor ABI 回归通过；启动器无界面检查及独立汇编多核探针通过。运行时新增一个汇编文件，共 66 个。之前 65 个共享汇编源文件没有变化，旧功能的历史报告保留其原编译器摘要。真实原版 System.initPhase1 编译现在停在 URL 默认工厂的 Class.getDeclaredConstructor；完整游戏仍未启动。

## v66：空等待集通知与锁所有权

在 monitors.asm 中新增 notify/notifyAll 空等待集服务，保留原有 monitor ABI1 与节点布局。按原始 Object 的 final/native 声明验证调用，生成代码执行真实持锁检查、异常物化和调用点定位。通知不会减少重入层数、改变活动租约、分配对象或使入口争抢线程提前持锁。非空等待元数据明确返回未实现；Object.wait 与 Java 中断仍未完成。

两个编译入口通过 13 组 JVM 对照、1024 次八线程生成代码调用。直接运行时验证另一线程通知失败、两层重入、通知期间入口争抢线程继续阻塞、最终退出后才获得锁，以及 null/外堆/待处理上下文、满堆零分配、显式回收。未捕获错误检查真实 Throwable 类型和原始 PC=1；原始 native 声明与调用常量池有独立验证。完整汇编 DLL 执行相同通知所有权测试；原有 ABI 另通过 8192 次争抢更新和 10000 次节点复用回归。

Class.forName0、完整 char[] 字符串构造、ClassLoader 和反射构造回归通过。140 项 Rust 测试、clippy、启动器无界面测试与独立汇编多核探针通过。运行时继续为 65 个汇编源文件。真实 System.initPhase1 当前已推进到 Runtime.availableProcessors()I 的汇编绑定，完整游戏仍未启动。

## v65：类名查找与完整 char[] 字符串构造

新增 class_for_name.asm、FNAM96/ABI1、同堆完整对象检查和实际加载器身份查询。目录包含锁定类输入与已解析 JDK 模块，按加载器和 UTF16 hash 查找，完整比较哈希碰撞；规范 Class、初始化依赖、失败原因链和数组组件边界复用现有汇编元数据。未链接定义、初始化器和动态数组元数据显式失败，缺失类才产生 ClassNotFoundException，消息与显式 null cause 经过 JVM 对照。

Class.forName 的两个公开重载和两个私有委托保留原始 Code、常量池前缀及全部方法属性，并有独立原始 classfile 校验。**公开 Java 包装和完整 ClassLoader 构造/生命周期仍未执行完成。** 开发专用 --vm-class-lookup 建立隔离元数据及加载器绑定，39 组 JVM 对照覆盖名字、数组、初始化顺序、default 接口和持久失败；1024 次八线程冷查询验证规范身份和初始化恰好一次。满堆热查找不分配，错误 OOM 不触发自动回收，显式根回收后恢复。目录 145793 行及 78 个初始化来源通过独立校验；同一测试另调用打包汇编 DLL。

新增 String(char[]) 汇编构造入口，按原始 10 字节 Code 核验，复用已有 UTF16 新副本路径。261 组 JVM 对照覆盖空、null、原始 UTF16、输入修改隔离与异常 PC，并检查并发、满堆、恢复和打包入口。旧范围构造、原始 ParseUtil、ClassLoader 和反射构造回归通过；140 项 Rust 测试与 clippy 通过。运行时包含 65 个汇编源文件。

真实原版 System.initPhase1 的下一处阻塞为 Object.notifyAll 的汇编绑定。完整游戏、世界创建、动态类定义和自动 GC 均未完成；本节结果不计作游戏启动。

## v64：反射构造与真实构造器调用

新增 reflect_new.asm 和 RNEW80/ABI1，按同映像的规范 Class 身份选取构造工厂。工厂先执行原始目标初始化器，成功后分配真实对象并调用已生成汇编的原始无参构造器。Class.newInstance 本身属于 VM 表示边界上的汇编实现，保留原始来源、CallerSensitive 注解和 Code 摘要，**没有执行原始 Class Java 方法**。

按真实调用者、目标加载器/包、类与构造器访问标志、互惠 nest 属性和锁定模块 exports 冻结访问决策；编译器生成的 holder/适配器使用经过证明的原始访问上下文。类字面量及显式定义注册构造根，已经正常编译的其他无参构造器也自动纳入工厂表。缺少构造器、访问失败和抽象类分别产生真实异常；缺少无参构造器时保留 NoSuchMethodException 原因链。构造器原始 Throwable 的身份、方法和 PC 保留，初始化失败及后续失败状态继续使用已有汇编类状态机。

36 组 JVM 对照、1024 次八线程冷构造通过；检查目标不因类字面量提前初始化且初始化恰好执行一次、对象身份独立、私有 nestmate/同包/跨包访问、缺失与抽象构造、初始化异常链、构造器异常身份与 PC。另验证待处理上下文、错误类型/外堆/元数据拒绝、OOM 来源和显式回收恢复。独立 classfile 校验覆盖 465 条访问行及 17 个构造器来源；并非宣称所有这 17 个工厂均在测试中调用。分发完整 DLL 的构造、异常原因链和根验证通过。旧字符串构造与 Module 对象回归、140 项 Rust 测试及 clippy 通过，分发为 64 个汇编源文件。

当前反射映像仍有 28 个尚未链接的构造器行，调用时明确失败，不能伪造对象；动态类加载、反射栈帧和 SecurityManager 尚未完成，异常消息未对照。实际 System.initPhase1 依赖发现已到 Class.forName(String) 的原始 Class Java 代码与 VM 布局边界。**完整 System、原版启动和世界创建均未完成。**

## v63：原始 split 包装方法与汇编分割、trim

保留原始 String.split(String)、split(String,int)、splitWithDelimiters(String,int) 各 8 字节的 Code、异常表、栈映射和其他方法属性，由自研后端正常生成汇编。原始私有分派和字符分割方法的来源与 Code 摘要绑定到新的 SPLT48/ABI1 计划；这两个私有 Java 方法没有执行，固定分隔符语义由 string_split.asm 提供。

固定路径遵循锁定 JDK 的单字符/转义谓词，排除代理项；普通正则返回明确的未实现错误。汇编先计算精确 String[] 长度，再复制不可变 UTF16 片段；处理有符号 limit、尾部空串裁剪、原对象返回、规范空串和重复分隔符对象身份。结果数组及每个字符串 backing 均纳入同一个引用图，临时状态在汇编栈中，不启动自动回收。trim 新增为 String VM 内建操作 19，仅删除 U+0000..U+0020，无变化返回原对象。

12609 组 split 对照和 131079 组 trim 对照通过，后者对全部 65536 个 UTF16 码元分别验证原样和带前后控制字符的输入。2048 次八线程分割、待处理异常保留、非法元数据/外堆/错误类型拒绝、内存耗尽、显式根和回收恢复通过。非法应用调用原始私有 split 同时被 AOT 与 JVM 拒绝。分发完整汇编 DLL 的分割、trim、根及无变化零分配验证通过。旧构造、Locale 小写及模块对象回归通过，140 项 Rust 测试与 clippy 通过，运行时为 63 个汇编源文件。

启动器已重建并通过无界面自检，仍只有启动入口。实际 System.initPhase1 依赖发现现在停在 URL.lookupViaProperty 的 Class.newInstance，需要反射构造和真实类加载生命周期。**尚未完成完整 System 初始化、原版启动或世界创建。**

## v62：Locale 小写转换与上下文状态机

新增 `string_lowercase.asm`、`word_break.asm` 和 `unicode_context.asm`。String.toLowerCase(Locale) 的原始 29 字节编码委托、Locale.getLanguage 与 BaseLocale.getLanguage 的真实字段链经过校验。转换由汇编运行时提供，原始 String Java 方法没有执行。Locale/BaseLocale 使用原始紧凑布局的构造前 VM 夹具；普通 Java 初始化义务保留，不能将夹具记作类初始化完成。

13793 组 JVM 对照覆盖现有 2879 项简单映射行、Root/土耳其语/阿塞拜疆语/立陶宛语条件、对象身份、代理项、Sigma 和组合字符。2048 次八线程转换、待处理异常、外堆/错误类型拒绝、无变化零分配、OOM、显式根及回收恢复通过。对照发现补充平面附近的边界差异后，补齐了原始反向状态机和 following 缓存协议。

独立验证覆盖 1114112 个 Unicode 码点的组合类别/cased 属性，以及 1296 组词边界输入的正向枚举和三种 isBoundary 查询顺序。构建从已锁定的 JDK image 提取规则并核对相关来源；保持原始补充平面重复起点及 U+FFFF 行为。字典 Sigma 和动态提供者尚未实现，前者明确失败；不能报告完整分词或所有 Locale 提供者支持。

当前分发为 62 个汇编源文件，140 项 Rust 测试和 clippy 通过；新转换、旧字符串构造与模块身份在分发运行时中的 ABI 和根验证通过。实际 System.initPhase1 依赖发现下一处为 URL.lookupViaProperty 的 String.split。**完整 System、原版启动和世界创建仍未完成。**

## v61：String 构造与原始 ParseUtil 执行

新增 `string_construction.asm` 及来源绑定。new String 和 String(char[],int,int) 接入独立未初始化对象类型、构造成功后的别名更新、失败处理器的局部变量失效及 Context32 异常位置。字符复制、堆分配、冷池绑定与内存耗尽处理全部汇编。该 String 构造属于 VM 运行时提供的语义，**没有执行原始 String 构造器或 String 静态初始化器**；原始调用点和 14 字节公开构造器 Code 经过独立 classfile 校验。

501 组原始 UTF16/空值/边界 JVM 对照、396 组 Java 身份/hash/异常捕获对照通过。八线程执行 1024 次构造并验证对象身份独立，另以冷池并发分配验证不依赖字面量或异常预热。外堆和非 char[] 输入、待处理异常、接收者/复制 OOM、禁止自动回收、显式根存活及回收后新分配恢复通过；异常消息未比较。

进一步编译并实际执行原版 ParseUtil.encodePath、match、escape 和静态初始化器，261 组路径百分号编码 JVM 对照通过，包含 Unicode、代理项、分隔符与扩容。该集成发现并修复了首次字符串分配依赖预热的问题。当前 139 项 Rust 测试与 clippy 检查通过，运行时为 59 个汇编源文件。

System.initPhase1 的依赖发现下一处停在 URL.lowerCaseProtocol 需要的 String.toLowerCase(Locale)。**这些结果仍不代表 System 启动、完整原版启动或世界创建完成。**

## v60：原始 Module 构造与共享身份

新增 `module_objects.asm`，将真实 Module 的九项字段规划、八项引用前缀与已有模块服务统一。原始 Module(ClassLoader) 的 25 字节 Code 由自研后端正常生成汇编；VM 引导入口只允许在 Java 类初始化前执行。普通 Java 构造继续保留初始化义务，Module 静态初始化器和完整具名模块引导尚未完成。

验证包含 512 次锁定 JVM 构造对照、1024 次八线程原始构造、2048 次并发 canonical 查询。应用 Class.getModule 返回 ClassLoader.unnamedModule 指向的原始构造对象，未绑定加载器明确失败；具名查询对象持有真实 name/loader/layer 字段。待处理 Context32、空引用、错误 tag、外堆引用、已初始化类拒绝以及显式回收后的 Module/加载器循环引用和身份检查通过。加载器存储明确属于构造前 VM 夹具，不能报告真实类加载器生命周期已完成。

旧 ABI1 模块的两个入口通过 32 组 JVM 对照及 16390 条八线程记录；ABI2 模块层通过 16 组旧/新原生身份结果比较。运行时现有 58 个汇编源文件，138 项 Rust 测试与 clippy 检查通过。启动器仍只公开启动流程，使用命令行自检，未操作桌面。

实际 System.initPhase1 的依赖发现已越过旧 Module 布局门限，下一处为 ParseUtil.encodePath 使用的 String(char[],int,int)。**System 启动、完整原版启动与世界创建仍未完成。**

## v59：ScopedMemoryAccess 引导和 Windows 文件系统缓存

新增 `scoped_memory.asm`，校验原始两个 native 声明及 private 注册调用点，发布包含 closeScope0 的一项固定表。原始 ScopedMemoryAccess 初始化器先取得原始 Unsafe 单例，再注册 native 并执行原始私有构造器；单例 getter 的 Java Code 正常编译。八线程从冷状态执行 4096 次调用，保持相同实例；256 次重复注册与 JVM 对照、待处理 Context32、错误元数据、私有访问拒绝以及静止回收后的根和身份检查通过。

closeScope0 需要实际线程握手和作用域活动帧检测，当前仍未实现。其 Java native 入口拒绝编译，表中目标明确返回 UnsatisfiedLinkError，不能报告“允许安全关闭”。这次结果只证明原始引导路径可执行，不代表完整 FFM 或内存作用域支持。

新增 `winnt_file_system.asm` 和来源校验计划，缓存 File.path 的实际引用偏移，按原始 Windows 实现从 CreateFileW 的实际导入地址查找所属系统模块，再查询 GetFinalPathNameByHandleW。使用完整 64 位地址、不增加系统模块引用计数；允许系统函数缺失时缓存 null。发布用原子状态和 WaitOnAddress/WakeByAddressAll，已有异常不被覆盖。

文件缓存验证使用独立生成并明确标记的 VM 元数据夹具：4096 次八线程 native 调用、256 次 JVM/ASM 重复初始化、原始 File 紧凑布局、系统函数和模块地址、坏偏移/坏头部及私有调用拒绝通过。检查命令导出的类编号为占位，不是可执行映像编号。**原始 WinNTFileSystem/File 初始化器尚未实际执行，文件系统操作未完成。**

依据 JNI GetFieldID 的类初始化语义，编译调用点要求初始化 File，不能只写“缓存成功”。实际 System.initPhase1 依赖发现因此继续进入 ClassLoader 构造路径，遇到 java.lang.Module 仍使用简化布局的门限。下一步需要统一 Module 的真实字段、已有模块身份服务和类加载器关联，不能把原始 Module 构造器直接放行到八字节表示。

## v58：反射数组分配与原始 Class.asSubclass

新增 `reflection_arrays.asm`，来源校验地绑定原始 Array.newArray 和 multiNewArray。原始两个 newInstance 包装方法的六字节 Code 均正常翻译执行。分配复用现有汇编 typed_arrays，保留基本数组宽度、精确组件类型、引用扫描前缀和部分维数分配；所有新元素按 Java 规则清零，数组分配不初始化组件类。

检查顺序依据锁定 JDK 的原始实现：空 Class 先于负长度，负维数先于 void/总秩检查；多维参数数量必须为 1..255，总秩不能超过 255。维数在汇编栈中复制为有界 64 位计数，维数数组必须是同一堆的完整 int[]。待处理异常保持完整 Context32 不变。当前不启用自动 GC。

Class.asSubclass 的原始 Code、常量池和方法属性保留，仍调用 Class.isAssignableFrom；成功返回同一 Class，失败执行原始 ClassCastException 构造路径及 Class.toString。独立解析器核对两个 native 声明、两个 Java 包装方法及两个保留方法桥接。

发布构建通过 329 组数组形状/异常类型 JVM 对照和 57 组 asSubclass 身份/异常类型对照，覆盖八种基本类型、引用、接口、数组组件、空/负/void 参数及 255 维边界；另有 4096 次八线程源入口调用和同量原生接口调用。内存测试保留恰好 512 字节空洞，验证多维分配在父数组和首个子数组共消耗 480 字节后 OOM，随后回收部分图并成功重试。测试未比较异常消息。

当前使用冻结的数组类型元数据：为已链接组件准备下一层数组，并复用现有更高秩类型。缺失精确描述符时返回明确错误，不替换成 Object[]。本次 484 行类型表是测试映像的实际范围，**未实现运行时动态类型创建，也未完成反射数组 get/set/装箱等接口。** 该边界仍须在完整原版覆盖中继续补齐。

System.initPhase1 的依赖发现依次越过 Array.newArray 和 Class.asSubclass，现在停在 ScopedMemoryAccess.registerNatives。没有执行完整 System 阶段或游戏入口，目标保持 active。

## v57：Class 加载器身份与原始 ClassLoader 初始化

`class_loaders.asm` 为 VM 管理的 Class.classLoader 字段提供汇编映射。canonical Class 镜像保持原来的 type ID 载荷；额外的元数据表把类型映射到真实加载器引用，基本类型为 bootstrap，数组沿组件类型查找加载器。应用加载器在 VM 显式绑定前报错，绑定保持身份不变，引用存入既有静态根区。绑定检查所属堆、ClassLoader 可赋值类型、活动执行和关闭状态。

新增两个保留原始 Code、常量池和方法属性的 JDK 方法桥接。getClassLoader0 的五字节方法体已实际翻译执行；公开 getClassLoader 的原始权限分支和 CallerSensitive 注解完整保留。安全栈遍历使用验证过的原始声明类身份，禁止把生成 holder 当作声明类。公开方法当前仍因 System.getProperty 启动门限不能完成编译，未宣称其权限路径已运行。

原始 ClassLoader 的 <clinit>、断言状态查询、nocerts 引用数组初始化和 checkName(null) 已执行；512 次八线程源方法调用通过。依据原始 ClassLoader.c，registerNatives 的显式注册表只有 retrieveDirectives 一项，其他 JNI 导出不计入该表。注册由汇编校验并原子发布，256 次重复注册与 JVM 对照通过。retrieveDirectives 暂时明确返回 UnsatisfiedLinkError，尚未实现完整 ClassLoader native、类定义、构造器或卸载。

字段映射测试核对 133 个类型的元数据映射、7 组 JVM 加载器身份、4096 次八线程原始 getter 调用、不可变绑定、未绑定/错误类型/外部堆/活动帧拒绝，以及静止回收后的根与身份。测试准备的抽象 ClassLoader 存储是 VM 预构造夹具，不代表已运行 Java 构造器。运行时仍未启用自动回收。

同时修复 Windows 调试编译器在混合 JDK/应用图上的主线程栈溢出：编译工具使用有界的 16 MiB 工作线程栈，不改变游戏运行时。Rust 测试现为 138 项。

真实 System.initPhase1 依赖发现已越过 Class.getClassLoader 字段和 ClassLoader.registerNatives，当前停在 java/lang/reflect/Array.newArray(Class,int) 的 native 绑定。它尚未实际执行，不能计为 System 启动或游戏启动。入口、图形和完整线程生命周期仍未完成。

## v56：System 启动所需的 Windows native 连接

新增 `signal_natives.asm` 和 `windows_startup.asm`。handle0/raise0 连接既有的真实 Windows 处理器表、队列和分发线程，需要 VM 先绑定活动传输；缺少传输返回状态错误，保留实际注册返回值。绑定计数跨越同步原生回调，活动 Java 帧或原生调用拒绝重绑，关闭/join 后才能解除绑定。没有设置简化信号策略，也没有自动生成空 Java 回调。

Win32ErrorMode 的来源校验 native VM 入口实际执行 SetErrorMode，核对 long 到 UINT 的截断及旧值的无符号扩展。验证仅修改隔离测试进程的模式并在结束时恢复。原始 initialize 的 Java 属性分支尚未执行。

平台测试通过 4096 组 JVM 注册对照、8 个并发工作任务的 2057 次异步回调、同步原生回调的活动绑定计数，以及 256 组 Windows 模式 JVM/AOT 对照。独立 classfile 解析器核对原始 private 声明、Signal 两个调用点和编译映像摘要。信号回调仍为汇编 VM 夹具，**未执行原始 Signal Java 初始化器或 Signal.dispatch，不计为 System 或游戏启动成功。**

原始 System.initPhase1 的编译依次越过 Signal.handle0 和 Win32ErrorMode.setErrorMode，现在停在 Charset 构造调用的 Class.getClassLoader。完整 System 阶段、原始线程生命周期、类加载器和游戏入口仍未完成，目标保持 active。

发布构建 `daabc0ce7349db66bd77fc364bfca9bbd2bf60b317ef358536c724abd8d67c95` 与 dist 一致。137 项 Rust 检查、格式、clippy、新平台测试、VM 注册与访问上下文回归和启动器无界面检查通过；三个应用类对私有 native 的调用被明确拒绝。五个 AOT 映像、53 个汇编运行时源及分发/测试 DLL 的代码、数据、展开节已核对，证据见 `.boom/latest-status.json` 与 `.boom/distribution-verification.json`。原版客户端和服务端没有实际启动。

## v55：访问上下文、调用者身份与启动共用操作

新增 `native/runtime/access_context.asm`，接入 AccessController 的栈上下文、继承上下文与对象物化边界。它读取本映像的汇编影子帧及原始 Code 推导的局部变量位置，按保护域身份折叠连续重复项，在原始 executePrivileged 边界读取实际上下文和调用者 Class。应用定义必须先由 VM 显式绑定保护域；绑定后不可替换，域引用纳入静态根，存在活动帧时拒绝绑定。继承上下文取自当前 FLS Thread 字段并检查堆归属及类型。当前无自动 GC，对象已有堆存储。

同一汇编服务增加调用者类查询，读取原始方法的 CallerSensitive 注解，跳过已识别的反射/方法句柄适配帧，返回本映像的规范 Class 镜像；缺少要求的注解返回 InternalError。访问上下文测试执行原始 AccessController、AccessControlContext 和 Thread 初始化器，但栈遍历、特权边界和调用者识别使用明确的 VM 帧夹具；保护域与 Thread 也是预构造存储。**未据此宣称原始 Reflection 初始化器、Java getCallerClass 调用点、getContext/optimize 或普通 Thread 构造已执行。**

内部普通方法调用改按 JVM 参数槽限制检查，包含接收者时最多 255 槽。汇编为出站参数按 max_stack 预留空间，避免 20 参数 Map.of 覆盖局部变量；超过现有 4 KiB 帧预算仍明确拒绝。原有数值批处理的 128 字节参数记录 ABI 仍限 16 个值，不用于高参数数量调用。

字符串汇编新增代码点 lastIndexOf 两个重载，以及 String needle 的 indexOf/lastIndexOf 四个重载。contains 保留原始 Java Code，调用真实 CharSequence.toString 后使用字符串查找。实例 Java 桥接在进入方法体前检查空接收者；实参表达式仍先按 Java 调用顺序求值。发布构建已完成 3815 组 JVM 对照、7630 次汇编执行，覆盖 20 参数直接/内部调用、空字符串、负索引、补充字符、未配对代理项、自定义 CharSequence、副作用与异常顺序。

普通 Thread 构造依赖已从缺少 AccessController native 推进到原始 System.getProperty 的启动阶段门槛。System 启动阶段、完整 Thread 生命周期、活动栈回收和游戏启动仍未完成；完整游戏与世界验证保持 false。

发布构建 `25c28c8a99fb1bd61cec8b0396ff91dcf6ecfbf3f0e0c8e424e43f63dd9cc6fd` 与 dist 一致。137 项 Rust 检查、格式、clippy、主线程构造、6147 次八线程原始 Thread.run 回归、512 次并行访问上下文调用及启动器无界面检查通过。五个本轮 AOT 映像的输入/汇编/DLL 摘要、51 个运行时源及测试与分发 DLL 的代码/数据/展开节已核对；见 `.boom/distribution-verification.json`。客户端实际 main 的编译仍停在 toLowerCase(Locale)，服务端 main 停在 System.setErr 的启动阶段要求；原始 System.initPhase1 仍停在 Signal.handle0，均未执行游戏。

## v54：原始主线程附着构造路径

发布构建 `b2e0beda2da56aed245c165277de0ae4f94901b07e5f3cd0f48a93d5ced5246d` 新增明确的 `--vm-primordial-thread` 开发选项。汇编助手调用原始 ThreadGroup、AccessControlContext、Thread 和 FieldHolder 构造器，先建立 VM 当前身份，再执行原始 Thread 的附着路径。它保留原始输入字节码及八个实际条件检查，不把这个入口用于普通 Java 分配。

`.boom/primordial-thread-tests/fc179d0f50a14edabfbdddf740e63da2/result.json` 验证真实构造后的主线程对象：编号 1、名称 main、interruptLock、holder 的组/任务/栈大小/优先级/daemon、显式访问上下文和 scoped 绑定标记；VM 在构造后发布 RUNNABLE。当前引用一致，普通编号仍从 2 开始，重复引导被拒绝，静止根图及字段在回收后保留。另在独立映像中将 VM 级别设为 1，确认实际条件检查失败并撤销本次附着；普通 Thread() 编译仍明确停在缺少的 AccessController 栈上下文绑定，没有套用此变体。独立解析器核验原始构造器 Code 与八个汇编检查。

135 项 Rust 检查、格式、clippy、Thread.run、VM 注册及启动器相关检查通过。运行时 50 个汇编源本轮均未改变；新增游戏执行代码由 Rust 翻译器生成汇编。完整新线程构造、start0、exit、System 后续启动和游戏本体仍未完成，未启动完整原版或创建世界，目标保持 active。

## v53：原始 Thread.run 与 Runnable 执行

发布构建 `05746a484d6ba5e2551cd5ce21ced1e30532fe74454f913776069a9f7b00ceb8` 已实际执行原始 Thread.run/runWith、scopedValueBindings、Reference.reachabilityFence 及其原始类初始化器。Reference$1 构造并通过原始 SharedSecrets setter 发布，未跳过初始化。Thread native 表新增 ensureMaterializedForStackWalk：当前后端对象均已有堆存储，保留真实 native 调用及参数逃逸；该操作不提供尚未实现的通用栈遍历或自动 GC。

`.boom/thread-run-tests/cb9bbc704e9c46f2998711087dac93cc/result.json` 验证 512 组 JVM 算术、调用次数、异常捕获和线程身份结果；八线程冷启动 Reference 并完成 6147 次原始 run 调用。调用另一 Thread 对象的 run 不切换当前线程，空 Runnable 正常返回，未捕获的 ArithmeticException 对象保留。静止回收核对静态根及 VM 视图对象图。Thread 与 FieldHolder 仍由验证控制器准备为预构造存储；Runnable 测试对象经过自研后端编译的 Java 构造器。未执行原始 Thread 构造、start0 或 exit。

135 项 Rust 检查、格式、clippy，以及 Thread native、Unsafe/编号、启动器相关回归通过。本轮按启动主链推进，只重跑相关检查。Thread 表现已接入五项，十三项仍为错误入口；运行时汇编源数量保持 50。实际阻塞包括构造器的 AccessController 栈上下文、start0 生命周期和 exit 所需的启动/线程本地状态；完整原版尚未启动，目标保持 active。

## v52：原始 Unsafe 引导、long 原子操作及线程编号

`native/runtime/unsafe_bootstrap.asm` 接通五个来源校验的 native 接口，读/CAS 范围限于对齐 long[] 与绑定的 VM 线程计数器。原始 Unsafe 的 236 字节初始化器、私有构造器、getUnsafe、数组布局查询包装，以及原始 UnsafeConstants 初始化器均实际执行；随后汇编注入五个 VM 常量。该 JVM 类共有 68 项 native 声明，本轮仍有 63 项未接入，已接入的内存操作也没有覆盖一般对象字段。

发布构建报告 `.boom/unsafe-bootstrap-tests/26e19a5793df4240b58e724ca3d077e0/result.json`：八线程冷初始化 6147 次均返回同一 Unsafe 实例，128 次热 getter 无 guest 分配。19 个数组布局字段按本 VM 的 payload 偏移及八字节引用检查，五个 VM 常量核验通过。它们不要求与 HotSpot 的物理数组头和压缩引用数字相同。

1024 组锁定 JVM 的读取、成功/失败 CAS、取旧值加法结果与内存结果，在回收前后共执行 2048 次原生对照。覆盖四个元素位置、零、正负值、long 边界溢出和随机位型，相邻元素保持不变。原始 getAndAddLong 与 weakCompareAndSetLong Java 方法保留在闭包中，循环运算和 native 服务均由汇编执行；八线程完成 6147 次争用加一，返回旧值完整覆盖 0..6146，最终值 6147，没有丢失更新或额外 guest 分配。另完成满堆 8193 次零分配调用及独立根图回收检查。

第三个闭包直接编译原始 ThreadIdentifiers.next 和初始化器，执行原始 Thread 的编号地址查询。八线程的 6147 个编号完整覆盖 2..6148，原生登记核心和 Java 后续取号继续共享序列，回收后状态仍保留。此检查不执行 Thread 构造、start/run/exit，也没有自动 GC。C# 仅创建验证线程并核对结果，不承担 guest 原子循环或运行时实现。

三个闭包的原始类摘要、native 声明/访问标记、初始化器 Code 及调用点常量均由独立 class 文件解析器复核。外来堆、任意地址、错误偏移、空 receiver、已有异常均检查；伪造 private 注册调用被 AOT 与独立 JVM 拒绝，直接 native 入口不能跳过初始化。

发布编译器 SHA-256 为 `fdeeff5f999991c629f1d60f93e74c0979042afe9cd4cc5275ad4cfdb7caee98`，135 项 Rust 检查、格式、clippy、相邻运行时回归和启动器无界面检查通过。v52 归档至 `.boom/releases/v52`：50 个汇编源中此前 49 个源不变，实测与分发 DLL 的代码、数据、展开信息相同，无 JVM/C 运行时直接导入。核验 20 份程序产物，其中 13 份既有清单除位置外相同，四份冻结 VM 配置不变，三份为新增 Unsafe/编号闭包。实际原版入口仍停在客户端 String.toLowerCase(Locale) 和服务器 System.setErr 所需的完整 System 启动；游戏启动、世界创建及完整就绪均为 false，目标保持 active。

## v51：原始 Thread 初始化和当前线程调用

新增来源校验的 Thread native 计划与 `native/runtime/thread_natives.asm`。自研后端实际编译原始 Thread.onSpinWait 和 Thread 类初始化器，保留两个引导静态字段及初始化顺序。18 项原始注册表中只实现 currentThread、currentCarrierThread、yield0、getNextThreadIdOffset 四项；14 项返回明确错误，未放宽其 Java 调用的编译限制。直接 native 入口与应用伪造的 private 注册调用均被拒绝，后者也由锁定 JVM 独立验证。

发布编译器检查 `.boom/thread-native-tests/b77d1f1b439f46ad99d651519d82e7d8/result.json`：八线程冷初始化 6147 条记录通过，Thread.class 身份、空 StackTraceElement[] 与 JVM 对照一致；128 次热调用没有 guest 分配。源声明、权限、初始化器 Code 和调用点常量由独立二进制解析器复核两次。显式静止回收保留静态根图和对象身份。

另一个测试闭包实际执行 Java 的 Thread.currentThread 调用，共 1536 次，包含八线程各自引用隔离。未附着、脱离、错误类型及外来堆被拒绝；已有异常和位置字段得到保留。carrier、yield、编号地址仅检查原始 VM 服务，其 Java 调用点未执行。附着对象仍为原始布局的 VM 预构造存储，原始 Thread 构造器、FieldHolder 初始化、start/run/exit 均未执行，虚拟线程不在当前能力范围。

发布构建为 `af00062f6348ec9a33f2c8f3a917129f3c3bbb88b155eae34b16c8d7df2ffdac`，135 项 Rust 检查、格式、clippy 及启动器无界面检查通过。线程登记、系统组、系统流、VersionProps、VM 注册、信号和冻结 VM 配置均在该构建上重新验证。运行时为 49 个汇编源，此前 48 个源保持不变。客户端和服务端仍分别受 String.toLowerCase(Locale) 与实际 System 启动阶段阻塞；完整游戏未启动，世界未创建，目标保持 active。

## v50：本机线程登记、根冻结与原始系统线程组

新增 `native/runtime/thread_registry.asm`：在绑定堆中保留各线程对象根，管理 FLS 当前引用、原子编号、OS 线程与 join/release 生命周期。编号 1 保留给主线程，后续从 2 分配。当前引用读取不争用全局锁，其安全前提是当前记录仍存活；活动记录会阻止销毁和外部释放。异常适配器与退出适配器均为必需项，失败状态可观察；异常 OS 退出不会被标成成功退出。

`.boom/thread-registry-tests/852b2e6d61834c84963125fda73a8d27/result.json` 实际创建 66 个本机线程：64 个任务与锁定 JVM 对照，一例验证异常/退出适配器错误仍可观察，一例验证绕过包装器的 OS 退出。任务、错误处理及退出代码均来自自研后端编译的同一 Java 测试闭包，包含七个源方法。64 组结果与退出后的状态一致，八线程编号分配的 6147 条记录无重复；FLS 当前引用、外来线程自动脱离和对象身份检查通过。

任务结束后，线程根及一份 pending 引用的 65 个根项与映像静态根共同参与独立图遍历和显式回收。活动线程会拒绝根枚举；成功后冻结登记接口，拒绝新 attach/start、release/destroy，只有创建冻结的线程能解除。缓冲不足和损坏 pending 引用被拒绝，释放记录后对应根消失。该检查没有覆盖活动 Java 栈，现有 AOT 入口尚未自动登记；未实现运行中自动 GC。

最初测试把对象交给不同的 AOT 产物，触发了当前映像内布局身份检查。现已将任务与回调合并为一个编译闭包，保留类型身份约束；没有放宽对象标签校验。跨映像及模组类型登记仍需后续实现。

`.boom/system-thread-group-tests/a635a4aca4dc43b4bb0bbc6d3a57632d/result.json` 直接编译原始 `java.lang.ThreadGroup.<init>()V`，并实际执行原始类初始化器。八个实例字段与独立 JVM 私有构造器结果一致：名称 system、最大优先级 10、空父组及子组/弱引用数组、计数零和 daemon=false。八线程冷构造的 6147 个对象互异，共享原始字符串身份；128 次热调用各分配一个组，64 次满堆 OOM 传播正确，回收后字段、身份和构造恢复均通过。

本轮仍未编译执行原始 Thread 的构造器、run 或 exit，也未绑定 currentThread/start0。Signal.handle0/raise0、Signal.dispatch、VM 线程字段与启动顺序仍需接入；System 阶段 1 的完整依赖仍未完成。测试任务和系统线程组均不算 Minecraft 启动，游戏启动与世界创建仍为 false。

v50 运行时检查点已归档至 `.boom/releases/v50`。48 个汇编源中，此前 47 个源全部不变；实测与分发 DLL 的代码、数据和展开信息摘要相同，直接导入表无 JVM/C 运行时。33 份保留程序产物逐一核验摘要，本轮新增一个任务映像与一个原始系统组构造器映像。编译器与启动器未变，135 项 Rust 检查复用同一 v48 编译器的既有结果，未标成新运行。目标保持 active，完整游戏启动、世界创建及完整就绪均为 false。

## v49：Windows 信号传输和原生线程生命周期

新增 `native/runtime/signal_control.asm`，以汇编实现处理器注册与恢复、默认/忽略/Java 分发和原生函数身份、逐信号计数队列、Windows 控制台回调、独立分发线程及关闭协议。仅使用 Windows 系统 API，没有新增 C/Rust 游戏运行时。Java 分发与 VM BREAK 回调必须由调用者明确提供；原始 Signal.dispatch、Thread 和相应 GC 线程协议尚未接入，游戏的 handle0/raise0 绑定仍拒绝编译。

`.boom/signal-control-tests/f9e99d1ca0cc4ebfae102b0b459d052c/result.json` 完成 4096 组锁定 JVM 注册返回值对照、11 项线程隔离/ABRT 兼容别名对照、6147 条八线程进程信号注册记录及 6147 次并发提交。原生回调的一次性状态与重新注册、回调自关闭拒绝、错误状态记录、独立线程身份和浮点控制状态均检查。关闭测试阻塞正在执行的回调，确认撤销发布后仍需等待，并将已接收的 129 次事件全部处理；另验证等待原生操作退出、关闭期间拒绝创建及八调用者竞争创建。

真实控制台检查运行在创建时隐藏的独立新控制台中：两次 Ctrl-C 分发、一次忽略 Ctrl-C 和一次 Ctrl-Break 分发通过。七个独立默认处理进程均按预期以状态 3 结束，包括兼容号码 6。没有向用户控制台发送信号，没有桌面操作。TERM 的关闭/关机映射只通过直接调用入口验证，未模拟真实注销或关机；硬件异常信号映射也未完成。

创建使用一页本机控制存储、事件和线程；传输队列本身不分配游戏堆对象。核对 Windows SDK 源码后，ILL/SEGV 改为线程动作，ABRT_COMPAT(6) 与 ABRT(22) 共用进程动作。线程动作页在线程退出时释放；独立线程测试确认页计数回到基线，16 次运行时重建确认旧动作不会被继承。关闭先撤销活动指针，再等待正在进行的操作，排空队列并 join 工作线程后释放控制资源；原生处理器可以重入注册而不会被全局锁阻塞。模块保留加载至进程退出，使迟到的 Windows/FLS 回调仍有有效代码。快照的零 pending 数不代表可以并发回收游戏对象。

本轮 Rust 编译器与启动器没有变更，复用 v48 的相同编译器及其 135 项 Rust 检查。已在包含新模块的运行时上重新运行信号名称查询检查和启动器无界面检查。原始 Signal Java 入口执行数仍为零，System.initPhase1 的依赖检查仍停在 Signal.handle0；完整游戏启动和世界创建均未完成。

v49 运行时检查点归档至 `.boom/releases/v49`，包括原生运行时 DLL。现有 47 个汇编源，此前 46 个源全部不变；实测与分发 DLL 的代码、数据和展开信息节逐字节摘要一致，直接导入表没有 JVM 或 C 运行时。31 份 v48 保留产物逐一核验摘要，两份重新编译的字符串生产程序清单除位置外相同。编译器 SHA-256 继续为 `03c6fa6791c341c5d616fb3711d7fbc432c6b3d55b39d25bc11b7ee88a8fa8bd`，未把旧 Rust 检查标成新运行。完整游戏启动、世界创建和完整就绪均为 false。

## v48：Windows 信号名称查询服务

`native/runtime/signals.asm` 实现锁定 Windows JDK 的七个信号名称查询，复用 VM 自有 UTF16 字符串和堆；源码、native 权限及原始 Signal 类初始化器摘要由编译器核验。原始构造器 pc54 的 private findSignal0 常量引用还由独立二进制解析校验。Java 调用点保留类初始化义务，直接 native 编译入口被拒绝，不能借此跳过两个原始 Hashtable 的初始化。

`.boom/signal-lookup-tests/0dfb8210368d49269fb8b2755f3cc14a/result.json` 使用当前发布编译器编译两个字符串生产方法，再直接调用原始汇编 VM 服务。524288 组 UTF16 查询覆盖全部 65536 字符单元的八种名称形状；另有 32 组字面值、64 次浮点状态检查、满堆 8193 次零分配查询及八线程 6147 条记录。大小写、前缀、NUL、代理项、外来堆、损坏后备块、已有异常、空数组末尾和不可访问页边界均检查。回收仅在工作线程退出后显式执行，独立根图检查保持有效。

验证范围明确限定为原始 VM 服务：Signal Java 入口执行数为零，原始 Signal 初始化器未执行，调用点绑定的原生执行尚未验证，NPE 详细消息 `name` 尚未实现。未安装、触发或投递任何游戏信号处理器。该服务完成名称查找，不代表完整信号子系统、System 阶段或原版启动完成。

原始 System.initPhase1 的依赖发现已从 findSignal0 推进至 `jdk/internal/misc/Signal.handle0(IJ)J`。后续需要真实 Windows 处理器注册、异步投递及 Java 线程生命周期，不能以返回成功、调用宿主 JVM 或跳过原始初始化继续启动。客户端和服务端完整入口的既有阻塞仍需持续核对。

v48 已归档至 `.boom/releases/v48`，编译器 SHA-256 为 `03c6fa6791c341c5d616fb3711d7fbc432c6b3d55b39d25bc11b7ee88a8fa8bd`。核验 31 份当前产物、46 个运行时汇编源和 135 项 Rust 检查；25 份既有清单除产物位置外完全一致，4 份冻结 VM 配置保持原输入身份和主汇编，此前 45 个汇编源全部不变。启动器通过无界面检查。实际客户端依然停在 String.toLowerCase(Locale)，服务端停在需要真实 System 启动阶段的 System.setErr；游戏启动、世界创建和完整就绪均为 false。

## program-v47：前后缀比较与原始 VersionProps 初始化

新增第 11/12 号 JDK 方法桥，保留原始 startsWith(String) 和 endsWith(String) 的 7/15 字节 Code、常量池前缀及全部方法属性，并由自研后端正常翻译成汇编。带偏移的 startsWith(String,int) 在 VM 自有 UTF16 表示边界执行新汇编服务；编译器完整核验原始 123 字节控制流以及 length/coder/value、ArraysSupport.mismatch 和 StringUTF16.getChar 引用，固定相关类来源。

string_prefix.asm 使用 SSE2，每次比较 16 字节，仅在两侧至少剩余 8 个字符单元时进入向量循环；尾部逐字比较，空范围不读取载荷。服务保持 UTF16 原值，核验堆所有权、完整对象范围及存储 ABI；不分配客体对象，不写回字符串，不修改浮点控制状态。负偏移量在接收者校验后直接返回 false，允许跳过 null 前缀；非负偏移量先检查前缀，再判断长度边界。该次序按锁定 JDK 的真实代码及 JVM 对照确认。

边界测试将单独测试堆的 arena/worklist 分界调整到页边界，并在比较期间把后续工作区页设为不可访问，之后恢复保护再进行静止回收。验证最后 16 字节向量载荷、堆末尾空数组，以及含不同填充字节的 7 字符尾部。生产堆汇编和分配算法保持不变。

原始 VersionProps 的构造器 VM 入口随后完成编译，其类初始化器和原始 startsWith 包装方法实际执行；17 个静态字段与独立 JVM 读取结果比较。八线程冷初始化后，字段值、String 身份及完整静态根图保持；构造结果按批次验证互异，满堆构造失败后类保持 ready，回收后恢复分配。该验证完成的是实际启动依赖中的 VersionProps 类，System 阶段 1 仍需继续实现 Signal.findSignal0 等依赖。

`.boom/string-prefix-tests/bc7e3138a43a4c3b86cee09810bb4e25/result.json` 覆盖 9 个编译入口、71401 组 JVM 对照和 142802 次原生调用，包含 65961 组原始 UTF16 输入，遍历全部 65536 个字符单元。检查 null 与 int 极值偏移次序、原始包装方法、动态拼接、浮点调用环境恢复、3375 次零分配关系、原生及源级路径各 8193 次满堆比较，以及 6147 条八线程记录。全部 12 个桥的原始 Code 和方法属性由独立 Python 二进制解析再次核对。

`.boom/version-props-tests/94ab3ca62b944e8187553fe5bc178f55/result.json` 验证原始 VersionProps 的 3 个可达 Java 方法和 17 个静态字段。6147 条八线程构造记录按批次保持对象身份互异；回收前后字段值和 String 身份保持。另通过 128 次单次分配构造、64 次满堆 OOM、类状态保持 ready 与恢复分配。当前仍没有执行完整 System 阶段、标准流 IO 或完整游戏。

v47 已归档至 `.boom/releases/v47`，编译器 SHA-256 为 `21144bccbedb00c2e2fb307a4a3f307ee6fe976d8fc72a677db65db37277b835`。核验 29 份当前产物、45 个运行时汇编源和 135 项 Rust 检查；15 份相邻清单除产物位置外完全一致，4 份冻结 VM 配置保持原身份与主汇编，此前 44 个汇编源全部不变。启动器无界面检查及实际原版入口检查完成；客户端仍停在 String.toLowerCase(Locale)，服务端仍停在依赖真实启动阶段的 System.setErr。游戏启动、世界创建和完整就绪均为 false。

## program-v46：原始 System 阶段入口与标准流根写入

新增 System.initPhase1()V 的 VM 调用上下文，要求原始 bootstrap/java.base System 来源、final 类和 private static Java 方法，并固定 Code 摘要。该上下文只用于显式阶段入口的真实依赖发现和编译，不向普通应用开放未初始化 System，也不允许提前进入 initPhase2/3。完整依赖未覆盖时没有可执行的阶段产物，不修改 VM.initLevel，不记作阶段完成。

原始阶段体首先缺少 System.setIn0。现已接入 setIn0/setOut0/setErr0，验证三个原始 private static native 声明以及对应 public static final 字段。参照 [OpenJDK System.c 的实际槽写入](https://raw.githubusercontent.com/openjdk/jdk21u/jdk-21.0.13%2B3/src/java.base/share/native/libjava/System.c)，新增 system_streams.asm 写入与静态根枚举一致的槽，不放宽普通字节码的 final 写入权限。

汇编先确认 System 类初始化 ready、池与类型 ABI、绑定堆及对象完整范围，再核验实际类型可赋给 InputStream/PrintStream，最后原子发布引用。null 合法；已有异常与诊断位置保持，所有路径均不分配客体对象，也不触发自动 GC。存储视图记录原始 ByteArrayInputStream/PrintStream 及祖先的完整紧凑布局和字段来源，测试中作为不执行构造器的 VM 存储使用；不据此宣称标准流构造、读取、输出、编码或刷新完成。

`.boom/system-stream-tests/eb8d9c7f38f9474887df77bcc9499a05/result.json` 覆盖三个原始私有 native VM 入口。独立 JVM 在隔离进程中执行 1024 个流身份/空值发布序列，本机三份产物共核验 3072 次关系，并执行 384 次入口参数写入。另通过满堆 24579 次零分配写入，冷启动和热状态分别 18441 条八线程记录；不据此声称游戏性能已提升。

静止 GC 通过独立根图确认 in 保留输入视图及 byte[] 子对象，out/err 的别名共享保留同一打印流视图；清空一个别名不丢失对象，覆盖输入后回收旧输入图，清空所有槽后回到基线。已有异常、未初始化 System、非法操作、错误类型、外来堆及池元数据边界均拒绝且不发布错误值。四份伪造 classfile 对三个 setter 和 initPhase1 的私有调用均被本后端与 JVM 拒绝；普通 getProperties/setErr 以及阶段 2/3 的独立入口继续拒绝。

对照解析首次发现 PowerShell 对 byte 执行移位会截断高位，已在读入大端 oracle 时显式扩大到 int 后重新验证。发布构建的上述检查全部重新运行。当前原始阶段依赖发现已越过三个 setter，到达 VersionProps.<clinit> 的 String.startsWith(String)。完整阶段 1、属性构造、标准流构造、阶段 2/3 与原版游戏仍未完成。普通 getProperties/setErr 调用和后续阶段入口继续拒绝。

v46 已归档至 `.boom/releases/v46`，编译器 SHA-256 为 `61022ad0cf6b29bff79b66db6c0874d492497361b14ce6f948f31704b80196dd`。核验 16 份当前产物、44 个汇编源和 135 项 Rust 检查。6 份相邻清单除产物位置外完全相同；3 份较早的 System 清单只补齐四个默认空元数据字段，九份产物的输入身份和主汇编均不变。四份冻结 VM 配置、原始字符分类全码位对照和启动器无界面检查通过，此前 43 个汇编源全部不变。实际原版客户端仍停在 String.toLowerCase(Locale)，服务端仍停在需要启动阶段的 System.setErr；游戏启动、世界创建和完整就绪均为 false。

## program-v45：字符数组复制与原始 Character 字符表

`string_chars.asm` 实现来源校验的 String.toCharArray，核对锁定 String 方法的原始权限、25 字节 Code、分支和常量引用，以及 StringLatin1/StringUTF16 的 toChars 来源。运行时继续使用 VM 自有 UTF16 存储 ABI3；复制、堆分配与错误传播均执行汇编，未通过 JVM、其他 AOT 编译器或解释器执行游戏依赖。

每次调用恰好分配一个独立 char[]，包括空输入。返回值保留所有 UTF16 单元；修改数组不会改变原 String 或另一次复制。服务先验证池、绑定堆、对象/字符数组的完整块边界，再执行视图校验与复制；零载荷恰好位于堆末尾仍合法。NPE、OOM、已有异常上下文和元数据错误遵守现有 ABI。活动本机引用期间不执行自动收集，后续仍需精确根和安全点。

`.boom/string-chars-tests/68f983ec850345a7a08c9cbccec2f1da/result.json` 覆盖 11 个入口、65961 组原始 UTF16 JVM 对照（含全部 65536 个字符单元）、2240 组数值 JVM 对照及 4480 次原生调用。另检查 512 次单次分配预算、空数组独立身份、两份结果及源字符串的修改隔离、getClass/clone/arraycopy、null/越界、满堆 256 次源级 OOM 捕获与恢复、静止 GC 完整根图，以及 8 个汇编工作线程的 6147 条记录。

随后以 compile-locked-program 直接编译原始 java.lang.Character.getType(int)，图内 56 个来源类和 56 个方法均来自锁定 java.base，没有应用替代实现。`.boom/character-data-tests/6a0d416732c34c078845ae84309395c5/result.json` 对全部 1114112 个 Unicode 码位、8 个整数边界和 512 个随机 int 比较 JVM，全部通过。9 个 CharacterData 类由冷状态进入初始化完成；原始 CharacterData00.charMap 的每层长度和所有字符与独立 JVM 导出的完整表一致。该路径实际执行原始多维数组构造、toCharArray 和字符表解包代码。

原始字符查询还通过 6147 条八线程冷启动记录、静止回收后的 512 次查询，以及满堆时 8193 次零分配查询。所有工作线程退出后才回收，静态根由独立图遍历核验；charMap 在回收前后均与 JVM 一致。字符分类正确性不等于完整 String 语言转换或完整游戏性能提升。

schema45 固定调用者、原始类来源、UTF16 存储配置和新服务/视图/堆汇编摘要。此前 42 个运行时汇编源保持不变。原始 descriptorString、Formatter 和 SystemProps 依赖发现越过 CharacterData00 初始化，继续停在 System.getProperties 要求实际 System 启动阶段 1/2/3；没有以空属性表或改写启动级别绕过限制。完整 System、StringBuilder、图形音频、精确活动根及 Minecraft 仍未完成。

v45 已归档至 `.boom/releases/v45`，编译器 SHA-256 为 `d988dddfb7627fb66a32a93f5c482b561dc31715fc11109f3deb58bf7434f123`。核验 45 份当前产物、43 个运行时汇编源和 135 项 Rust 检查；29 份多维数组/字符替换/Class 查询清单除产物位置外完全相同，4 份冻结 VM 配置继续保持原身份与主汇编，此前 42 个汇编源全部不变。启动器通过无界面检查，游戏启动、世界创建和完整就绪仍为 false。

带已验证 java.base 及 JDK 模块输入的实际原版入口检查位于 `.boom/startup-attempts/ba90987522954f8c945c8c3257dab1a5/result.json`：客户端停在 String.toLowerCase(Locale)，服务端停在 System.setErr 所需启动阶段。早先不带 JDK 输入的诊断只报告 Context32 需要 java.base，不能作为当前完整输入的依赖边界。入口检查脚本现在默认复用项目内对应端的已准备清单，报告同时保留清单路径；仍只编译检查，不执行需账号客户端。

## program-v44：多维数组与真实分配边界

多维方法/字段描述符现在保留完整维数、元素及加载器身份。anewarray 可创建数组组件的外层数组，multianewarray 按源字节码指定的维数分配；支持 255 维边界、部分维度和锯齿结构。aaload 逐层得到精确组件类型，arraylength、类型转换、getClass、协变存储、浅克隆及 System.arraycopy 沿用统一类型关系。数组创建只解析组件定义和访问权限，不运行组件类初始化。

`typed_arrays.asm` 校验类型链和全部长度后，再分层分配并零初始化。外层为零时后续负长度仍抛 NegativeArraySizeException，合法零长度则停止分配后续层。基本类型叶数组沿用现有标签和元素宽度；引用层使用不可变数组 TypeDesc 地址作为标签，在类型表中登记，并以实际槽数设置 GC 引用前缀。中途失败返回 OOM，未返回的部分树保持可追踪结构，在执行静止后按完整根集合回收。

255 维测试同时暴露并推动解除旧验证器的 64 栈槽限制：改用验证状态预算，生成代码仍检查实际本机栈帧大小，不绕过栈安全检查。差分测试还发现新分配器的负长度错误编号与既有异常 ABI 不符，已改为统一的 NegativeArraySizeException 编号 2 后重新运行全套检查。

`.boom/multi-array-tests/8818843c8ccf4671acba39324acd112a/result.json` 覆盖 12 个入口、8 种基本叶数组、String/Class/Object 及用户组件数组。4080 组 JVM 对照、8160 次原生对照通过；另核验 1088 次深数组零长度/负长度调用，构造并独立遍历 255 个节点的 255 维树。检查浅拷贝共享与外层隔离、实际协变类型、数组复制失败前缀、组件类保持未初始化、null/越界次序和元数据/已有异常边界。

部分 OOM 测试只留下能容纳根和首个子数组的空间，精确确认第二个子数组失败前已分配两个节点；随后的静止 GC 回收全部未返回节点并恢复分配。满堆 256 次源代码路径及 8 个汇编工作线程的 6147 条记录通过。四种非法 classfile（零请求维数、请求维数超秩、标量类型、256 维描述符）均被本后端与 JVM 拒绝。当前仍没有自动 GC、安全点或游戏性能提升的完整证明。

schema44 固定分配来源、描述符、维数、类型及相关汇编摘要，既有 41 个运行时源未修改。原始 descriptorString/Formatter 依赖发现已通过 CharacterData00 的多维字符数组描述符，继续停在 String.toCharArray()[C。原始字符表的完整初始化、Formatter、StringBuilder、属性启动、图形音频及 Minecraft 仍未完成。

v44 已归档至 `.boom/releases/v44`，编译器 SHA-256 为 `2a013ee1441bf317b03dd5aa8df4adc26b049754b5e4fe8805b917044ffac544`。审计 49 份当前产物、42 个运行时汇编源及 135 项 Rust 检查；17 份相邻模块清单除产物位置外完全相同，此前 41 个汇编源全部不变。游戏启动、世界创建和完整就绪均为 false。

## program-v43：原始格式化方法桥与 VM 时间服务注册

接入 String.format(String,Object[]) 和 String.format(Locale,String,Object[]) 的原始 Java 方法桥，核验源方法 public/static/varargs 权限，保留完整常量池、原始 Code、异常表、栈映射及调试属性。开发命令 `inspect-jdk-bridges` 导出来源与生成类，独立 Python 解析器对 10 个桥逐字节核对方法属性和原始常量池前缀。该检查证明桥的来源和内容保留，不把依赖发现或桥生成记作格式化执行完成。

原版 descriptorString 的依赖发现越过格式化布局边界后，到达 jdk.internal.misc.VM.initialize。核对 [OpenJDK 21.0.13+3 的 VM.c](https://github.com/openjdk/jdk21u/blob/jdk-21.0.13%2B3/src/java.base/share/native/libjava/VM.c)，该入口仅注册 getNanoTimeAdjustment 的实现；本项目以汇编发布单目标注册表，并保留原始 VM Java 类初始化、lock 对象及默认字段赋值。没有修改 initLevel 或模拟 System 启动结束；原生查询仍返回启动级别 0、未 booted 和尚未由属性阶段调整的默认直接内存值。

`vm_registration.asm` 实现注册、调用分发及 UTC 时间调整。调用处继续执行 VM 类初始化，私有 initialize 仅允许原始 bootstrap VM 来源。注册池校验 ABI、目标数量、函数地址、状态和保留位，再原子发布可调用状态；未注册调用和异常元数据拒绝，已有异常上下文保持原样。时间计算以 Windows 精确 FILETIME 为输入，转换为 Unix 秒与纳秒，仅当秒差严格位于 ±2^32 内时返回调整值，其余返回 -1，并检查极端偏移的减法溢出。算法依据 [OpenJDK 的原始时间调整定义](https://github.com/openjdk/jdk21u/blob/jdk-21.0.13%2B3/src/hotspot/share/prims/jvm.cpp)，执行代码全部为本项目汇编。

`.boom/vm-registration-tests/00b3a44ce1b445589f3e9b70875a56a0/result.json` 验证 3 个编译入口：原始 VM 初始化/状态查询、默认内存查询和原生时间调整。20126 个精确算术向量、512 组 JVM 远偏移对照/1024 次原生对照、32 次 JVM 时钟区间检查及 1024 次原生时钟区间检查通过。8193 次重复注册保持零客体分配；8 个汇编工作线程执行 6147 条冷初始化及状态记录，静止回收后 lock 和状态保留。伪造调用私有初始化入口的 classfile 同时被本后端和 JVM 拒绝。没有把本 VM 的阶段 0 状态与已完成启动的参考 JVM 作错误的数值对照。

v43 已归档至 `.boom/releases/v43`，编译器 SHA-256 为 `f0bbf00895f4a45f3688047cade8f8bf6dfb0fc1a36699a801d4afd5e220ee59`。审计 24 份当前产物、41 个运行时汇编源及 134 项 Rust 检查；13 份构造/Class 相邻模块清单除产物位置外完全相同，冻结 VM 配置及原有时钟测试通过，此前 40 个汇编源全部不变。当前原版依赖发现停在 CharacterData00 的多维字符数组描述符；原始格式化、StringBuilder、属性初始化、完整 System、图形音频与 Minecraft 仍未完成。游戏启动、世界创建和完整就绪均为 false。

## program-v42：跨包 protected 构造与原始 Enum 执行

编译器单独处理跨运行时包的 protected 构造调用。先核验声明类的定义加载器及可访问性，再从当前类沿实际父类链找到构造器声明类，固定调用者、声明类、完整链上的来源摘要和成员声明。构造器必须保留 Java Code，不能用此规则开放 private、static、abstract 或 native 声明。普通 protected 字段和方法仍保持原有拒绝边界。

新增内部受保护构造操作，保留目标构造器的原始参数和物理布局。类型验证器继续检查未初始化接收者、分配类型、直接父类/this 委派及异常处理边，并额外要求接收者初始化后的类型能赋给当前调用类。因此，合法 super 调用和匿名子类可执行；子类通过伪造输入直接 new 父类再调用其 protected 构造器时会拒绝。生成的调用仍是普通汇编函数调用，不引入其他语言的运行时，也不修改既有汇编库。

`.boom/protected-constructor-tests/126849bf62db427a9c31573a741fb561/result.json` 覆盖 5 个入口、1360 组 JVM 对照、2720 次原生对照和 6147 条八线程记录。实际执行原始 java.lang.Enum 构造器、javac 生成的枚举 values/clone、常量身份和 ordinal 私有字段路径；同时覆盖匿名子类、两级跨包继承、宽参数及 this 委派。四种限制性定义下的调用均由本后端和 JVM 拒绝，分别检查不合格接收者、无继承关系、private 构造器和不可访问声明类。各批次结束后按完整根集合检查汇编回收的存活图。

来源及接收者规则进入 schema42 的缓存身份，未使用新规则的程序保留原身份与生成汇编。新增验证器测试确认 fresh allocation 仍需受保护接收者检查，Rust 检查现为 134 项。此处证明自定义枚举和原始 Enum 构造器已执行；原版 Wrapper.values 的完整闭包、Class.descriptorString、String.format、System 启动、图形音频和完整游戏仍未完成。

v42 已归档至 `.boom/releases/v42`，编译器 SHA-256 为 `f05bb23d798a38e2a9b3817aeefb9316fb9aae157ca14f2f11624c50dfa92eba`。本轮审计 93 份当前编译器产物，包含 70 个旧程序重建、5 个新增入口、6 个数组克隆入口、8 个 Class 查询入口及 4 份冻结 VM 配置。旧程序的 568 次原生调用通过，14 份相邻模块清单除产物位置外逐项相同；40 个运行时汇编源全部保持不变。134 项 Rust 检查、格式、clippy 和无界面启动器检查通过。当前报告与历史报告在状态清单中分别记录；原版入口仍未完整编译，游戏启动、世界创建和完整就绪继续为 false。

## program-v41：数组 clone 的类型链接与汇编复制

原始 Wrapper.values 使用数组描述符作为 invokevirtual 的 Methodref 所有者。新增独立数组 clone 链接，不再把 `[Lsun/invoke/util/Wrapper;` 交给普通类名解析；编译器核验数组组件的可访问性、调用者来源和原始 bootstrap Object.clone 的 protected native 声明。参数按声明数组类型验证，返回值保留常量池中的 Object 签名，后续原始 checkcast 仍执行。没有开放任意 Object.clone。

`native/runtime/array_clone.asm` 验证绑定堆、完整源块、类型映射及数组归属，再检查实际数组类型能否赋给调用处声明的数组类型。分配一个新数组，保留实际标签、载荷大小及引用前缀，逐字节复制载荷。浮点数据不经过数值转换；引用数组只复制引用，顶层槽独立，嵌套数组及对象仍共享。即使长度为零也创建不同对象；合法空载荷地址等于堆末尾的边界已实际测试。

`.boom/array-clone-tests/d85a6ab8deec4cdf8d6532cd2560641e/result.json` 覆盖 6 个编译入口、1600 组 JVM 对照及 3200 次原生对照调用。另有 150 次精确单数组分配检查、32768 个包含 NaN/负零的原始浮点载荷、128 次原生满堆失败及 256 次源代码满堆路径检查；8 个汇编工作线程执行 6147 条记录。验证协变后的实际类型、ArrayStoreException、浅拷贝和槽修改隔离、引用元素的类保持未初始化、已有异常、坏元数据/块头、跨堆拒绝及静止回收后的保活和恢复。

clone 池 ABI1 及原始 Object 来源、堆/类型映射/类型关系/复制汇编摘要均加入 schema41 缓存身份。未使用 clone 的程序保持原身份及生成汇编；此前 39 个运行时汇编源未修改。复制和分配没有增加自动 GC，也没有在活动本机临时引用期间运行收集器。多线程一致性验证不代表整机帧率或整款游戏的并行加速。

实际 Class.descriptorString 的依赖发现已经越过 Wrapper[].clone，当前到达 Preconditions.outOfBoundsMessage 需要的 String.format 布局集成。独立枚举诊断还暴露跨包 protected 父类构造器访问限制；完整 Wrapper.values、descriptorString、通用多维数组分配、System 与 Minecraft 尚未完成。

v41 已归档至 `.boom/releases/v41`，编译器 SHA-256 为 `2016dc47ca228e4d44c45974b337b353eeb5d3fff415c53bd0efe35a5411b4d8`。分发核验覆盖 156 份当前产物、40 个汇编源及 133 项 Rust 检查；70 个旧程序重编译和 568 次原生调用通过，另有 67 份 v40 清单除产物位置外逐项相同。此前 39 个汇编源全部不变，冻结的 v38 VM 配置和汇编仍保持一致。启动器无界面检查通过，完整游戏预检继续拒绝启动；游戏启动、世界创建和完整就绪标记均为 false。

## program-v40：UTF-16 字符替换与空存储边界

新增 String.replace(char,char) 的 VM 存储适配。验证原始 String 方法的 42 字节分支、isLatin1 调用、value 字段、两个编码 helper 及返回原对象路径，固定原始 String/UTF16/Latin1 类来源与摘要。当前存储为 StringPool3 UTF-16、COMPACT_STRINGS=false；绑定同时记录替换、字符串、动态分配和堆汇编摘要。它跨越自有 char[] 与 JDK byte[] 表示的边界，不执行或解释 JDK 的私有字节数组布局。

string_replace.asm 先验证接收者，保证 null 在字符相同时仍为 NPE；相同字符、未找到目标及空输入返回原对象，零分配。首次匹配前不分配，匹配后创建新 String 和独立字符数组，复制前缀，再按 UTF-16 单元替换剩余数据；NUL、代理项和补充字符的两个单元保持字符级语义。结果不继承原对象的可变哈希缓存。活动本机引用期间继续禁止自动回收，第二次分配失败的临时数组由后续静止 GC 回收。

`.boom/string-replace-tests/301b6f93ffb04086834a814a0eda8500/result.json` 覆盖 9 个入口、全部 65536 个 UTF-16 单元以及边界/随机组合，共 66217 组完整输出对照；另有 4320 组数值/身份 JVM 对照、8640 次数值原生调用及 6147 条八线程记录。精确验证 384 次零分配、128 次两对象分配、满堆 128 次身份返回和 128 次源代码 OOM 捕获，以及部分分配、静止回收与恢复。

边界测试使用真实分配器，把合法零长度 char[] 的载荷地址放在堆区域结束位置。旧 concat 所有权检查误将其视为越界，已复现错误码 7；现允许空载荷地址等于结束位置，并检查字符数组整个载荷仍在堆范围内。replace/concat 对此输入的零分配和 GC 保活均已验证。concat 原生源码摘要改变，相关缓存身份必须失效；生成的主方法汇编可保持不变，此失效属于运行时修复的必要结果。

实际 SystemProps.initProperties 的依赖发现已从 String.replace 推进到 Preconditions.outOfBoundsMessage 使用的 String.format。完整 descriptorString、StringBuilder、属性初始化、System 和 Minecraft 仍未完成。

在 v40 中，独立 descriptorString 探针沿另一条依赖顺序到达 Wrapper.values：原始字节码调用 `[Lsun/invoke/util/Wrapper;`.clone，当时数组方法所有者链接尚未支持，错误为 Invalid internal class name。此链接缺口已在 v41 处理，完整 descriptorString 仍未完成。

v40 已归档至 `.boom/releases/v40`，编译器 SHA-256 为 `211611f3e401c670d24a5304524e3fbb3a9040ac0658497419f43dc31af4f0c2`。发布核验检查 150 份当前生成产物、39 个汇编源和 133 项 Rust 检查；70 个旧程序重编译及 568 次当前原生调用通过。上一版 38 个汇编源中，37 个不变，concat 的所有权修复有明确摘要变更；12 个 concat 程序和 2 个 Class 字符串程序的缓存身份按预期失效，主方法汇编逐字节一致，除原生摘要和产物位置以外的清单逐项相同。实际客户端/服务器入口仍未编译完整，游戏启动、世界创建和完整就绪标记继续为 false。

## program-v39：Class 原始组件方法与具名类型查询

扩展原始 JDK 方法桥，完整保留 Class.componentType 和 Class.descriptorString 的 Code、常量池、异常表及调试数据，生成静态持有类后走普通字节码到汇编路径。新增的 Class.componentType 已实际执行；descriptorString 的依赖发现推进到 String.replace(char,char)，尚未完成执行。没有用预先算好的描述符替代其原始 Wrapper、StringBuilder 和 Java 类初始化路径。

原始私有 final componentType 字段只允许这两个经来源验证的 Class 方法桥读取，映射至既有 VM 镜像的真实数组组件；其他字段访问及写入继续通过通常的访问/布局检查。保留原始 Java isArray 分支，多维数组返回下一层 Class 镜像，具名类、接口、基本类型和 void 返回 null。检查 null 接收者与源程序异常捕获，查询类及数组组件时不执行目标类初始化。

class_queries.asm 补充 Class.isHidden 的具名类型查询。当前封闭类型集合只有普通具名定义，lambda 持有类也由本 VM 生成具名定义；因此有效接收者返回 false。定义隐藏类的 API 尚未实现；类型集合 ABI、已知生成器及生成 ABI 在编译时核验，未知定义种类必须拒绝。运行时验证镜像唯一身份、类型集合数量和堆归属；完整隐藏类及其数组描述符不在本轮验证范围。

组件覆盖 8 个编译入口、1632 组 JVM 对照、3264 次原生对照及 6147 条八线程记录。另验证 8193 次原生服务零分配、8193 次满堆零分配、静止 GC 后镜像身份、已有异常上下文、错误池元数据、合法类型号的伪造镜像和跨堆镜像。lambda 具名策略单独核验，不把它的隐藏标志与 JVM 实现作数值对照。当前 Rust 单元与集成检查为 133 项；完整反射、System 和 Minecraft 仍未完成。

当前组件报告为 `.boom/class-query-tests/16f13cf053894e9ab604a24f255beaab/result.json`，可通过 `scripts/Test-ClassQueries.ps1` 重新生成。v38 的 4 个 VM 属性产物另用原冻结配置重新编译并执行，保持相同身份、汇编及属性值，覆盖 512 次热数组分配预算检查；报告为 `.boom/v38-vm-profile-rebuilds/34ce9482f5c744aab4944fa1d64ce77d/result.json`。

v39 已归档至 `.boom/releases/v39`，编译器 SHA-256 为 `defd41b1e0bd63886bdd6a43e2f7885979fa5f02f6652f76c99d821290171e16`。发布核验检查 141 份当前生成产物、38 个汇编源和 133 项 Rust 检查；94 份旧引用去重后的 70 个程序重编译保持身份/汇编，并通过 568 次当前原生调用。上一版 37 个汇编源未改动。原版客户端/服务器入口与启动器预检均重新核验，游戏启动、世界创建和完整就绪标记继续为 false。

## program-v38：原生映像的 VM 属性接口

新增 vm_properties.asm 和来源校验的原始 Raw.vmProperties 私有 native 绑定。启动配置提供原生映像目录、类路径、原生库路径及属性定义，重复定义取最后值，null 定义规范化为空串；冻结后的完整配置、原始类来源、String ABI3 及堆/引用数组/字符串汇编摘要加入 v38 身份。VM 名称、供应者和版本来自本项目，java.home 默认指向原生输出目录，不借用开发 JDK 目录冒充交付运行时。尚未实现的 MaxDirectMemorySize 选项明确拒绝。

汇编返回独立的交替键值 String[]，末尾保留 null 键；只共享模块已持有的不可变字符串根。热调用仅分配结果数组，测试覆盖 384 次精确分配预算、6147 条八线程记录、独立数组修改隔离、完整根图、冷/热满堆 OOM、数组成功但首个字符串分配失败后的回收与恢复。原始私有 native 可由开发 VM 入口直接调用，不为它伪造 Java Code，也不表示 Java cmdProperties、HashMap 或完整 System 已执行。

冻结配置在不同输出目录重编译时保持相同身份及汇编；改变属性则使两者失效。JVM 对照检查本机命令行可表示的三个属性；原生配置中的补充字符按原始 UTF16 独立核验。玩家界面继续只有启动操作，开发用 --vm-profile 参数不出现在启动器界面。SystemProps.initProperties 的当前依赖发现已推进到 ObjectStreamField.getSignature 调用 Class.descriptorString，完整游戏仍未启动。

组件报告为 `.boom/vm-property-tests/6bfc74fcfc20492092d7984d9c73b262/result.json`，可通过 `scripts/Test-VmProperties.ps1` 重新生成；4 个编译产物中执行了 3 个原生入口，另一个用于相同冻结配置的身份/汇编重现检查。当前 Rust 单元与集成检查为 132 项。

v38 已归档至 `.boom/releases/v38`，编译器 SHA-256 为 `f77a316b59e08259c76c2759dd619f4fadbad58d5f6b8eb473352f666c85ea01`。发布核验检查 129 个当前生成产物、37 个汇编源、132 项 Rust 检查；94 份旧引用去重后的 70 个程序全部重编译保持原身份/汇编，并通过 568 次当前原生调用。上一版 36 个汇编源和 10 个字符串存储程序保持不变。启动器无界面测试与实际客户端/服务器入口的编译检查均已重新执行；实际游戏启动和世界创建标记继续为 false。

## program-v37：字符串存储边界、原始 Class 方法与浮点位转换

新增 VM 存储配置绑定：当前自有 String ABI3 保存 UTF-16 char[]，因此 COMPACT_STRINGS 配置为 false；Windows x86-64 的 StringUTF16.isBigEndian 私有 native 绑定为 false。校验字段、访问级别、原始调用来源和存储实现摘要。StringUTF16 的原始 Java 类初始化实际生成并写入 HI_BYTE_SHIFT=0、LO_BYTE_SHIFT=8，其 length([B)I 方法在原生端检查了 129 个数组长度和 null。COMPACT_STRINGS 当前只有编译/依赖发现证据，完整 StringBuilder 构造路径仍未执行成功。

新增 builder_snapshot.asm：校验原始 StringBuilder.toString 的 new String(this) 代码，按真实 AbstractStringBuilder 继承字段读取 byte[]、count 和 coder，转换为独立不可变 String。字段布局由后端产生，本轮实际 payload 为 14 字节，值引用偏移 0、count 偏移 8、coder 偏移 12；未用假定的 JVM 对象布局。测试使用虚拟机准备的有效布局对象，明确不代表原始构造器执行完成；覆盖两种字节编码、NUL、代理项、空结果独立身份、修改隔离、GC 保活、坏元数据及第二次分配 OOM 后恢复。

四个 Float/Double 原始位转换绑定生成整数 MOV 位复制，保留 NaN 载荷；公开 Java 规范化包装方法仍由原始字节码执行。新增受限的原版 JDK Java 方法桥：保留原常量池、Code、异常表和调试数据，在编译器持有的静态方法类中执行；不以 Rust 解释其 Java 方法。Class.toString 的原始 Java 方法体通过此路径执行，并继续调用已有类镜像与 String.concat 绑定。原始来源、桥身份和 Code 不变检查保留在生成及编译过程中。

`.boom/string-storage-tests/0d638c505f4f4857b603d54e4ca634ea/result.json` 覆盖 10 个入口、2144 组 JVM 对照、4288 次原生对照及 6147 条八线程记录，包括原始/规范 NaN、用户类名、原始类型、接口、数组类名和 null 接收者。默认 Object.toString 的发现已经推进到 Preconditions 错误消息调用的 String.format；String.valueOf(Object)、原始 StringBuilder 构造/追加、完整 System 和游戏仍未完成。SystemProps.initProperties 的当前依赖阻塞为原始 Raw.vmProperties 原生接口。

## program-v36：原始整数十六进制转换

新增 `native/runtime/hex_strings.asm`，覆盖 Integer.toHexString(int) 与 Long.toHexString(long)。校验原始 public static 方法确实以常量 shift=4 委托给同类的 toUnsignedString0；Integer 的 helper 为 private static，Long 的 helper 为包级 static。类及调用来源、初始化提供者和汇编摘要写入 v36 身份。实际执行原始 Integer/Long 类初始化，不借用 JVM 或 C 格式化函数。

汇编按无符号 32/64 位计算输出长度，分配独立 String/char[] 后写入小写 UTF-16 十六进制；零输出 0，负数保留对应位宽的补码，不输出多余前导零。完整输出的 8580 组 JVM 对照逐字符检查，包括每一位的边界和随机位模式；另有 848 组关系对照、1696 次原生关系调用和 6147 条八线程记录。验证两次转换的独立身份/字符数组、每次热转换两个 guest 分配、256 次满堆 OOM 捕获，以及第二次分配失败后的临时数组回收与恢复。

`scripts/Inspect-ObjectStringBootstrap.ps1` 实际检查了原版 Object.toString 的依赖：当前默认对象路径停在 AbstractStringBuilder 构造器读取 String.COMPACT_STRINGS，Class.toString 仍需运行时布局桥接。原始 StringUTF16 的 getChar/putChar 是普通 Java 字节码，可以继续翻译；后续优先补齐 VM 所拥有的字符串存储/编码接口，再推进原始 StringBuilder Java 方法。完整对象转换、System 和游戏启动仍未完成。

本轮完整输出及内存记录为 `.boom/hex-string-tests/4aabe7a99d5744479d4913d895eeb6e4/result.json`。分发编译器 SHA256 为 `599eaef1277b3d1849b2fb52928e53e59240bb71a298579bdb61d157eed1c78b`，与构建文件和 `.boom/releases/v36` 归档一致。运行时共 35 个 MASM 源，原有 34 个源未变；130 项 Rust 测试、格式及 clippy 通过。17 个身份哈希、12 个拼接、三个构造/属性入口重跑完整对照并保持输入及生成汇编；旧核心、资源和无界面启动器预检通过。94 个 v31 引用产物合并为 70 个不同程序后重建，通过 568 次当前原生调用，记录在 `.boom/previous-release-checks/7344d20108af4af2a90a75cf93dcad72/result.json`。115 个当前程序产物及来源摘要核验通过，完整游戏与世界创建状态仍为 false。

## program-v35：身份哈希与原生方法分派

新增 `native/runtime/identity_hash.asm`，在当前非移动 Heap1 中以稳定地址生成身份哈希。`System.identityHashCode` 不调用子类覆写，Object 默认 hashCode 复用该服务；普通虚调用、接口调用和 super 调用保留真实方法选择，同步覆写保留监视器，String 仍使用内容哈希。数组按运行时描述符和赋值兼容性判断，直接数组调用保留 null 接收者 NPE；Class、Module 和 ModuleLayer 的默认身份哈希也已验证。

原始 Object/System native 合同、调用来源、汇编源及 heap.asm 摘要参与 v35 身份。非移动是此实现的前提；后续移动 GC 必须保存稳定身份并更新 ABI 和缓存。这里的具体哈希数值不与另一个 JVM 比较。

`.boom/identity-hash-tests/6752484a46274d34971a8df3bab039f4/result.json` 覆盖 17 个入口、3712 组 Java 语义关系对照和 7424 次原生对照。验证覆写、副作用、父类及接口选择、真实异常捕获、数组和不透明运行时对象、GC 前后稳定性。8193 次原生服务与 8193 次满堆源程序调用均不新增 guest 分配；1024 个对齐分配对象的样本至少保留 1000 个不同哈希。八线程完成 6147 条记录，同步覆写计数为 6147，身份查询没有额外调用覆写。

这是对象转换和集合运行所需的基础。完整 `String.valueOf(Object)`、默认 Object.toString 的 StringBuilder/十六进制路径、System 启动与完整游戏仍未完成。

本轮编译器 SHA256 为 `ff7f94e8bdc00125101785f54ab4c83382adf19c26c7aaf672d7aed122bed3c9`，分发、构建产物与 `.boom/releases/v35` 归档一致。运行时共 34 个 MASM 源，原有 33 个源未变；130 项 Rust 测试、格式及 clippy 检查通过。v34 的 12 个拼接入口和三个构造/属性入口保持输入身份及生成汇编，并重跑完整对照；旧核心、资源与无界面启动器预检通过。94 个 v31 引用产物中的 70 个不同程序再次重建并通过 568 次当前原生调用，记录为 `.boom/previous-release-checks/1bcb5c36d1df4fa59e357f8a193ec225/result.json`。分发收据核验 107 个当前程序产物和来源摘要，完整游戏启动与世界创建均保持 false。

## program-v34：String.concat 与内存分配路径

新增 `native/runtime/string_concat_api.asm`，独立于原有 invokedynamic 拼接和 Unicode 字符串模块。自研后端识别精确的 invokevirtual 描述符，校验原始 String.concat 的空后缀分支、StringConcatHelper.simpleConcat 委托、String 复制构造合同及两类的 java.base 来源。新调用绑定与汇编源摘要参与 v34 缓存身份；没有此绑定的旧程序沿用原身份和生成代码。

空后缀直接返回接收者，不分配对象；空接收者与非空后缀产生独立 String，复用不可变字符数组并复制哈希缓存；其他路径分配 String 和 char[]，按 UTF-16 单元复制，包括 NUL 与孤立代理项。直接服务保留待处理错误，拒绝错误池 ABI 和异堆输入。分配失败由现有 Context32 路径生成真实可捕获 OOM；失败后的临时 char[] 可在静止回收时释放。尚未加入自动 GC 或运行中原生局部根映射。

`scripts/Test-StringConcatApi.ps1` 验证 12 个入口、2233 组独立 JVM 对照和 4466 次原生对照。另执行 6147 条八线程记录、256 次精确分配预算检查、256 次满堆调用（192 次源代码 OOM 捕获、64 次零分配身份检查），验证动态共享字符数组在原 String 释放后仍存活，以及分配第二个对象失败、回收与重试。整游戏内存、帧率与启动仍未验证。

实际 `SystemProps.initProperties` 的发现已经越过 String.concat，下一处为 AssertionError 构造链使用的 `String.valueOf(Object)`。StaticProperty 和 Locale 仍需要真正的 System 属性启动；标准流仍需要模块集合服务。完整游戏尚未启动、未创建世界，主目标保持 active。

本轮分发编译器 SHA256 为 `0594ba5f8c1bfbb26861ecdb3683faa5df4a5697a58831a50c7e5b81cf550a5f`，运行时现有 33 个 MASM 源，130 项 Rust 测试及格式、clippy 检查通过。拼接完整记录为 `.boom/string-concat-api-tests/e37d03a5e7bf4510b8c49cbb9c20c644/result.json`；平台属性和构造器重测为 `.boom/platform-property-tests/4cb81b523b694370aa16cd66de9d0431/result.json`，包含 64 次热构造的双对象分配检查。原有 32 个运行时源未变，三个 v33 入口保持身份及生成汇编；94 个 v31 引用产物合并为 70 个不同程序后通过重建及 568 次当前原生调用，记录在 `.boom/previous-release-checks/4eed490d1f9343d9bf69dc70c5ba740a/result.json`。旧核心、资源和无界面启动器预检通过；90 个当前程序产物与来源摘要核验后归档于 `.boom/releases/v34`。

## program-v32/v33：VM 构造器与原始 Raw 平台属性

新增 VM 构造入口：汇编完成真实类初始化和对象分配后，将接收者与 I/J/F/D 参数传入原始构造器的生成汇编。支持父类及 this 构造链，构造失败保留真实异常与已经逃逸的部分对象；拒绝抽象类实例化和直接执行类初始化器。

新增 `native/runtime/system_properties.asm`，原始 `jdk.internal.util.SystemProps$Raw` 私有构造器实际调用其来源校验的 platformProperties 绑定并写入真实 platformProps 字段。39 个索引来自原始 ConstantValue，Windows 属性由汇编查询，保存为受预算约束的 String/char[] 和独立 String[]；没有 JVM 或 C/Rust 游戏侧实现。

`.boom/platform-property-tests/227039a282e546f7a29d230415470d90/result.json` 覆盖 39 项 JVM 值对照、29 组实际构造器对照与 6147 条八线程记录。验证 Unicode/空格/补充字符工作和临时路径、冷快照发布、每个 Raw 对象的独立数组、目录改变后的快照稳定、静态缓存根、临时图释放，以及构建和克隆 OOM 后恢复。另验证错误元数据、异堆绑定、待处理错误保留、构造器参数及父类字段、单次初始化、抛出后的部分对象和异常引用在 GC 后存活。两个负向编译检查拒绝非法 VM 根。

Rust 126 项库测试和 4 项集成测试、格式与 clippy 通过，运行时现有 32 个 MASM 源。平台属性完成不代表整个 System 属性初始化已完成：当前 SystemProps.initProperties 的发现停在 String.concat；vmProperties、集合依赖、标准流及后续启动阶段仍待接通。完整原版仍未启动、未创建世界，目标保持 active。

分发编译器 SHA256 为 `f21391a1e5bbfb75d7415c1b7ecc64b76bf53262bbd75cf9b2fb059756c85f8d`。核对 v31 的 94 个引用产物，合并其中 24 个相同输入/汇编配置后，70 个不同程序重建保持身份和汇编，并通过 568 次当前原生调用；原有 31 个运行时源逐项保持一致。旧核心、资源包和启动器回归通过，73 个当前程序产物及源摘要已核验，归档于 `.boom/releases/v33`。额外的 64 次热构造检查证明每次只分配 Raw 对象和独立数组两个 guest 对象，不重复分配属性字符串；记录为属性测试目录内 `allocation-recheck.json`。这项组件结果不代表整游戏内存或吞吐收益已经验证。

## program-v31：Unicode 比较、搜索与截取

新增 `native/runtime/unicode_case.asm`，实现只读 Unicode 简单映射和码点比较；`strings.asm` 接通来源校验的 equalsIgnoreCase、两个码点 indexOf 和两个 substring 重载。数据来自官方 Unicode 15.0，生成前对全部 1114112 个码点与锁定 Java 21 的 Character API 检查一致，汇编实现又通过 2228224 次实际上下映射对照。ASCII 走直接计算路径，其他码点使用 2879 行只读表；JVM 不参与原生执行。

`.boom/case-program-tests/f92e6c83ca2041f4b6c108ead9f8f042/result.json` 覆盖 15 个入口、8136 组 JVM 对照和 16272 次原生调用，包括 BMP、补充码点、孤立代理项、空值、极端起点/区间、完整范围身份及规范空字符串。8 个汇编工作者完成 6147 条记录；另有 4099 次预热比较无 guest 分配。64 KiB 堆完全耗尽时，substring 的分配失败可被真实 OOM 处理器捕获，显式回收后恢复；关闭前释放帧池的复核记录为同目录 `cleanup-and-oom.json`。

原始 Character 定义摘要、数据摘要、String 成员合同与实际汇编源摘要进入 schema31 身份；不同来源不静默复用。Rust 123 项库测试与 4 项集成测试、格式和 clippy 通过，运行时共 31 个 MASM 源。Unicode 许可位于 `third_party/unicode/LICENSE.txt`，分发复制至 `dist/licenses/unicode.txt`。

分发编译器 SHA256 为 `6b117b8611b6b06ba44b89eb656c73e1981e3ab45e6e0f93bd7bf11b0378bf01`。55 个 v30 程序重建后保持输入身份与生成汇编，完成 466 次当前原生回归调用；完整异常套件另通过 4422 次 JVM 对照、39 份堆栈和 12294 条八线程记录。资源、旧字符串/初始化配置及无桌面操作的启动器检查通过。核验 94 个程序产物及运行时/Unicode 数据摘要，记录于 `.boom/distribution-verification.json`，归档于 `.boom/releases/v31`。

原始 Locale 初始化发现已推进到 System.getProperties 的真实启动阶段要求。简单大小写映射还不能替代 toLowerCase(Locale) 的上下文和多码点规则。完整 Locale、System 启动、自动回收和游戏入口尚未完成，目标保持 active。

## program-v30：真实异常传递、处理器与初始化失败根

自研后端现已生成 Context32 调用链、athrow、顺序 catch、多重 catch、重抛、finally 和 monitorenter/monitorexit。新增 `native/runtime/unwind.asm` 与 `classes32.asm`，游戏侧执行仍全部为 MASM。VM 隐式异常使用已验证的原始 JDK 类型和字段；Java 创建的异常仍执行原始构造器。外部 Context16 入口通过内部 Context32 桥接兼容，未捕获对象通过 RAX 返回，调用者的尾部哨兵和 MXCSR 均保留。

`.boom/unwind-program-tests/2b1ad49b4ca94f41973ae359acb60de7/result.json` 覆盖 24 个入口、4422 次 JVM 差分和 39 份方法/文件/行号堆栈对照。验证异常对象身份、局部调用点与原始抛出点的区别、嵌套 finally、隐式空指针/边界/转换/数组存储异常、显式 NPE 的原始 Java getMessage，以及正常和异常路径的监视器释放。

两个八线程负载共 12294 条记录，覆盖并发异常处理、可重入锁、VM 冷准备以及同一个失败初始化器的唯一拥有者和等待者唤醒。清除测试程序的 first/last 引用后，真实失败 cause 仍通过类状态的独立静态根存活，后续 NoClassDefFoundError 保留该 cause。堆完全耗尽后 catch OOM 不新增对象；应急对象与源静态图在显式回收后保留，临时图被释放。活动 Java 方法深度仍受 128 帧预算限制，不等于 JVM 的线程栈容量。

原有 Throwable 配置另通过 1265 组 JVM 对照、2530 次原生调用、70 份堆栈及 6147 条八线程记录；两个原先拒绝的 throw/catch 边界现升级为 schema30 并实际执行。Rust 121 项库测试与 4 项集成测试、格式及 clippy 通过；运行时现有 30 个汇编源。

分发编译器 SHA256 为 `1595beb399cfad4e2555977bbf4c0c9e7fc8a3a0f7d80ae382a33f664f7338e5`，与 release 构建一致。流字段、延迟初始化、描述符、十进制、冻结资源与启动器回归通过；29 个旧配置的输入身份及生成汇编保持逐字节一致。核验 55 个程序产物、原始来源和全部运行时源摘要，记录于 `.boom/distribution-verification.json`，归档于 `.boom/releases/v30`。启动器仍只有启动流程，预检如实拒绝尚未完整支持的游戏。

本阶段还没有 Java StackTraceElement 数组实体化、安全点/精确活动根或自动回收；NPE 消息不保证与 HotSpot 措辞相同。流构造检查已越过 getExtendedNPEMessage，推进到 SecurityManager 引用的 ModuleLayer.modules 集合依赖。客户端仍缺 String.toLowerCase(Locale)，服务器仍缺实际 System 启动阶段。完整原版未启动，未创建世界，目标保持 active。

## program-v29：原始 Throwable 与真实生成帧（历史阶段）

新增 `native/runtime/frames.asm` 和 `throwables.asm`。原始 Throwable、Exception、RuntimeException、IllegalStateException 与应用异常子类的相关构造器实际执行生成的汇编；Throwable/Collections 类初始化、空数组/空列表哨兵、消息和 cause 赋值同样执行原始 Java 方法。private native fillInStackTrace(int) 使用来源及声明类校验的实际继承字段，捕获活动 Java 方法及字节码位置，写入真实 Throwable 的私有轨迹。

最终报告 `.boom/throwable-program-tests/be3c6db7ac0b42afa2734a08c214214a/result.json` 覆盖 11 个入口、1265 组 JVM 对照、2530 次原生对照和 70 份独立 JVM 堆栈快照。方法、文件与行号一致，验证构造器前缀和生成 lambda 隐藏帧过滤、递归、重新捕获的对象身份、cause 身份，以及子类遮蔽 backtrace/depth/stackTrace 字段时的正确布局和字段保留。

帧池 ABI2 的节点位于实际生成方法的本机栈，不分配 guest 节点。线程各自保存活动链；全局计数只保护上下文入口，嵌套方法复用租约，避免逐方法争用计数器。8 个汇编工作者完成 6147 条构造/访问记录，重复批次及静止收集后无帧泄漏。额外验证嵌套入口的独立租约、活跃帧拒绝关闭、错误来源保留、幂等关闭和关闭后拒绝进入。

4096 字节小堆中预占剩余预算，原始 public fillInStackTrace 包装在轨迹分配 OOM 时继续完成，保留 Java 哨兵协议；显式回收后恢复实际捕获。快照与异常引用图在回收后保持，临时图可释放。两个负向编译检查继续拒绝 Context16 的 athrow 和 catch，异常对象传递与处理器仍待接通。

Rust 119 项库测试和 4 项集成测试、格式与 clippy 通过，运行时共 28 个汇编源。分发编译器 SHA256 为 `c5715e983bf4a01593c5b446fc9680f63f3a326be1ec3bc5d3fbe7bf1c6caa35`，全部报告、运行时和分发摘要已核验并保存在 `.boom/distribution-verification.json`。旧流初始化、延迟 getter 和描述符程序重建保持身份及汇编；描述符、十进制、资源和启动器回归均通过。

原版入口复核 `.boom/startup-attempts/a3d897819fa84e32bdfd0cf9eb8101a2/result.json` 仍显示客户端缺少 String.toLowerCase(Locale)，服务器仍要求实际 System 应用启动阶段。流构造报告 `.boom/stream-bootstrap-inspections/fe42ed48619a435b9d01ba46ab853502/result.json` 仍停在 NullPointerException.getExtendedNPEMessage native。Java StackTraceElement 实体化、隐式异常工厂、完整异常传递/处理器、初始化失败 cause 根及自动安全点仍未完成。完整原版未启动、未创建世界，目标保持 active。

## program-v28：原始流初始化及真实字段登记

新增 `native/runtime/file_streams.asm`，实现 FileInputStream/FileOutputStream.initIDs 的 fd 字段登记。编译器校验原始 private static native 成员和 private final 字段，使用同一声明类在翻译后物理布局中的实际引用槽；汇编校验完整布局、前缀、范围和对齐并原子发布表，后续字段读取服务真正消费该表。当前两个原始类的布局为 33 字节载荷、4 个引用字段，fd 偏移为 0；绑定数据记录实际布局，不硬编码这个偏移。

分发测试 `.boom/stream-fields-program-tests/edd22f638d81493aa38d831e63ce7d23/result.json` 通过两个入口、230 组 JVM 对照、460 次原生对照调用和 8 个汇编工作者的 12294 条记录。静态子类入口实际触发两个原始父类初始化器，未执行流构造器。Input 的字段登记不初始化 FileDescriptor，静态 guest 对象为 0；Output 执行原始延迟 getter，FD_ACCESS 与 SharedSecrets 登记对象相同，静态图保留 5 个 guest 对象。回收后身份保持，重复调用不新增对象。

使用独立原生对象夹具验证真实字段表读取，以及 null、错误布局、未登记、损坏/冲突表和已有错误保留；该夹具不冒充原始 Java 构造器执行。输入流字段发布冲突及输出流嵌套 FileDescriptor 初始化 OOM 均保持持久失败，后续调用不重试。新增失败测试暴露旧普通静态入口覆盖父类初始化错误位置的问题，v28 流配置的普通静态入口现采用来源 ABI2，保留实际初始化器方法和 PC，版本明确加入缓存身份；早期配置保留原有 ABI1 汇编。

Rust 的 116 项库测试、4 项集成测试、格式及 clippy 通过，运行时共 26 个汇编源。分发编译器 SHA256 为 `52ea555393b1ff3598a9b49b022b3cece4b0aa100e6f391a513618341bf448b0`。

最终分发核验 `.boom/distribution-verification.json` 检查全部报告与相同编译器、26 个汇编源及运行时 DLL 摘要。v27 延迟初始化两入口和 v26 描述符四入口重建保持输入身份与汇编；描述符回归 `.boom/descriptor-program-tests/fcf77389247e4abf90d2012a6369cbed/result.json` 保留 1 MiB 字节 IO 及 6147 条并发追加验证。十进制回归 `.boom/values-program-tests/f9e6f357957c43aaa3c81c1de3120dc3/result.json` 通过 1162 组对照、2324 次原生调用及 36882 条多核记录；资源复核 `.boom/resource-release-check/2e64d2eb9cd14178a54d1de4dac7f3bc/result.json` 保持原有输入、汇编与数据包，通过 38 次原生调用、6147 条多核记录和小堆恢复。

流构造检查 `.boom/stream-bootstrap-inspections/f372189817714af586971e0961c57561/result.json` 已越过两种 initIDs，均停在原始 NullPointerException.getExtendedNPEMessage native 及后续异常运行时所需能力。完整 Java 构造器、读写包装、异常对象和 System 应用启动仍未完成；流初始化测试不算完整原版启动。

完整原版入口复核 `.boom/startup-attempts/b7cc463e2cd147ea867fc92163833fcc/result.json`：客户端仍停在 String.toLowerCase(Locale)，服务器仍要求 System.setErr 之前的实际 System 应用启动阶段。两个入口都未编译完成、未启动或创建世界。启动器无界面自检及失败预检通过，玩家界面仍只通过启动流程准备执行，不提供编译按钮。

## program-v27：SharedSecrets 延迟初始化

接入原始 SharedSecrets.getJavaIOFileDescriptorAccess 的延迟路径。翻译器证明原始私有 helper 的完整 Java 字节码及异常表，并将来源校验的 public java.base Class 常量请求生成为 boom_class_ensure 汇编调用；原始 getter、FileDescriptor 初始化器、匿名访问对象构造和登记方法继续执行。动态 Class、未证明的访问条件及跳过常量的控制流拒绝，不提供一般 MethodHandles 实现。

最终分发报告 `.boom/initialization-program-tests/baaba7c1caa84c99b9fbfd0cf356b208/result.json` 覆盖两个入口、230 组 JVM 对照、460 次原生执行和 8 个汇编工作者的 12294 条记录。首次 getter 调用前描述符及登记字段均未初始化；之后保留一个 Class 镜像、一个访问对象和三个标准描述符，共 5 个 guest 对象，重复调用无新增 guest 对象，显式静止回收后身份保留。实际执行原始私有 fd/handle/append getter，并在小堆中验证初始化器 OOM 的原始来源及随后 NoClassDefFoundError 状态。

Rust 的 114 项库测试和 4 项集成测试、格式与 clippy 通过，含 helper 字节码/异常契约、来源/访问/镜像约束及普通和异常控制流绕过的拒绝检查。运行时继续使用 25 个汇编源。现有描述符完整回归保留 1 MiB 字节 IO、6147 条并发追加和 nest 访问验证；旧连接/CDS/字符/布尔程序及资源程序重建保持输入身份和汇编，启动器继续只提供启动流程。

分发编译器 SHA256 为 `b75d020d3b591196cb6c6de67da615b4ba032490f6be7a46c07ae46aac4a264e`。描述符回归 `.boom/descriptor-program-tests/3d0014c5308944e79d8ab61e5a4abd0e/result.json` 的四个程序与 v26 保持输入和汇编摘要一致；十进制回归 `.boom/values-program-tests/619211ecd4534390a6b26f5ca80dd4ea/result.json` 通过 1162 组对照、2324 次原生调用及 36882 条多核记录；资源复核 `.boom/resource-release-check/5e30275a1a3b4e11ac118bb2cde0112e/result.json` 通过 38 次原生调用、6147 条多核记录和小堆恢复。完整分发核验与历史报告来源记录在 `.boom/distribution-verification.json`。

原始 FileInputStream/FileOutputStream 构造依赖检查现在均到达各自 initIDs native 的缺失绑定。检查仅编译发现依赖，未执行流构造。完整流、System 应用阶段、异常实体和自动收集仍未完成，完整原版尚未启动，目标保持 active。

流构造检查报告 `.boom/stream-bootstrap-inspections/a961395a26bc44918229db32c50ae344/result.json`；完整原版入口检查报告 `.boom/startup-attempts/9ef4548a7b5947b5a4d368c404415d59/result.json`，客户端仍为 String.toLowerCase(Locale)，服务器仍要求 System.setErr 之前的实际应用启动阶段。两个原版入口均未编译完成、未启动、未创建世界。

## program-v26：原始描述符启动、字节 IO 与 nest 访问

新增 `native/runtime/file_descriptors.asm`，绑定原始 FileDescriptor 私有 native，按实际紧凑/槽布局校验并发布 fd/handle/append 字段表。原始 FileDescriptor 类初始化、三个标准描述符构造、匿名访问对象及 SharedSecrets 登记实际执行；不是用空 initIDs 跳过初始化。原始字段和值与当前 Windows 标准句柄核对。

最终 dist 报告 `.boom/descriptor-program-tests/05a26641dea84c4c8f7ce774e3b8676a/result.json` 覆盖 4 个入口、460 组 JVM 对照、920 次原生执行，以及 8 个汇编工作者的 12294 条记录。冷启动并发检查类状态、字段表原子发布、三个对象身份和四个存活 guest 对象，显式回收后保持完整静态图。

运行时字节服务通过这些原始描述符上的真实句柄验证 1 MiB 文件写入、读取和刷新；文件 EOF、断开管道 EOF、非法句柄、null、范围、零长度和已有错误保留通过。8 个汇编工作者并发追加 6147 个 16 字节记录，结果按记录集合与独立 JVM 文件对照，检查无缺失、重复或撕裂。IO 服务不新增 guest 临时对象；测试驱动的输入数组在静止回收后释放。未使用 Computer Use，也没有操作其他启动器和世界。

class 解析和私有访问新增 NestHost/NestMembers 支持，记录宿主来源并验证双向授权、加载器及运行时包。正常私有构造和嵌套类字段访问通过对照；只在隔离测试副本移除宿主授权后，JVM 抛出 IllegalAccessError，编译器明确拒绝且无执行产物。字段和 private native 来源、布局边界/对齐/不重叠及 nest 结构的 Rust 检查通过。

Rust 共 108 项库测试及 4 项集成测试、格式和 clippy 通过。新增运行时源后共 25 个汇编文件。原始 FileInputStream/FileOutputStream 完整 Java 链路、实际 System 应用启动阶段、完整异常与自动回收仍未完成；本次 IO 运行时和子集程序不算完整原版启动成功。

当前编译器的十进制回归 `.boom/values-program-tests/614af37ca9134fa586a80d2aed679552/result.json` 通过 1162 组对照、2324 次原生调用及 36882 条多核记录。旧连接/CDS/字符/布尔四个程序重建保持身份与汇编摘要，并通过 24 次原生调用；资源复核 `.boom/resource-release-check/40a017c400af4680a9e36bb1cdd6237b/result.json` 保持原有身份、汇编和数据包，另通过 38 次原生调用、6147 条多核记录及小堆恢复。启动器无界面检查和 release/dist/25 个汇编源摘要核验通过。

最终原版入口报告 `.boom/startup-attempts/30a4f483a74347dd9ff6d8eb5eb252b1/result.json`：服务器仍要求 System.setErr 之前的实际应用启动阶段，客户端仍为 String.toLowerCase(Locale)。两个入口未编译完成、未启动或创建世界；本轮完成的是标准流启动所需的底层描述符和 IO 能力，目标保持 active。

## program-v25：十进制转换与初始化依赖

新增 Integer.toString(int)、Long.toString(long) 的来源校验绑定，格式化和分配复用汇编服务。接入原始 Integer/Long 类初始化器，并修正数字 String.valueOf 的初始化依赖：编译器核验原始五字节直接委托方法体及精确目标后，保留同一初始化义务。未通过访问、来源或委托证明的成员继续拒绝。

10 个入口通过 1162 组 JVM 对照和 2324 次原生执行，覆盖有符号极值、十进制边界、字符/NUL/代理项、布尔驻留身份、新结果身份及与 String.join 的组合。8 个汇编工作者完成 36882 条记录，含 int/long 的直接与委托转换四条冷状态路径。检查首次调用前 TYPE 为空、随后原始初始化完成，格式化每次两个临时对象可回收，Integer/Long 静态图分别保留 6/3 个 guest 对象。

4096 字节小堆测试预占用已知预算，验证原始 Integer 初始化器的 OOM 方法来源和错误状态；显式回收后，再次调用保持 NoClassDefFoundError 类别，不重新执行失败的初始化器。另保留字符转换 OOM 后恢复和三个编译拒绝检查。完整异常对象及自动收集仍未完成。

最终 dist 转换报告 `.boom/values-program-tests/fc80ebddcc1046628f8a445d06582a05/result.json` 通过上述全部验证。旧连接、CDS、字符和布尔四个程序的重建检查 `.boom/unaffected-release-check/2ac4ef5e1214424daffb1b074045bd08/result.json` 保持输入身份和汇编摘要一致，另通过 24 次原生调用；资源复核 `.boom/resource-release-check/fde880972d08452291bb942977b5d7f2/result.json` 保持原有身份、汇编和资源包，并通过 38 次原生调用、6147 条多核记录及小堆恢复。Rust 104 项库测试、4 项集成测试、格式、clippy 和启动器无界面检查通过，运行时仍为 24 个汇编源。

当前原版入口报告 `.boom/startup-attempts/ea9225fadbc241dcab739b0f0d49946b/result.json` 记录最终编译器摘要：服务器越过 Long.toString，停在 System.setErr 所需的应用启动阶段；客户端仍停在 String.toLowerCase(Locale)。已按锁定 JDK 字节码保存 System 启动阶段的依赖分析，未放松保护或将尚未初始化的标准流视为正常结果。两个入口均未编译完成。分发摘要以 `.boom/latest-status.json` 与 `.boom/distribution-verification.json` 为准；完整原版尚未启动，目标仍为首个实际可启动版本。

## program-v24：无 CDS 归档配置与原始初始化

新增 `native/runtime/cds.asm` 和来源校验绑定。运行时明确没有映射共享归档、生成归档或记录类列表；三个状态查询及非转储状态下的归档种子如实返回零。initializeFromArchive 验证实际 Class 镜像后保留字段状态，原始 CDS 初始化器及目标类正常 Java 初始化路径仍由自研后端执行。未知模式和尚未实现的归档服务拒绝。

最终 dist 报告 `.boom/cds-program-tests/7611685b24af4a409b25737acffd69bd/result.json` 通过 4 个入口、460 组 JVM 对照和 920 次原生执行，参考 JVM 明确使用 -Xshare:off。检查归档查询不触发目标类初始化、已初始化静态值不被覆盖、数组 Class、重复调用及状态/种子。8 个汇编工作者从冷状态完成 6147 条记录，核对原始 CDS 初始化器创建的六项排除标志数组、同线程初始化递归及状态发布。预热后保留 22 个 guest 对象，后续调用不新增分配，显式回收保持完整静态图。

原生 ABI 另检查错误版本、非零配置、保留字段、未知操作和非法 Class 参数的拒绝，以及已有错误来源不被覆盖；未把这些防御性 ABI 检查宣称为 JVM 对未定义内部参数的兼容性。原始 native 成员和私有调用来源的 Rust 检查通过。Rust 共 103 项库测试及 4 项集成测试、格式和 clippy 通过，运行时增加至 24 个汇编源。

最终编译器的字符串转换回归 `.boom/values-program-tests/719ec727de5841abb7049a7e3ac4496c/result.json` 通过 811 组对照、1622 次原生调用及 12294 条多核记录；连接回归 `.boom/join-program-tests/69763f958b4041d3a39b5958acf99a4c/result.json` 通过 1005 组对照、2010 次原生调用及 6147 条多核记录。资源重建保持输入、汇编和资源包摘要，另通过 38 次原生调用、6147 条多核记录及小堆恢复。启动器无界面检查及 24 个汇编源的分发摘要核验通过。

原版入口报告 `.boom/startup-attempts/91226f668b394ac59aa3cc577a664893/result.json`：服务器已越过 CDS，当前由 Long.toString(long) 访问 String.COMPACT_STRINGS 等 JDK 私有表示而被拒绝；客户端仍为 String.toLowerCase(Locale)。诊断新增直接请求来源，便于区分哪个 Java 方法引入了不支持的类执行。两个入口仍未编译完成。最终回归和分发摘要见 `.boom/latest-status.json` 与 `.boom/distribution-verification.json`；这些子集结果不作为游戏启动成功。

## program-v23：字符、整数和布尔字符串转换

新增精确的 String.valueOf(char/int/long/boolean) 绑定。游戏执行路径复用已有汇编字符与整数格式化、分配和字面量池；翻译器记录原始成员和调用来源。布尔值核验原始方法体中的两个字符串常量，保留字面量及 intern 身份；字符和整数结果则保留每次创建的新对象身份。float/double、Object 和 char[] 重载继续明确拒绝。

最终 dist 报告 `.boom/values-program-tests/16062f1af8cf4d50b2efa9ebd2429ba8/result.json` 覆盖 7 个入口、811 组 JVM 对照、1622 次原生执行。测试包含 UTF16/NUL/代理项和截断、有符号整数极值、十进制边界、结果内容及身份，以及与 String.join 的组合。8 个汇编工作者完成 12294 条记录；字符转换每次两个临时对象、布尔字面量预热后四个对象的分配数量、显式回收和 4096 字节预算下的 OOM 后恢复均通过。

Rust 101 项库测试及 4 项集成测试、格式和 clippy 通过。分发启动器无界面检查通过。资源模块用新编译器重建后输入身份、生成汇编和资源包摘要不变，另通过 38 次原生执行、6147 条多核记录及小堆恢复。现有汇编运行时仍为 23 个源文件。

原版入口报告 `.boom/startup-attempts/defd1ded07e641bba0939b0adfc3060f/result.json`：服务器越过字符转换，下一处为 jdk.internal.misc.CDS.initializeFromArchive(Class)；客户端仍为 String.toLowerCase(Locale)。两个入口均未编译完成，完整原版尚未启动。

## program-v22：字符串连接与回调来源

新增 `native/runtime/string_join.asm`，两个 String.join 重载的连接、临时向量、扩容、长度计算与结果创建全部由汇编执行。CharSequence、Iterable 和 Iterator 回调使用来源校验的生成分派入口，进入自研后端编译的 Java 方法及其同步封装。原版 class 没有被改写；这是原始成员绑定到本项目字符串表示的运行时实现，没有把 String 的 JDK 私有布局当作普通对象执行。

同时接通 String 到 CharSequence 的运行时接收者桥接，以真实 bootstrap 类型参与分派，元数据中没有伪造的执行类或方法 ID。修正了旧分派覆盖内层错误位置的问题：分派 ABI2 标记已有方法来源，连接服务保留回调的原始方法和字节码位置；自己的类型和空值错误仍标记调用点。新 ABI 加入缓存身份，原有分派程序需重建。

最终分发报告 `.boom/join-program-tests/e13de73df6044c218d41a19c90d72000/result.json` 通过 5 个入口、1005 组 JVM 对照、2010 次原生执行，以及 8 个汇编工作者的 6147 条记录。覆盖两个重载、UTF16/NUL/代理项、null 参数求值顺序、null 元素、返回 null 或失败的 toString、迭代器失败、异常后的回调计数、超过 8 项的扩容、新结果及 intern 身份。另核对临时分配数量、4096 字节堆预算下的 OOM、显式回收后恢复及回调错误来源。自动回收和原生帧根映射仍待实现。

最终分发验证及原版入口进展见 `.boom/latest-status.json` 与 `.boom/distribution-verification.json`。完整原版尚未启动，目标保持 active。

## program-v21：System 注册与数组复制

新增 `native/runtime/system.asm`。已实现基本数组和引用数组的 System.arraycopy，包括 null/类型/范围检查、零长度、同数组重叠、引用协变，以及窄化复制失败时保留成功前缀。复制没有临时 guest 分配，使用元素宽度读写；浮点载荷位保持原样。当前仍是显式静止回收，不据此声明并发收集或完整内存模型完成。

原始 System `<clinit>` 的 registerNatives 已接通：逐一核验 currentTimeMillis、nanoTime、arraycopy 的原始 native 成员后，汇编验证并原子发布完整三项表，后续实际通过表分派。缺项、错误版本和非法发布拒绝；未注册调用保留 UnsatisfiedLinkError 类别。private 注册入口只允许同源 bootstrap System 调用，不使用空 native 跳过初始化。

同时修正 new Object() 的构造验证。仅对已证明的原始 bootstrap Object 空构造器消除调用；其他新对象和越级父构造调用继续拒绝，正常直接父构造保持原约束。新单元测试覆盖这些边界及 native 访问、调用者和完整表要求。

最终 dist 编译器报告 `.boom/system-program-tests/0e6ee14c80b24231b5e382fc2d2eb118/result.json` 覆盖 3 个入口、1450 组 JVM 差分、2900 次原生执行，以及 8 个汇编工作者共 24594 条记录。错误后的源和目标内容与 JVM 对照，确认部分复制语义；另有 96 组原始位/重叠向量及 64 次并发注册调用。两条多核路径分别直接调用复制服务和执行原始 System 初始化后经注册表调用，逐批检查 Class 初始化状态、分配数量和回收。

System 的属性、标准流和 initPhase1/2/3 尚未完成。编译器明确拒绝依赖这些阶段的方法及外部字段访问，避免把未初始化的 null 交给游戏。独立检查 `.boom/system-phase-guard-tests/9f17cc247e1f452caf8bcedb60deba7e/result.json` 验证 System.out 和 getProperty 都被明确拒绝且不产生执行产物。

Rust 97 项库测试及 4 项集成测试、格式与 clippy 通过。最终编译器的基本类型回归通过 396 组差分、792 次原生调用及 9225 条多核记录；时钟回归通过 4000 条采样、323 个算术向量及 8195 条多核记录。资源复核保留原有输入身份和汇编摘要，另通过 38 次原生调用、6147 条多核记录及小堆恢复。分发包与启动器无界面检查通过，22 个运行时汇编源及 release/dist 摘要一致，见 `.boom/distribution-verification.json`。

原版入口报告 `.boom/startup-attempts/09fe7878e0bc49fea409db41d7c2c02b/result.json`：服务器已越过 registerNatives，下一处为 String.join(CharSequence, Iterable)；客户端仍停在 String.toLowerCase(Locale)。两个入口均未完成编译；完整游戏未启动，目标保持 active。

## program-v20：原始包装类与基本类型镜像

已为锁定 java.base 的 Class.getPrimitiveClass(String) 实现来源校验绑定。调用权限保留 bootstrap java.lang 同一运行时包边界；应用同名类、不同来源及错误访问/native 标志不能取得该服务。Boolean、Byte、Character、Short、Integer、Long、Float、Double、Void 的原始 TYPE 初始化器由自研后端执行，未改写原始 class 或用宿主包装类代替。

查询实现在已有 `native/runtime/mirrors.asm` 中，按完整 UTF16 名称读取九个类型 ID，并复用 Class 字面量及数组组件查询使用的镜像池。void 仅作为 Class 元数据存在，仍拒绝作为字段、形参或数组组件。未知名称和 null 分别保留当前 Context16 的 ClassNotFoundException 与 NullPointerException 类别；完整异常对象和捕获尚未接通。绑定和调用来源加入 schema20 身份，无此服务的旧程序保留原有缓存身份序列化格式。

本次新增 `scripts/Test-PrimitiveProgram.ps1`，覆盖 5 个入口、396 组 JVM 差分、792 次原生执行及 8 工作者 9225 次并发记录。检查九种类型、名称、flags、模块、动态类型、assignability、TYPE 与数组组件身份，以及显式回收后身份保留。原生 ABI 另检查所有名称、大小写/空字符串/数组描述符/NUL/代理项等未知名称、null、非法池版本、错误类型 ID 和非 String 参数。旧镜像负向用例 int.class 已转为正向验证，其余未实现反射继续拒绝。

Rust 94 项库测试及 4 项集成测试、格式和 clippy 通过。基本类型服务、原有镜像及冻结资源的最终分发报告路径见 `.boom/latest-status.json` 与 `.boom/distribution-verification.json`；分发运行时仍为 21 个汇编源。

服务器依赖发现已越过 Class.getPrimitiveClass，继续停在 System.registerNatives()V；客户端仍停在 String.toLowerCase(Locale)。System 的注册、Java 启动阶段、属性和标准流必须真实接通，不能用空 native 返回宣称完成。完整游戏仍未启动，目标保持 active。

## program-v19：冻结资源与真实原版版本数据

新增 `native/runtime/resources.asm`，资源定位、模块包检查、文件读取、SHA256 校验和字节数组分配均由汇编执行。编译阶段从锁定 JDK 镜像和按顺序锁定的 JAR 准备不可变 `resources.pack`，绑定源摘要、模块解析图和原始 class 资源。`Class.getResourceAsStream` 返回由原始 java.base ByteArrayInputStream 构造器创建的独立流，后续 read/available 等仍由自研后端执行原始 Java 方法。

发布候选报告 `.boom/resource-program-tests/b76bff3646f04145b6595662e54ee6eb/result.json`：180 组 JVM 对照、360 次原生执行和 8 个汇编工作者的 6147 条记录通过。覆盖相对包名、数组和基本类型锚点、命名模块封装、JAR 顺序、Multi-Release 21、真实 class 字节、空和缺失资源、独立流及不初始化目标类。锁定 Minecraft 的真实 version.json 校验结果为 Java hash 855869285；资源目录包含 96 个提供器、61968 个条目，数据包 258417273 字节。补充字符资源名保留锁定 JDK JAR URL 解码器实际抛出的 IllegalArgumentException，未把它伪装成缺失资源。

迁移到含中文和空格的路径、内容和头部损坏拒绝、4096 字节堆预算下 OOM 及显式回收后继续执行、临时流和监视器回收、文件句柄计数稳定均通过。模块快照和资源 JAR 缺失时拒绝编译。当前是冻结资源配置，不支持运行时动态加载、通用 URL/文件 IO、完整异常对象或自动 GC。

Rust 92 项库测试及 4 项集成测试、格式和 clippy 通过。同步回归 `.boom/monitor-program-tests/094c322802984a0b8a8abd3995a43ffd/result.json` 通过原有 168 组差分、336 次原生执行和 49170 条多核记录。分发复核 `.boom/resource-release-check/bf50462250dc4c47bd4ac7f14968ff8d/result.json` 用 dist 编译器重建相同输入，身份、汇编和资源包摘要一致，另通过 38 次原生执行、6147 条多核记录及小堆恢复检查。启动器无界面检查通过，分发运行时为 21 个汇编源。

分发主入口报告 `.boom/startup-attempts/dae1206b7a994b828172cd2ae77953b3/result.json`：服务器已越过 Class.getResourceAsStream，下一处为 Class.getPrimitiveClass(String)；客户端仍停在 String.toLowerCase(Locale)。两个入口均未完成编译，完整原版尚未启动，目标保持 active。

内存策略不复制 HotSpot GC，保留可达对象和引用语义是兼容性要求。现有标记清扫仍需修改者静止；精确活动根、安全点、自动触发、线程本地分配和实际游戏停顿测量继续列为未完成项。

## program-v18：同步方法与原始 JDK 输入流

新增 `native/runtime/monitors.asm`，按同一堆中的实际对象身份实现重入监视器、竞争等待与退出。同步实例方法锁定 this，同步静态方法使用与类字面量相同的 Class 镜像。方法结果及 Context16 异常来源在释放锁时保留。虚方法、接口和 special 分派已改为进入实例封装，避免直接执行方法体绕过同步；实例封装没有额外类初始化行为。

`scripts/Test-MonitorProgram.ps1` 发布报告 `.boom/monitor-program-tests/daeeef0424a64c38b46c98349dec3b85/result.json`：14 个入口、168 组原始 JVM 对照、336 次原生执行通过，覆盖静态/实例同步、重入、递归、异常释放、null 接收者、I/J/D 参数与返回、void 返回和抽象声明下的实际方法选择。原始 java.base ByteArrayInputStream 的 read、skip、available、reset 及相关构造和 mark/close 通过自研后端执行；来源摘要与锁定 JDK 一致。该测试使用内存中的字节数组，尚未实现 Class.getResourceAsStream 或实际 JAR 资源定位。

8 个汇编工作者完成 49170 条静态和实例共享计数记录，结果逐条覆盖连续唯一值。原生 ABI 另验证 8192 次竞争更新、10000 次复用、不同对象独立加锁、非法退出、null、旧堆能力标志拒绝及监视器记录 OOM。静态镜像检查用外部持有同一个 Class 对象阻塞另一执行线程，并验证本线程重入。空闲记录清除对象引用后复用；显式回收释放记录并保留正确存活图，有持锁者/等待者时回收和销毁拒绝执行。所有操作仍要求既有堆生命周期和修改者静止边界，自动回收尚未实现。

同时修正了抽象类接收者枚举：抽象类本身不能成为实际对象，具体子类仍可选择继承的抽象父类方法。新增用例检查已被具体实现覆盖的父方法没有被错误引入。修正前，原始输入流调用曾误引入 InputStream 默认实现及其无关 native 依赖；没有通过伪造 native 结果绕过它们。

Rust 89 项库测试和 4 项集成测试、格式与 clippy 通过。当前发布的 lambda 回归 `.boom/lambda-program-tests/d4e87f1317474989a52c5c057b673173/result.json` 通过 544 组差分、1088 次原生调用、73755 条当前多核记录及 24585 条旧工厂分配对照。相同 20 个汇编源的堆回归 `.boom/heap-tests/b1a0eb5127ab432ebb1e83a93b00f1c3/result.json` 验证循环、数组、8 工作者 8000 次分配、归零、预算、合并和复用。无捕获 lambda 仍按原始字节码对照从 24585 次闭包分配降为一次。

分发复核 `.boom/monitor-release-check/87eee42f9ce94648a0cf51e6e5779781/result.json` 重新生成静态同步、实例同步和原始 JDK 输入流三个入口，与上述验证使用的输入身份及汇编一致；重复多核争用共 491700 条记录通过，并复核真实 Class 镜像锁。`dist/BoomLauncher.exe` 及其编译器已重建，无界面自检通过，`.boom/distribution-verification.json` 核对 release/dist、运行时 DLL 和 20 个汇编源摘要。

主入口最终检查 `.boom/startup-attempts/2783803e5a754bc5852f7393a1190aa2/result.json` 仍停在客户端 String.toLowerCase(Locale) 与服务器 Class.getResourceAsStream(String)。同步方法是输入流和运行时的前置支持，完整原版尚未启动，目标保持 active。完整 monitorenter/monitorexit、wait/notify、中断、Java Thread、Context32 catch/finally、资源定位和完整 IO 仍待接通；此次不声明完整 Java 内存模型或整游戏多核性能优化完成。

## program-v17：lambda、方法引用与无捕获复用

已接通标准 LambdaMetafactory 调用点：原始 class 保持不变，编译器生成带创建类来源的内部捕获模板，再由自研验证器与 MASM 后端处理。捕获、构造、接口调用、参数适配和首次发布均以汇编执行，不在游戏运行时调用 JVM metafactory。来源证明包含创建类加载器、源摘要及调用点；同名前缀输入不会获得私有访问权限。一般 nestmate、隐藏类反射和通用方法句柄仍未实现。

发布构建的 `scripts/Test-LambdaProgram.ps1` 报告 `.boom/lambda-program-tests/583c61be115a44e5918d43624804e4dd/result.json`：24 个入口、544 组原始 Java JVM 对照、1088 次原生调用通过。覆盖私有静态/实例、绑定/未绑定、接口/默认方法、构造器、父类调用、接口静态及私有静态方法、I/J/F/D 混合与窄字段捕获、基本类型扩大、泛型 cast、返回值丢弃和 null 接收者。3 类负向检查拒绝 altMetafactory、未核验元数据和生成类名字冲突；失败时不产生可执行输出。

8 个汇编工作者处理 73755 条当前实现记录，验证捕获结果、静态初始化一次、显式回收后的引用存活与临时闭包释放。另保留改动前编译器，对同一原始输入做 24585 次无捕获调用的分配对照：旧工厂分配并回收 24585 个闭包，新工厂仅分配一次，作为静态根跨三批保留。计数由实际汇编堆验证；范围为该调用点，不据此推断完整游戏 RSS、帧率或回收停顿。线程本地分配、安全点和自动回收仍待实现。

Rust 89 项库测试与 4 项集成测试、格式及 clippy 通过。当前编译器重新执行模块层回归 `.boom/layer-program-tests/7664961a9f14429b865f4d27ad092a3b/result.json`，14 个入口、854 组差分、1708 次原生调用和 40975 条多核记录通过。分发复核 `.boom/lambda-release-check/147285eee85545a6a866cae601a4e344/result.json` 重新生成无捕获、绑定引用和接口静态三个入口，与上述 JVM 对照使用的汇编及输入身份一致，并完成 18 次原生调用。`dist/BoomLauncher.exe` 已重建，无界面自检通过，玩家界面仍只提供启动流程。

最终分发主入口检查 `.boom/startup-attempts/fb9b788fe615468999ce709a155baa7b/result.json`：客户端依赖发现推进到 `fhb$a.a(String)` 的 `String.toLowerCase(Locale)`，服务器推进到 `t.a()` 的 `Class.getResourceAsStream(String)`。两个入口均未完成编译，完整原版尚未实际启动，目标保持 active。后续仍需完整字符串与资源/IO 服务、异常、Java 线程/内存模型、安全点和图形音频等执行链；altMetafactory、包装类启动和一般 MethodHandle 也未完成。

## program-v16：启动模块层与原始 JDK Optional

已接入 Module.getLayer、ModuleLayer.boot/empty/findModule 的汇编执行，使用 --jdk-modules 指定并重新验证的冻结启动图。模块池 ABI2 包含全部已解析模块与当前应用未命名模块；层池 ABI1 管理 boot/empty 对象。查找按 UTF-16 内容比较，只接受真实层身份与有效 String；名称来自已安装但未解析模块时返回空结果，不能将整个镜像当作 boot 层。未命名模块没有层，查询不初始化目标类。

查找结果由自研后端继续调用原始 java.util.Optional.ofNullable，所需构造、EMPTY 初始化、isPresent/orElse 都是从锁定 JDK Java 字节码生成的汇编。运行时执行没有 Rust/C#/JVM 回退。层、模块、名称及 EMPTY 保留为根，普通查询产生的临时 Optional 在静止边界回收；仍使用 Context16 错误状态和显式回收，完整异常与安全点尚未完成。

`scripts/Test-LayerProgram.ps1` 报告 `.boom/layer-program-tests/00d05059e42e420288479c0e863099e1/result.json`：14 个入口、854 组 JVM 对照及 1708 次原生执行全部一致。覆盖 70 个已安装名称、63 个解析模块、boot/empty/模块身份、类型映射、动态名称、NUL、未配对代理项、空引用、先查模块后创建类镜像、不初始化目标类，以及断言和 VM 时钟共存。

8 个汇编工作者共执行 40975 条记录：8195 条首次共享初始化、16390 条绕开 Java 初始化锁的直接层查询，以及 16390 条完整名称查找与 getLayer 往返。直接查询仅创建两个层对象；查找批次保留 63 个模块、一个 boot、70 个名称及其字符数组、一个 JDK EMPTY，共 205 个对象，临时 Optional 按实际成功查找次数完整回收。再次运行没有身份重复分配或存活对象增长。原生 ABI 另验证错误描述符、对象类型、null、未知操作、旧模块 ABI 与错误堆绑定。

大 switch 的完整 Debug 注释曾超过 MASM 行长限制，已限制单条注释长度，实际分支指令保持完整。完整名称查找样例的 switch 已通过汇编与 JVM 对照。Rust 82 项库测试、4 项集成测试、格式和 clippy 通过。

公共模块加载路径重构后的旧 ABI1 回归 `.boom/module-program-tests/128c4c152b8c4bf6ad864acb4f729026/result.json` 通过 492 组对照、984 次原生调用和 24585 条多核记录。最终分发与无界面启动器检查通过；`.boom/distribution-verification.json` 核对 release/dist 编译器一致，以及运行时 DLL 和 19 个汇编源摘要一致。没有创建玩家游戏目录，也没有使用桌面自动化。

原版入口报告 `.boom/startup-attempts/0513b5d832db474188360b8843fb20da/result.json`：客户端编译发现越过模块查询，在 gvq.<clinit> 的 LambdaMetafactory 停止；服务器仍停在同一 lambda 引导服务。没有实际执行原版主入口，完整游戏尚未启动，目标保持 active。模块可读性/导出规则执行、其他 JDK 模块类提供器、动态层和完整 System 启动仍缺失。

## 启动模块解析图（编译期阶段记录）

新增 module-info 结构解析、锁定系统模块输入提取、默认根/依赖/服务解析与加载器表读取。Rust 工具仅用于编译输入准备，不承担游戏运行时。prepare-jdk-modules 生成独立快照，plan-boot-modules 重新校验源字节与图后输出只读规划；玩家启动器没有增加开发按钮。原有 java.base 缓存与 v15 汇编模块身份服务保持原执行范围。

发布构建的 `scripts/Test-BootModules.ps1` 报告 `.boom/jdk-module-tests/dc2e3a454e624b5eb13d047bf75845a3/result.json`：70 个描述符、43 个默认根、63 个已解析模块的加载器身份及 3969 对 canRead 关系全部与同一锁定 JVM 一致。完整描述符对照覆盖 requires/exports/opens/uses/provides/packages/版本/主类；ModuleResolution 通过默认根间接核对，ModuleTarget 没有公开 getter，未将它记为 JVM 逐字段对照通过。图记录 94 条使用服务的绑定记录，包含没有提供者的服务，不把它们记为 94 个实际 provider 实例。

重复提取的快照字节相同，迁移到中文/空格目录后可重新校验。八类拒绝验证通过：原始描述符字节、加载器表字节、描述符模型、伪造解析图、加载器模型、路径逃逸、过大描述符和其他输入锁。对模型/图篡改重新计算了完整快照摘要，仍被源字节或重新解析的图校验拒绝。测试没有改动 D:\Dev 的 JDK 文件。

客户端快照 `.boom/jdk-module-tests/dc2e3a454e624b5eb13d047bf75845a3/snapshot/jdk-modules.json` 和服务器快照 `.boom/jdk-modules/d769a9c293a743028ce21c126d19a685/jdk-modules.json` 分别绑定各自输入锁；两者当前使用同一镜像，解析图相同，快照身份不同。当前七个已安装但未默认解析的模块包括 java.se 和 jdk.incubator.vector；jdk.jfr 在实际解析图中，不能为绕过原版分支而删除。

Rust 82 项库测试与 4 项集成测试、格式和 clippy 通过。单元测试覆盖静态依赖不引入目标、传递读取、递归服务绑定、默认排除标志、缺失依赖、环、加载器冲突以及非法 module-info 结构。分发复核 `.boom/module-release-check/c949f8b64d0b4e88905c8660a64144b4/result.json` 重新生成模块/断言/时钟组合入口，其汇编与既有 JVM 全量对照版本逐字节一致、输入身份相同，38 次原生执行通过。启动器无界面检查也通过。

模块层对象、getLayer/findModule 的汇编执行、可读性/导出规则的链接执行、其他 JDK 模块类提供器和动态模块仍未接入。此次图只提供后续模块层所需的真实编译输入；没有执行原版主入口，完整游戏尚未启动，目标保持 active。

最终原版入口复核 `.boom/startup-attempts/67d610e96d024417b8914557332cc6ad/result.json` 仍在客户端 Module.getLayer 和服务器 LambdaMetafactory 停止。分发摘要与 18 个运行时汇编源摘要再次核对通过，记录于 `.boom/distribution-verification.json`。

## program-v15：模块身份与并发创建

已实现 Class.getModule、Module.getName/isNamed 的汇编服务。已核验的 java.base 类与基本类型属于 java.base，classpath 应用按定义加载器共享未命名模块；数组递归沿用最终组件类型的模块。服务检查真正的 bootstrap final Class/Module 及原始成员契约，不执行这些类的私有 JDK 表示。模块对象使用专用 8 字节载荷，注册真实 Module 动态类型，并纳入静态根。身份、成员关系、来源绑定和布局计入 schema15 缓存身份。

`scripts/Test-ModuleProgram.ps1` 的发布构建报告 `.boom/module-program-tests/93ebc44bbaca4f639601e54c9b8c20e9/result.json`：12 个入口、492 组 JVM 对照、984 次原生调用全部一致，覆盖命名/未命名模块、类/接口/基本类型/多维数组、实际对象 getClass、Module 类型转换、空引用及不触发目标类初始化。组合入口同时使用断言镜像 ABI2、两个开启的断言开关与 nanoTime，仍由汇编执行。模块层、描述符、包查询及未核验输入的四类负向检查均拒绝。

8 个汇编工作者共执行 24585 条记录。8195 条首次初始化记录检查初始化器只运行一次，堆中恰有两个模块对象和两个镜像；另一组直接查询绕开共享类初始化锁，执行首次冷查询及回收后查询各 8195 条，堆中恰有两个模块对象及十七个被查询镜像。静止回收保留全部身份，之后继续查询结果一致。原生 ABI 另检查非法池头/成员 ID/标志、错误对象类型、null、未知操作、错误堆绑定和显式根保留/解除；未声称并发回收已实现。

Rust 78 项库测试与 4 项集成测试、格式和 clippy 通过。单元测试另覆盖三个定义加载器的元数据身份、组件递归/非法环、错误来源和改变过的成员契约；真实程序链接器当前仍只允许一个应用定义域与 bootstrap 的组合。不能将该元数据测试记作动态加载或多应用加载器已兼容。

最终 dist 编译器的旧镜像回归 `.boom/mirror-program-tests/9877044ad6504a6e9bccb0fdfb54e0d2/result.json` 通过 816 组差分、1632 次原生调用及 4099 条首次访问。分发构建与启动器无界面检查已通过；`.boom/distribution-verification.json` 核对 release/dist 摘要一致、运行时 DLL 和 18 个汇编源摘要一致。玩家启动预检继续拒绝尚未完成的完整游戏，没有创建游戏目录或使用桌面自动化。

原版入口报告 `.boom/startup-attempts/15a31438bd054b3dba3add812d470c08/result.json`：客户端在 bnl.<clinit> 的 Module.getLayer 停止，服务器仍停在 LambdaMetafactory。该客户端方法通过真实模块层查找 jdk.jfr，不应硬编码查询为空来跳过分支。模块解析/层、可读性、导出和开放包、动态模块及其他 JDK 模块提供器仍待实现；完整原版尚未启动，目标保持 active。

## program-v13 / v14：断言策略与 VM 时钟

已接通 Class.desiredAssertionStatus 的冻结启动配置：应用和系统开关分别保存，默认关闭。查询按实际类型及定义加载器取值；数组和基本类型为 false，不触发目标类初始化。查询由汇编镜像 ABI2 执行，策略参与缓存身份。逐类/逐包覆盖及 ClassLoader 动态设置尚未实现，完整 AssertionError 抛出仍依赖异常链。

分发候选编译器的 `scripts/Test-AssertionProgram.ps1` 报告 `.boom/assertion-program-tests/57dcd6f9c45e4c0baf6e0bff97b5662b/result.json`：四种启动策略、16 个编译入口、160 组 JVM 对照和 320 次原生执行通过。每种策略由 8 个汇编工作者执行 8195 条首次初始化记录，合计 32780 条；初始化计数为一次，镜像根经批次静止回收保留。另验证空引用、实际对象身份、非法策略头/状态及策略变化使缓存失效。

新增来源校验的 VM native 绑定，目前为 System.currentTimeMillis 和 System.nanoTime。只接受锁定 bootstrap java.base 中对应的 public static native 方法；调用、时间换算和平台 API 封装全部由 MASM 执行。清单保存绑定及 class 来源，schema14 的缓存身份包含绑定信息。未绑定 native 继续明确失败，不转回 JVM。两个时钟不分配 guest 对象，但不代表完整 System Java 启动、属性或标准流已经实现。

`scripts/Test-ClockProgram.ps1` 使用实际 dist 编译器的报告 `.boom/clock-program-tests/a63ae6606f2d41fc82027b584be028bd/result.json`：4 个入口、4000 条时间区间/单调性/耗时检查及 8 工作者 8195 条记录通过。11 个 FILETIME 与 312 个计数器向量由独立 BigInteger 公式核对，覆盖 1970 年前向下取整、全 64 位输入及 long 回绕；JVM 仅对照 8 条确定性单调性质，不比较不同时间采样的绝对时间戳。

原 ABI1 镜像回归 `.boom/mirror-program-tests/b6df29bace4141baa6d035aff366e9db/result.json` 通过 13 个入口、816 组 JVM 对照、1632 次原生执行及 4099 条首次访问，验证新策略没有迫使旧程序升级镜像 ABI。回归脚本原来固定要求 program-v5，而当前布局已是 program-v10；已改为严格检查当前紧凑布局后端、ABI1、无策略及无 VM 绑定，继续保留原有语义检查。

Rust 当前 79 项单元/集成检查、格式和 clippy 通过。原版入口报告 `.boom/startup-attempts/3eac97882129477ba362f9021adc999f/result.json` 已越过断言与时钟发现，客户端在 bnl.<clinit> 的 Class.getModule 停止；服务器仍停在 LambdaMetafactory.metafactory。真实 Throwable 构造链报告 `.boom/throwable-frontier/e46e7652d49d4b90b7dfb651536beace/result.json` 停在 Throwable.fillInStackTrace 的未实现 native 绑定。以上是编译发现边界，不是原版方法已经执行或游戏已经启动。

分发构建与无界面启动器检查已更新；`.boom/distribution-verification.json` 核对 release/dist 编译器 SHA-256 一致、运行时 DLL 摘要和 17 个汇编源摘要一致。启动器自检通过，玩家启动在预检中如实拒绝未完成的完整游戏，未创建游戏目录。没有使用桌面自动化。

内存优化继续采用自研汇编实现。现有全局分配锁、32 字节对象头与静止标记清扫是基线，已验证紧凑字段；线程本地分配、安全点/栈映射、自动回收及弱引用处理尚未完成。优化目标为分配成本、争用、扫描量、停顿和峰值内存，不以取消一切自动回收为前提。详细顺序及生命周期证明边界见 DESIGN.md 的“内存优化原则”。完整原版尚未启动，目标保持 active。

## program-v12：volatile 字段与原生多线程排序验证

已接通静态/实例 volatile 的汇编生成，紧凑字段按 1/2/4/8 字节访问，旧字段槽也保留其 ABI。读取为自然对齐的 MOV，写入为对应物理宽度的内存 XCHG；保留源 volatile 标记和实际接收者对齐检查。final+volatile 继续拒绝，完整监视器和 Java Thread 执行仍未实现。

`scripts/Test-VolatileProgram.ps1` 报告 `.boom/volatile-program-tests/6577dced56954cb08244a1b8f839eeb0/result.json`：18 个编译入口、481 组 JVM 对照输入、962 次原生调用全部一致，覆盖窄整数、I/J/F/D、正负零/NaN/无穷/次正规数、继承字段、旧对象 ABI、引用/String/数组字段、相邻 byte 及空接收者错误。

并发验证由 `native/probe/volatile.asm` 创建两个持久原生线程，actor 内部没有托管调用。静态和实例 store-buffering 各 100000 轮，普通数据发布、引用发布、long 撕裂及窄字段各 10000 轮，共 240000 轮、480000 次 actor 调用通过；各轮还有一次控制器重置调用。发布对象的普通字段正确可见，批次静止 GC 保留最后发布对象并回收此前对象。该测试没有在并发执行中调用 GC。

错误对照仅重写本项目生成的汇编，把 volatile XCHG 改为普通 MOV：同一原生驱动的 200000 轮观察到 21024 次禁止的双零结果，而正确版本的 200000 轮静态/实例检查均为零。该数字用于证明测试对排序缺失敏感，不是性能收益。负对照位于隔离 `.boom`，没有加入分发或生产编译缓存。

原有状态回归 `.boom/state-tests/61b9a2067c174a8aaa723fe941d40a09/result.json` 通过 127 组差分、254 次原生调用、25 条持久序列、4099 条首次初始化与 16396 条并发失败记录；过去拒绝的 volatile 静态读取已改为正向用例，普通 Object 缺失路径仍拒绝。JDK 回归 `.boom/bootstrap-program-tests/f92e509587024e60be94eafff80e6374/result.json` 的 499 组、998 次及 8195 条多核冷访问也通过。

Rust 当前 76 项单元/集成检查、格式和 clippy 通过。原版入口 `.boom/startup-attempts/46c8006efa5a4b3da611604d9b3942e4/result.json` 越过 java.io.File 的 volatile 定义，在其 `<clinit>` 的 Class.desiredAssertionStatus 停止；服务端仍停在 LambdaMetafactory。完整 Minecraft 未启动，目标保持 active。

## program-v11：来源校验 JDK Java 方法执行

java.base 可执行提供器已接入锁定闭包和显式开发输入的自动 JDK 依赖发现。新增类保存 bootstrap ClassOrigin，并核对锁定字节哈希；符号/描述符解析和包访问使用定义加载器，bootstrap 不能回查应用子加载器。混合程序使用真实完整字段布局及既有汇编调用/初始化服务，缓存身份加入来源。未活动的输入定义不会触发父类初始化器发现；显式覆盖 java.* 仍被拒绝。

`scripts/Test-BootstrapProgram.ps1` 报告 `.boom/bootstrap-program-tests/194da1340c814a6db0da330d5c706c6f/result.json`：5 个开发入口，499 组 JVM 差分输入、998 次原生调用全部一致。所需 JDK class 来自实际锁定 java.base，未复制或重写 JDK 方法到样例源。OptionalInt 入口共 9 个已生成方法，其中 8 个来自原始 JDK（包括两个构造器和 `<clinit>`），另 1 个为开发调用入口。Objects.isNull/nonNull、OptionalInt/Long/Double 的工厂、空单例、状态判断和 orElse 已执行；double 覆盖正负零、NaN、无穷和次正规位模式。

OptionalInt 的私有 int/boolean 有效载荷为 5 字节，OptionalLong/Double 为 9 字节，字段读写在汇编中执行。8 个汇编工作者的 8195 条首次访问记录验证 JDK EMPTY 只初始化一次；批次静止回收保留 EMPTY 单例，应用静态字段指向的 JDK 对象也能保留。开发宿主移除该应用根后只回收相应对象，JDK EMPTY 继续存活，并可再次正常分配。这里没有自动 GC 或整游戏内存性能结论。

原有继承完整回归 `.boom/inheritance-program-tests/69cd7f058dbc425f93a34934e3f8733f/result.json` 通过 16 个入口、875 组差分、1750 次原生调用及 4099 条 8 工作者首次访问。Rust 当前 75 项单元/集成检查通过，包含跨加载器包访问、bootstrap 子加载器隔离和未活动定义初始化的回归。

类型检查回归 `.boom/type-check-tests/6746ce617ca3459b88cbf33cb17d6231/result.json` 的 16 个入口、1950 组、3900 次原生调用及 4099 条冷访问也通过。最终分发编译器复核 `.boom/bootstrap-release-check/299b6c154e83426287c6253dd6c53add/result.json` 重新生成 OptionalInt 入口，汇编与全量差分版本逐字节一致、输入身份相同，再次通过 8 工作者 8195 条及静态根回收验证；无界面启动器和 16 个运行时源哈希均已核对。

原版入口发现 `.boom/startup-attempts/0469c3ea9b5f47efb007ea15864b4c12/result.json` 已读取 java.io.File，并在未支持的 volatile 字段语义停止；服务端仍停在 LambdaMetafactory。静态开发入口 ThrowableEntry.message 创建真实 Throwable/IllegalStateException 并读取消息，报告 `.boom/throwable-frontier/89e89be976034e669705b06dba5ec100/result.json` 停在 Throwable.<clinit> 所需 Class.desiredAssertionStatus。完整模块访问控制、native 服务、同步/volatile、Throwable 物化与 Context32 代码生成仍未完成；完整 Minecraft 没有启动，目标保持 active。

## 异常前端与汇编传播服务（尚未接入完整代码生成）

新增保序异常表解析、半开区间与常量池检查；验证器加入 athrow 和异常控制流边，保留执行前局部变量、替换处理器栈，并阻止失败构造接收者重新使用。已有程序和任务池仍是 Context16；处理器/athrow 的执行生成继续明确拒绝，未将新解码能力记为已能执行完整异常。

新增 `native/runtime/exceptions.asm` 的独立 Context32 服务，使用实际类型元数据检查已经物化的 Throwable 引用，按顺序选中处理器，区分调用点 PC 与最初抛出 PC，并保留重抛对象身份。`scripts/Test-ExceptionRuntime.ps1` 报告 `.boom/exception-runtime-tests/51bf98c501cd4d26a32684d75fcf41a8/result.json`：8 个并发线程执行 65560 条记录通过，覆盖 catch-all/类型顺序、半开边界、PC0 处理器、来源/深度保护及非法 ABI/范围拒绝。显式静止 GC 保留待处理异常到子对象的图；消费异常根后可完整回收。此处没有自动安全点，也没有 Java Throwable 构造器、隐式异常分配或 athrow-null 的 NPE 创建。

`plan-exceptions` 读取锁定原版/JDK 字节码，完整长度解码后输出类型元数据与保序表。`.boom/exception-plans/993a294c872d40b89205bf7548b5b545` 验证客户端 Main.main 的 6 条记录及 pc1627 重抛，另一方法有 1 条记录及 pc45 重抛；JDK Throwable 中 8 个含抛出/处理器的方法也已解析。它是带来源的规划，不是游戏或标准库方法执行。

Context16 与新服务的共存回归报告 `.boom/exception-legacy-regression/1a4440eeb7e248a59383b406ff95d96b/result.json`：重新生成紧凑继承对象 retained 入口，8 个汇编工作者执行 4099 条首次初始化记录、58 字节对象载荷及静止对象图回收通过。新服务采用不同 API 名称，既有上下文没有扩大或越界写入。

最新原版入口发现报告 `.boom/startup-attempts/75fc63f775ed47a597527f86f90eef98/result.json`：客户端已能识别 athrow，随后在应用闭包缺少 bootstrap java/io/File 可执行提供器处停止；服务端仍停在 LambdaMetafactory.metafactory。异常物化/代码生成仍未接通，不能把新的发现位置当作已成功执行原版。Rust 当前 72 项单元/集成检查、格式和 clippy 通过。完整 Minecraft 没有启动，目标保持 active。

## program-v10 紧凑字段内存优化

对象布局 ABI2 已接入生成及汇编运行时。引用字段保持完整指针前缀，标量按 8/4/2/1 字节对齐排列，生成代码使用对应宽度读写；byte/short 的符号扩展、char 的零扩展和 boolean 规范化都在汇编中执行。继承与调用表继续以声明身份和运行时类型确定字段地址。布局、字段映射和分派表已加入程序身份，避免复用不兼容的编译缓存。

`scripts/Test-PackedProgram.ps1` 报告 `.boom/packed-program-tests/0402c2466f334df093a36732fb597cfc/result.json`：6 个入口、462 组 JVM 对照输入、924 次原生执行全部一致。8 个汇编工作线程执行 65539 条相邻 byte 字段写入，验证两个字段及邻接的 32 个 boolean 均不互相覆盖。未知/错误对象布局 ABI、过短引用前缀、非法载荷大小被拒绝；引用数组可分配使用 ABI2 的元素类型。

比较使用内容哈希校验的 v9 编译器 `.boom/baselines/compiler-v9/boom.exe`，对两个版本提供逐字节相同的 class 输入；旧/新 DLL 均是自研后端生成的汇编程序。8195 个 Grand 对象图在堆中的实际对象块占用为 2097920/1966800 字节，减少 6.25%；8195 个 Dense 对象图为 4195840/1966800 字节，减少 53.125%。这些数字包含对象头及对齐，固定堆 OS 预留仍相同，不能作为整游戏内存或 HotSpot 对比。

4 KiB 同预算下 Grand 完整对象图容量从 12 增至 13，Dense 从 6 增至 13；8 KiB 下分别从 25 增至 26、从 12 增至 26。存活根保留、删除根后的完整回收、空闲块复用，以及构造 OOM 后显式回收并重新分配都通过。

紧凑布局下的继承、特殊调用、引用数组及静态图回归为 16 个入口、875 组、1750 次原生执行，并通过 8 线程 4099 条首次对象图发布检查。Rust 当前 67 项检查通过，格式、clippy、release、无界面启动器及运行时源哈希校验通过。紧凑布局的 1/2/4/8 工作者矩阵又检查了 245940 条记录，报告为 `.boom/numeric-parallel-tests/86fccc62cde749e6a5fc6c8a8f9069f5/result.json`。该阶段没有完成线程本地分配、自动 GC、安全点、Throwable 或 lambda；完整 Minecraft 仍未启动。

## program-v9 应用类继承与引用数组阶段记录

父类字段和构造路径已接入执行。完整对象的引用字段按继承顺序组成前缀，其后排列标量；字段以声明类和序号区分。新 `field_maps.rs` 生成 MASM 地址选择函数，同一个父类字段在 Base/Child/Grand 实际对象中分别使用不同偏移，父子同名字段与私有字段独立保存。堆标签桥接使用实际完整布局，避免按父类尺寸误判子类。

构造器支持 this 委托、直接 super 构造和构造期间虚分派；验证器拒绝新分配对象调用其他类构造器、跳过直接父类、或初始化前返回。invokespecial 按独立选择规则处理类 super 和接口默认 super 调用；普通虚调用仍选择实际子类覆盖。调用点身份加入 opcode，避免虚调用和特殊调用混淆。继承静态成员解析为声明类身份，字段和方法的初始化不会错误落到符号引用中的子类。

新 `native/runtime/covariant_arrays.asm` 在实际数组组件类型上检查一维引用数组读写和长度。支持父类数组视图、子类对象、接口数组、空元素、空数组异常、边界优先于元素类型错误，失败写入保留原槽；元素赋值检查由汇编执行。Object[]、多维及一般元数据数组仍有边界，不能据此宣称完整数组运行时。

最新差分报告 `.boom/inheritance-program-tests/d6fb740952f540f3acc403e7a190ad37/result.json`：16 个入口、875 组 JVM 对照输入、1750 次原生执行全部一致。另由 8 个汇编工作线程同时首次访问继承对象图，4099 条记录通过，实际对象含 3 个继承引用和 80 字节载荷；精确保留图、清除父类私有字段后的单对象回收、清除根后的整图回收均通过。构造失败和父类/默认接口初始化顺序也包含在差分范围。

继承执行的持久池矩阵报告 `.boom/numeric-parallel-tests/a07ea96764474814802543d436a565be/result.json` 覆盖 5 个入口、1/2/4/8 工作者各重复 3 次，245940 条记录及全部异常上下文字段通过，并在批次结束后检查静止 GC。当前 fields 小负载的运行中位数约为单工作者 0.6692 ms、8 工作者 3.6466 ms；这表示当前分配密集负载尚未获得多核加速，不是完成内存优化的证据。Rust 当前 66 项检查通过，类型检查、接口、对象、静态状态与堆回归通过。

本阶段仍是封闭应用类执行，未接通 bootstrap/JDK Java 方法、跨包 protected、nestmate、动态加载和完整 Java 类验证；完整 Throwable/异常处理器及 lambda 待继续实现。完整 Minecraft 尚未启动。

用户补充的内存方向已纳入设计：自研汇编分配器和回收器，不照搬 HotSpot GC。自动回收语义保留；当前全局分配锁、静止标记清扫是验证基线，线程本地分配、经逃逸证明的区域重用及低停顿调度尚未完成。性能验收将分别检查分配吞吐、锁竞争、停顿分布和内存占用，不能以不回收或遗漏存活对象换取测试速度。

## program-v8 接口分派阶段记录

新增 `hierarchy.rs` 负责来源校验的方法/字段解析、最具体默认方法选择和初始化依赖；`dispatch.rs` 生成真实的 MASM 接收者校验与目标调用。可执行范围是直接 Object 子类及其接口；不是完整继承运行时。继承字段的声明身份、隐藏字段和引用前缀已有离线规划，尚未接入实际字段访问和父类构造器。

程序中的 invokeinterface 支持类方法覆盖、子接口覆盖、抽象重声明后的实现、接口私有调用、嵌套接口调用、long/double 槽数、引用参数和返回值、空接收者及不可兼容/抽象接收者错误。类 Methodref 继承接口默认方法也生成分派。实例调用不再错误地初始化声明接口；类初始化回调按默认接口依赖顺序执行，接口自身不主动初始化父接口。方法选择与初始化规则参考 [JVMS 5](https://docs.oracle.com/javase/specs/jvms/se21/html/jvms-5.html#jvms-5.4.6)。

锁定输入的依赖发现增加固定点循环：记录虚调用点，针对已发现接收者选择可执行目标，再发现目标方法的传递依赖。单元用例覆盖接口调用和类引用继承默认方法，确认默认方法内部的静态依赖确实被加入，同时不把 bootstrap Object 复制成应用可执行类。定义加载器混用仍拒绝。LambdaMetafactory、反射、新加载类和 JDK 执行尚未接通，因此这个闭包不是完整应用分析。

检查命令为 `scripts/Test-HierarchyPlan.ps1`、`scripts/Test-InterfaceDispatch.ps1` 和 `scripts/Test-ManagedParallel.ps1 -InterfaceProgram -Persistent -NumericRun <通过的接口测试目录> -Count 4099`。元数据规划与原生执行报告分别保存；前者明确不生成可执行镜像。层次规划的 JVM 初始化迹为 Derived=3124、DefaultI=15、DefaultJ=126，父类布局规划也验证了子类新增引用导致父类标量字段偏移变化。

最新接口原生报告为 `.boom/interface-program-tests/6b04b4eaffb44e8ea279d7b0f23bbfdd/result.json`：9 个入口，411 组 JVM 对照输入，822 次原生执行，全部一致；同时验证跨包公共接口继承非公共接口的公共默认声明，以及接口私有方法的实际分派。Rust 当前 65 项检查通过，格式、clippy 和 release 构建通过。类型检查、对象和静态状态回归也通过。分发目录中的 CLI 与 release 哈希一致，14 个运行时模块的源哈希已核对。

接口并行矩阵报告 `.boom/numeric-parallel-tests/8c74250e7d0c4c9583d5c5f35abbbcb8/result.json` 覆盖 5 个入口、1/2/4/8 个工作者各 3 次，共 245940 条记录，结果和异常上下文全部与顺序汇编执行一致，批次后进行显式静止 GC。另有 4099 条首次初始化与接口分派记录由 8 个汇编工作线程执行。短小、含分配的负载未普遍获得多核加速，当前单堆分配锁仍存在竞争；这些检查不表示完整游戏的多核/GPU/内存优化已完成。

实际原版入口检查 `.boom/startup-attempts/f9a1f0c87ead43448971df9936648659/result.json` 已经越过先前的 invokeinterface 解码拒绝：客户端 Main.main 在字节码 1627 的 athrow 停止；服务器 Main.main 在 LambdaMetafactory.metafactory 停止。这只是编译发现阶段的进展，两侧均未完成整个方法图编译，没有启动游戏。后续仍需父类执行、完整异常/处理器、lambda 与方法句柄、所需标准库、图形音频、安全点和完整应用启动。

## 已实现能力

| 内容 | 当前范围 |
| --- | --- |
| class 解析 | 常量池、类信息、方法描述符、Code 与嵌套属性边界 |
| 输入版本 | 非预览 class 版本 45 到 65，当前测试使用 javac 21 |
| 方法类型 | 0 到 4 个 `int` 参数，返回 `int`，同类非递归静态调用图 |
| 指令 | 整数常量、局部变量、算术与位运算、移位、分支、循环、`iinc`、两种 switch、同类 `invokestatic` 和宽形式 |
| 子集验证 | 指令边界、栈高度、合流、局部变量范围与确定初始化 |
| 汇编生成 | Windows x64 MASM，保留字节码位置注释 |
| ABI | 参数寄存器、32 字节调用 shadow space、固定栈帧、展开元数据与 `eax` 返回 |
| 构建 | `ml64` 生成 COFF，`link` 生成无入口 DLL |
| 执行 | 检查汇编和 DLL 身份，以确定的整数 ABI 调用 |

源码入口为 `src/compiler/classfile.rs`、`src/compiler/i32.rs` 和 `src/compiler/mod.rs`。命令为 `compile-asm` 与 `execute-asm`。

上表记录保留的 `i32-v2`。新增数值后端范围见下一节。其限制不代表新增后端范围。新增后端已接入基本数组和同类对象；跨类/继承/接口、完整异常与同步仍未开放。未支持情况明确拒绝，不转交其他后端兜底。当前验证器也不等同于完整 JVMS class 验证器。

## 新增数值与汇编运行时

`src/compiler/numeric.rs` 新增带类型的 I/J/F/D 解码、验证和汇编生成，`managed.rs` 提供 Context16/argv64 构建及诊断 ABI。支持最多 16 个混合参数、同类调用、全部数值转换、比较和整数窄化，验证 category-2 JVM 槽位和合流。正确处理除零、最小整数除以 -1、NaN、无穷、负零、次正规数和浮点转整数饱和。根入口设置 Java 所需的浮点环境并在返回前恢复调用方状态。

除零上下文保存种类、字节码位置和方法索引，跨调用立即传播。尚未实现 Throwable 对象、catch、栈展开；浮点取余仍拒绝。因此数值与异常工作还不能视为完整 Java 语义。

`native/runtime/pool.asm` 新增持久工作池，线程只创建一次，任务批次复用；调用者参与工作。每条数值任务有独立异常上下文。重复运行与销毁受忙碌状态保护；竞争调用返回 ERROR_BUSY，不覆盖正在执行的数据。销毁只允许所有者在生命周期边界调用，未提供 Java Thread/monitor 语义。

`native/runtime/heap.asm` 新增非移动堆基础。分配、归零、预算、锁、标记工作栈、图遍历、清扫和空闲块合并均为汇编。GC 元数据与工作栈计入总预算，保留原生对象地址。当前需所有修改者静止，调用者显式提供完整根数组；还没有接入 Java 栈映射、安全点、跨类对象/通用数组语义或自动 OOM 重试，不能当作完成的 Java GC。

基本数组字节码随后已接入：`newarray`、引用局部变量、八种基本元素的访问、长度、空值/引用比较、数组参数与返回值均调用汇编运行时。数值与数组指针分别按 JVM 槽宽和机器存储宽度验证，避免将 64 位数组地址截断。模块绑定堆前检查 ABI 版本 1，调用者只在入口返回或并行批次结束后做显式收集；跨类对象、通用数组语义与执行中的自动 GC 仍未完成。

堆增加空闲游标：连续分配使用常数时间路径，空间不足时回绕查找早期空闲块，清扫合并后重建游标。拒绝不同堆 ABI，避免混用旧布局。翻译器还新增单类多方法并行构建，共享 MSVC 环境探测；这些是离线编译工作，不进入玩家界面。

`native/probe/managed_main.asm` 将真实翻译的 `longLoop`、持久线程池、堆及显式 GC 链接为独立 EXE。该 EXE 分配输入、顺序计算基准、派发 65539 条并行任务、逐字段检查结果、执行根追踪与回收，再销毁资源。只依赖 `KERNEL32.dll`，无需 Rust、C#、JVM 或 CRT 宿主。它是引导集成测试，不是 Minecraft 启动。

| 新增检查 | 实际结果 |
| --- | --- |
| 数值差分 | 41 个方法，3784 组输入，7568 次原生执行全部与 JVM 一致 |
| 浮点调用环境 | 最近舍入/渐进下溢，以及调用方截断/FTZ/DAZ 两种状态；结果与恢复均通过 |
| 已锁定服务器方法 | 38 个原版及依赖方法，1824 组输入，3648 次原生执行与 JVM 一致 |
| 数值批量编译 | 27956 个类，1057 个原始类型静态候选，38 个成功翻译和链接 |
| 客户端数值批量编译 | 34575 个类，4375 个原始类型静态候选，43 个成功翻译和链接 |
| 已锁定客户端方法 | 43 个原版及依赖方法，2064 组输入，4128 次原生执行与 JVM 一致 |
| 持久池多核 | 4 种数值/异常负载，1/2/4/8 工作者各重复三次，3145872 条记录全部字段一致 |
| 持久池生命周期 | 汇编屏障下的重复运行/销毁拒绝、20 次创建销毁通过 |
| 堆与显式 GC | 循环图、引用数组、零大小边界、归零、预算、合并、复用、8 线程 8000 次分配通过 |
| 独立引导 EXE | 数值内核、线程池、堆与 GC 组合执行通过，依赖仅 KERNEL32 |
| 基本数组字节码差分 | 16 个 Java 方法，784 组输入，1568 次原生执行与 JVM 一致；含空值、越界及负大小异常 |
| 数组并行与回收 | 5 种已翻译 Java 内核，1/2/4/8 工作者各三次，491700 条记录逐字段一致，批次回收后使用量归零 |
| 完全汇编数组引导 EXE | 翻译后的 `arrayCalls` 顺序/8 工作者各执行 65539 次，验证数组回收与结果一致，仅导入 KERNEL32 |

持久池报告中的长整数循环中位数为 1 工作者 104.53 ms、8 工作者 14.75 ms，测量包括任务发布、唤醒和等待，线程创建在池生命周期开始时完成。轻量任务的最佳预算因工作量而异，不将更多线程直接视作优化。以上均不是游戏帧率或 MSPT 结果。

实际报告：

- `.boom/numeric-tests/d138c3ba789c4af7984548f319bff8e3/result.json`
- `.boom/locked-numeric-tests/5db1d603098148f299c0532569129ddf/result.json`
- `.boom/locked-numeric-tests/897201d775084e6097acc545e1338b98/result.json`
- `.boom/numeric-parallel-tests/b120190b50b8493a9c4291b99fe30ede/result.json`
- `.boom/heap-tests/3e88b4990ea24600b156b516886925cc/result.json`
- `.boom/native-managed-probe/result.json`
- `.boom/array-compiler-tests/02792511ac734495b96b56c00a872e94/result.json`
- `.boom/numeric-parallel-tests/cbb9fa5bf61c41d9a935f066fffe02c5/result.json`
- `.boom/native-array-probe/result.json`

数组批次测量同时记录执行、GC 和二者总中位数。此次整数数组在 1 工作者约 1.82 ms、4 工作者约 0.96 ms、8 工作者约 1.95 ms（含 GC）；分配竞争使更多线程不一定有利。运行时已有线程预算接口，但尚未接入实际游戏任务调度，也没有游戏 FPS/MSPT 数据。

客户端角度插值 `fwh.a(FFF)F` 在 JVM 上对无穷或极大角度不能收敛。因此该方法的差分输入限制为绝对值不超过 32 的有限角度，其他数值方法继续覆盖无穷与 NaN。输入范围记录在报告中，未改变原算法；JVM 驱动增加异步写入和超时清理，以避免原方法不返回时卡在管道写入。

## 同类对象与自适应线程数量

`classfile.rs` 现保留 Fieldref、字段访问标志及描述符。`numeric.rs` 增加同类对象、void、B/C/S/Z 描述符，构造函数未初始化别名跟踪、对象字段、同类实例调用和栈复制插入指令。对象分配和类型检查在 `objects.asm` 执行。静态/volatile 字段、继承、接口、跨类目标、类初始化、数组协变及多维数组仍拒绝，不能据此称为完整 JVM 对象模型。

新增对象验证覆盖 14 个方法、572 组输入、1144 次原生执行，包含委托构造、全部基本字段、引用和数组字段、空对象读取/写入/调用、循环链和越界/负数组大小传播。独立根测试保留两对象循环及基本数组，分别回收未引用图、断开的子图和最终根。构造前读取/返回、错误栈分类也有拒绝检查。

客户端重新扫描 34575 个类、68370 个静态候选（现在包括窄整数、void、数组及对象签名），153 个方法生成并链接成功；其余记录拒绝原因。这里扩大了候选范围，不能将 153/68370 当作完整启动覆盖率。真实输入中的 `com.mojang.brigadier.context.StringRange.at/between` 直接翻译原 class，156 组 JVM 对照、312 次原生调用和根保留/回收通过。这验证原版依赖的两个工厂，不代表整个 Brigadier 或 Minecraft 可运行。

对象多核覆盖 5 个方法、1/2/4/8 工作者各重复三次，共 491700 条记录，返回值、异常来源、保留字段全部一致。独立 `-ObjectKernel` EXE 也完成顺序及 8 线程各 65539 条记录、显式 GC 和清理，只导入 KERNEL32。

`pool.asm` 新增按批次选择唤醒数量的 `boom_pool_run_budget`。`scheduler.asm` 用 QPC 实测真实任务批次，每条记录仅执行一次，按记录数归一化两次样本；选择距最快结果不超过 10% 的最少线程。小批次串行，改变内核或显式重置后重新测量。调度策略和计时均在汇编中，测试 C# 宿主只发布输入及核对输出。

自适应测试执行 295020 条记录并检查全部输出字段，另用汇编计数器验证没有重跑/遗漏，检查空任务、非法缓冲、显式数量、忙碌生命周期和内核变化重置。计算密集 `longLoop` 选择 8 线程，两个分配密集对象样例选择 1 线程。分配锁竞争仍存在；调度选择规避退化，不等于已消除分配争用。训练不包含外部 GC，不证明对异构游戏任务有效。

报告与产物：

- `.boom/object-compiler-tests/8584a4e1ad8b4be79a2ae01ec8a35a41/result.json`
- `.boom/locked-object-tests/559f348b07bd460da7915943d16015c7/result.json`
- `.boom/parallel-compile/client-objects-v1/report.json`
- `.boom/numeric-parallel-tests/b1fa20695eb24c5eae2512c070b45449/result.json`
- `.boom/adaptive-tests/567953ad24d840bf9714cd4fd76586b2/result.json`
- `.boom/native-object-probe/result.json`

完整原版启动和游戏内多核集成尚未完成；仍缺跨类链接、类初始化、安全点/栈映射、完整异常、所需 JDK/JNI 及图形音频。

## 同类引用数组

`references.asm` 增加带具体元素布局描述符的一维引用数组，编译器接入 `anewarray/aaload/aastore`、引用数组长度、参数/返回及字段。null 元素不做类型匹配；非 null 元素须与当前模块具体类的布局身份一致。先检查 null 和边界，之后才做数组写入类型判断，错误不会改写原元素。

差分覆盖 7 个方法、272 组输入、544 次原生执行，包括空数组、负大小、索引边界、默认 null 元素、元素替换、数组字段与对象回指。另验证根数组保留 17 个对象的循环图、独立不可达图、移除元素后的回收、非法类型写入、错误检查顺序、ABI 拒绝及预算 OOM。数组协变、多维数组、跨类元素和引用数组复制仍不支持，GC 仍需批次静止和显式根。

3 种引用数组内核在 1/2/4/8 工作者各运行三次，295020 条记录全部输出字段一致，批次回收使用量归零。完全汇编的 `-ReferenceKernel` EXE 顺序及 8 线程各运行 65539 条任务，检查每批 131078 个对象/引用数组回收；依赖仅 KERNEL32。

最新客户端扫描包含 34575 个类、71559 个静态候选，仍有 153 个方法可生成和链接。候选数扩大并不意味着游戏入口可运行；尚未建立整个程序的可达调用图和启动覆盖率。

- `.boom/reference-array-tests/8694210a8a584bbe8e4df5d1b7ddf9ee/result.json`
- `.boom/numeric-parallel-tests/0898b6ccd9a44e91ab15a523dffba6d2/result.json`
- `.boom/native-reference-probe/result.json`
- `.boom/parallel-compile/client-references-v1/report.json`

```powershell
.\scripts\Test-ReferenceArrays.ps1
.\scripts\Test-ManagedParallel.ps1 -NumericRun .boom/reference-array-tests/<通过编号> -Persistent -ReferenceArrays -Count 8195
.\scripts\Build-ManagedProbe.ps1 -ReferenceKernel -Output .boom/native-reference-probe
```

## 跨类静态调用与输入闭包（program-v1 历史验证）

`program.rs` 实现无状态类集合的静态链接，复用 `numeric.rs` 的类型验证与 MASM 生成。每个目标按类名、方法名和精确描述符解析，程序内方法编号用于调用及异常来源。支持数值、基本数组跨类传递及修改、void 调用和同一方法名的不同重载；对象继承链接、类状态/初始化、接口、递归、同步和完整异常仍不支持。

输入类按名称排序，命令行文件顺序不改变汇编、编号或输入指纹；清单记录各 class 的字节摘要、符号及调用边。构建前验证重复定义、缺失类和基本访问权限。单元测试覆盖不同包、非 public 类、private/package/protected 方法、不正确调用种类、闭包来源哈希和多定义加载器拒绝。显式链接在验证失败时不产生新输出目录。

`compile-locked-program` 自动从已锁定的原版 classpath 按调用关系取类，保留实际 JAR 条目与加载器范围，核对提取前后的摘要。客户端颜色混合入口 `axy$b.a(II)I` 的 6 个可达方法自动提取、汇编、链接，144 组 JVM 对照和 288 次原生执行通过。这个闭包只有一个实际原版类，不将它当作原版跨类整体兼容的证据。另一个真实入口 `axy$b.a(FII)I` 依赖带静态字段及对象常量的 `ayo`，被明确拒绝，原始原因保存在报告中。

| 检查 | 结果 |
| --- | --- |
| 跨类样例差分 | 11 个入口、746 组输入、1492 次原生调用通过 |
| 基本数组与 void | 数组跨类创建、修改、返回、别名及异常通过 |
| 异常编号 | 整数除零在跨类传播后仍指向原始方法和 bytecode 2 |
| 拒绝检查 | 缺失/重复类、递归、类初始化及对象链接拒绝 |
| 跨类多核 | 5 种负载，1/2/4/8 工作者各三次，491700 条记录全部输出字段一致 |
| 独立汇编程序 | 跨类方法、线程池、堆与显式 GC；顺序及 8 工作者各 65539 条任务通过，只导入 KERNEL32 |
| 旧能力回归 | 数值 3784 组、对象 572 组、同类引用数组 272 组继续通过 |

报告：

- `.boom/program-tests/bea67f43c3334b5ca26175cd8cd55ca0/result.json`
- `.boom/locked-program-tests/f26536cd8f1047a6935e06d80e9242cb/result.json`
- `.boom/numeric-parallel-tests/2a2b3bbe58d84bc98c40aef389bfa58c/result.json`
- `.boom/native-program-probe/result.json`

```powershell
.\scripts\Test-ProgramCompiler.ps1
.\scripts\Test-LockedProgram.ps1
.\scripts\Test-ManagedParallel.ps1 -NumericRun .boom/program-tests/<通过编号> -Persistent -LinkedProgram -Count 8195
.\scripts\Build-ManagedProbe.ps1 -ProgramKernel -Output .boom/native-program-probe
```

这节记录 program-v1 的验证范围；基本类状态和有界递归已在后续实现。`play` 保持预检关闭，完整原版客户端、服务器和游戏内多核调度均尚未完成。

## 基本静态字段与类初始化（program-v2）

`classfile.rs` 保留 ConstantValue 索引；程序链接器按字段类型准备数值常量和零值。新 `getstatic/putstatic` 支持数值及一维基本数组静态槽，检查访问权限和 final 写入边界。方法入口与外部字段访问确保初始化，同类访问通过入口/初始化器的不变量省去重复检查。初始化依赖独立于普通调用图，允许合法循环初始化；接口、父类链、静态对象字段与 volatile 仍拒绝。

`native/runtime/classes.asm` 使用 CAS、线程所有权、WaitOnAddress/WakeByAddressAll 和持久失败状态，全部以汇编实现。初始化器设置并恢复 Java 浮点环境。错误仍使用 Context 状态协议，不等同于完成 Throwable/catch。原有 Error 状态直接传播，其他首次失败包装为初始化错误，后续访问不重跑初始化器。描述符保留原始原因和活动等待者计数。

静态数组作为根保留，包含失败初始化留下的数组和重复别名。程序堆采用单次绑定生命周期；回归测试发现拒绝路径返回了旧地址的低位，现已通过明确的拒绝返回分支修复，不再用字符串替换补丁修改绑定代码。另一堆的拒绝状态与原绑定的后续执行均已验证。

Context 的第四个 DWORD 暂作活动帧深度，根入口清零；普通和异常返回均恢复深度。128 帧上限防止初始化依赖绕过静态调用深度检查而耗尽受控本机线程栈。144 类初始化链已验证先报告 StackOverflowError 状态、随后保持失败类状态，返回深度为零；它不是完整 Java 线程栈或 GC 栈映射。

| 检查 | 结果 |
| --- | --- |
| 基本类状态差分 | 8 个入口、126 组输入、252 次原生执行与 JVM 一致 |
| 持久调用序列 | 25 组 JVM 参考，含失败后访问、嵌套初始化错误、OOM 和可变计数 |
| 初始化首次多核访问 | 4099 条记录、8 个汇编工作者；结果与 JVM 基准一致，初始化次数为 1 |
| 并发失败和回收 | 16396 条记录，首次仅一个初始化错误，后续均为失败类状态；静态数组保留 |
| 确定性屏障 | 12 个线程，1 个初始化器、11 个实际等待者；唤醒和同所有者重入通过 |
| 初始化器 FP | 调用者向上舍入，初始化器仍使用最近偶数舍入，调用者 MXCSR 恢复 |
| 常量及边界 | I/J/F/D/Z/B/C/S 的 ConstantValue、final 写入拒绝、错误堆重绑定检查通过 |
| 独立状态 EXE | 顺序及 8 工作者的 3 批，每批 65539 条任务，跨批 GC 保留静态数组，初始化计数始终 1 |

独立状态 EXE 导入 KERNEL32 和 Windows 同步 API 集合，不导入 CLR、JVM、Rust 或 C 运行时。它是运行时验证程序，不能当作 Minecraft 启动。

报告：

- `.boom/state-tests/84425d92d254437c8b58e9f63dc2de32/result.json`
- `.boom/class-runtime-tests/37ee4e91a7e34696845e6525ed8910f6/result.json`
- `.boom/native-state-probe/result.json`
- `.boom/program-tests/0b050ba3a88142ee89e2e97c92d20cf7/result.json`
- `.boom/locked-program-tests/ac186535067a4a9d80c5040f84c3ca05/result.json`

最新跨类差分为 12 个入口、754 组、1508 次原生执行（`.boom/program-tests/8c557376f33d432d90d1030181ad1703/result.json`）；当前拒绝检查为 3 项，递归已单独验证并开放。相同新版程序在 1/2/4/8 工作者下共 491700 条记录逐字段一致（`.boom/numeric-parallel-tests/c52cc0ef008543a99efd688ee6dbe92d/result.json`）。原版颜色闭包仍通过 144 组对照；`axy$b.a(FII)I` 现在明确停在 `ayo.h:Lorg/joml/Vector3f;` 静态对象字段。基本静态初始化已接入，这个原版类还需要完整跨类对象布局、构造与接口关系，不能省去这些初始化来伪装可运行。

```powershell
.\scripts\Test-ClassRuntime.ps1
.\scripts\Test-ClassState.ps1
.\scripts\Build-ManagedProbe.ps1 -StateKernel -Output .boom/native-state-probe
```

这节记录 program-v2 的基本类状态。具名跨类对象随后已在 program-v3 开放；完整 Minecraft 仍不能启动，继承/接口、完整异常、JDK/JNI、GC 安全点与栈映射、图形音频及完整启动链路仍缺失。

## 有界递归与主入口实测

数值后端与程序后端允许同类递归和跨类相互递归，方法体统一受 128 帧活动深度保护。6 个递归入口覆盖求和、斐波那契、long、数组递归、递归除零传播和无终止递归；159 组 JVM 对照、318 次原生执行及 16 次跨类溢出检查通过。旧 `i32-v2` 未开放递归。这一预算不等于 JVM `-Xss` 的实际溢出位置。

- `.boom/recursion-tests/f90ab1d9a9a549a5a5921b7a9d64859c/result.json`

较早的主入口结果保存在 `.boom/startup-attempts/efc098af8b3b46858d535e0f5a03c6c9/result.json`，当时客户端被引用签名拒绝，服务器被 Logger 对象静态字段拒绝。program-v3 已继续推进到 String 常量，最新原因见下节；所有主入口检查仍没有启动游戏或使用 JVM 回退。

## java.base 来源与具名类型元数据

新增 `src/jdk.rs` 从锁定的 JDK `lib/modules` 提取 `java.base`，使用已有 `jimage`，未安装新工具。镜像属于原输入锁；提取工具和镜像前后哈希、逐类 SHA-256、类名和版本进入缓存凭据。缓存读取按类核对摘要并拒绝路径逃逸、链接及重解析点。其他 JDK 模块尚未提供，不将整个 JDK 都错误标成 bootstrap 加载器。

当前镜像解析 7607 个类，凭据为 `.boom/jdk-base/9a775aab93754e648104d1a8cadcc823/jdk-base.json`。`jimage` 仅准备编译输入；JVM 和提取工具不属于游戏运行时。

`src/compiler/types.rs` 按“定义加载器 + 内部类名”保留身份，解析真实父类/接口、具名描述符、基本类型和最多 255 维数组。检查来源、类名、版本、循环继承、final 父类及错误接口边。元数据与旧单类后端的 Object 擦除类型分开，未给后者开放任意跨类引用。原版客户端/服务器主类的字段和签名类型图已解析成功。

类型表生成只读 MASM 描述符。`native/runtime/types.asm` 以汇编判断赋值兼容性，使用祖先闭包和数组组件身份，保留基本数组不变性、引用数组协变以及数组到 bootstrap Object/Cloneable/Serializable 的关系。工作者只读元数据，无执行期宿主计算和分配。

实际主类、String、Cloneable 和额外数组描述符合计 95 个类型：9025 组关系与 JVM `Class.isAssignableFrom` 一致，顺序原生调用通过；1/2/4/8 个汇编工作者各 3 批，共 108300 条记录逐字段一致。参考加载使用 `Class.forName(..., false, ...)`，没有初始化或启动 Minecraft。另覆盖非法元数据 ABI/种类、取表边界、缓存损坏拒绝和缺失平台模块拒绝。

完整层次类型元数据尚未接入通用分派；program-v3 独立使用精确类编号开放了受限具名对象执行。元数据数组协变不等于多维数组字节码已能执行；java.base 输入可读不等于标准库方法已编译。完整原版主入口仍未编译成功。

报告：`.boom/type-runtime-tests/1c2582655dcd47a19e5c321fbc6a241e/result.json`。发布包已重建，`dist/BoomLauncher.exe` 无界面参数测试和停止于能力预检的 `play` 检查通过；没有操作桌面或账户。

## 跨类具名对象执行（program-v3）

`numeric.rs` 新增 LinkedObject/LinkedObjectArray 和带分配位置、类编号的未初始化对象类型。程序链接器按类、名称、描述符及调用种类解析构造和实例方法，保留精确接收者；字段偏移仅计入实例字段，静态槽单独维护。`program.json` schema 3 保存逐类实例布局，提供只读布局地址查询供诊断。限定具体类直接继承 Object，不接受继承/接口分派，旧单类擦除类型不会用于具名程序验证。

生成的汇编使用每类独立布局调用 `objects.asm` 和 `references.asm`。对象分配前确保类初始化；引用数组分配不会初始化元素类。构造完成后更新同源未初始化别名，拒绝错类构造、错类参数/字段/返回和数组元素。final 字段保留定义类写入边界，运行时检查接收者的精确布局及空值。

| 检查 | 结果 |
| --- | --- |
| 具名对象差分 | 17 个编译入口，231 组 JVM 对照、462 次原生执行 |
| 静态对象首次多核发布 | 8 工作者、4099 条记录，所有字段和循环可见 |
| 对象图回收 | 两类对象、引用数组和基本数组共 6 块保留；断开子图回收 2 块，清空根后回收其余 4 块 |
| 构造失败 | 构造函数已发布的部分对象及基本数组仍由静态根保留，异常继续传播 |
| 拒绝和顺序 | 错类接收者、错类构造及引用数组元素拒绝；空接收者/字段和数组越界检查保留顺序 |
| 真实原版依赖 | 未修改 StringRange：156 组跨类调用、144 组工厂，600 次原生执行及工厂对象根/回收通过 |
| 多核记录 | 5 种对象负载，1/2/4/8 工作者，共 491700 条记录逐字段一致 |
| 独立汇编 EXE | 顺序及 8 工作者各 65539 条记录，验证跨类对象分配和回收，仅导入 Windows 系统库 |
| 基础跨类回归 | 13 个入口，755 组对照、1510 次原生执行；旧对象、基本数组和引用数组验证通过 |

报告：

- `.boom/object-program-tests/a67d551989b44ed88b0f9814a46e1880/result.json`
- `.boom/locked-object-program-tests/98a5e6ba8c39453b8c720d08fb132698/result.json`
- `.boom/numeric-parallel-tests/23f1ba7146a442cd86b6544737c37a16/result.json`
- `.boom/native-object-program-probe/result.json`
- `.boom/program-tests/3064089879184e588e4b64c07825a7eb/result.json`
- `.boom/state-tests/325c0a40019f47a7aabb01ce6a2571bb/result.json`
- `.boom/array-compiler-tests/a6b4143a434442d08d508bfb6c75a511/result.json`
- `.boom/heap-tests/70ce170dcf094b6b8e2e0b19926b92ba/result.json`：8 工作者、8000 次分配及零初始化、零大小、预算与复用检查。

原版颜色闭包另通过 144 组对照、288 次执行（`.boom/locked-program-tests/fb9f5f724b264988a6f75d11a756862c/result.json`）；另一个原版入口的拒绝位置已推进至 `ayo.<clinit>` 字节码 51 的 `invokedynamic`，此前的 Vector3f 字段拒绝属于 program-v2 历史范围。

测试完善期间修正了两处宿主检查：int[11] 的载荷应为 44 字节；诊断对象分配服务从完整汇编运行时取符号，而非假设内核 DLL 导出所有服务。失败检查目录保留，以上仅列最终成功报告。

### 对象负载多核与分配锁

固定工作者测试显示这些对象密集负载中 8 线程可能明显慢于单线程，不能把记录一致当作性能提升。`heap.asm` 现将载荷清零移到分配锁之外：锁内仅完成保留、块头、游标和预算记账，当前分配者在返回前独占并清零自己的载荷。所有修改者/分配者必须结束后才能收集，未增加并发 GC 或 TLAB。

自适应汇编调度器新增这 5 种具名对象负载的验证，共 8 种负载、786720 条实际记录；这次测量中计算负载 longLoop 选择 8 工作者，具名对象负载选择较少工作者。每条记录只执行一次，无校准重放，结果和错误上下文均一致。选择随负载与硬件变化，不代表游戏帧率或通用性能承诺。

- `.boom/adaptive-tests/a44bd703835d46edbe9aedd86be67dd1/result.json`

### 当前真实主入口缺口

`.boom/startup-attempts/2ff2ea5a542947039d77ca9fc88f707e/result.json` 记录 program-v3 阶段的历史原版编译检查：客户端常量池 #70、服务器 #86 均要求 `java.lang.String` 字面量及驻留支持。检查只执行编译发现，没有执行游戏。String/Class 常量现在会给出专门的缺失能力原因；当时尚未实现这些对象，也没有交给 JVM 执行。

下一项需接入锁定 bootstrap 输入及 String/Class 表示、字面量与身份语义，然后继续标准库、继承/接口及完整异常。完整启动仍未达到，GPU/游戏级 tick 和渲染优化也未接入。

## 汇编字符串字面量（program-v4）

新增 `native/runtime/strings.asm`，由汇编分配不可变 UTF-16 字符串，维护跨类字面量身份并执行基础 String 操作。Rust 仅负责 modified UTF-8 解码、内容去重、类型验证、表与调用代码生成。NUL、代理对及未配对代理字符均保留；同哈希的 Aa/BB 不会合并。

字符串池 ABI 2 绑定单个堆，字面量缓存加入静态根；冷加载在锁内完成后发布，热加载通过对齐指针读取省去锁。String ConstantValue 在 Java 初始化器体前赋值，字符串异常导致类失败后仍保留已准备的根。失败分配会释放池锁，部分数组在静止 GC 时回收；池拒绝绑定另一个堆。

这里实现的是受限 bootstrap 运行时，尚未编译 OpenJDK String 全部方法。该 ABI2 模式只允许字面量 String 实例，intern 返回已驻留接收者；动态构造、拼接、字符集/大小写转换和完整反射在此模式仍拒绝。开放动态字符串前必须扩大驻留实现与对象布局合约。

| 检查 | 结果 |
| --- | --- |
| 字符串差分 | 19 个入口，574 组 JVM 对照、1146 次原生执行 |
| 内容和异常 | UTF-16 长度/索引/比较/哈希，NUL、代理字符、空值和边界顺序一致 |
| 身份 | 跨类字面量去重，toString/intern 身份及哈希冲突内容区别通过 |
| 静态状态 | ConstantValue、引用数组及别名通过；失败初始化首次 EIIE、后续 NCDF，原始 StringIndexOutOfBoundsException 状态保留 |
| 首次多核加载 | 4099 条记录、8 工作者，单字面量仅分配字符串和字符数组各一块 |
| GC 与边界 | 完整根图保留，部分分配回收，池锁释放、错误 ABI/操作/索引及跨堆拒绝通过 |
| 多核记录 | 5 种字符串负载、1/2/4/8 工作者，共 491700 条记录逐字段一致 |
| 独立汇编 EXE | 顺序后以 8 工作者运行 3 批，每批 65539 条记录，跨批 GC 保留字面量，仅导入 Windows 系统库 |

报告：

- `.boom/string-program-tests/25409fe567504faba52a4cbfbf428a84/result.json`
- `.boom/numeric-parallel-tests/2e24992db335453a804ff84915f25b01/result.json`
- `.boom/native-string-probe/result.json`

多核测试宿主现会合并模块静态/字面量根，并独立计算可达图，再调用汇编 GC；不再用空根回收包含驻留对象的模块。对象和原类状态回归、静态数组独立 EXE 也已重验。

主入口已越过先前的 String 常量拒绝，program-v4 阶段检查位于 `.boom/startup-attempts/d3011a0611e94a6da86bb7ab7e5202a1/result.json`：客户端常量池 #102 为 java/io/File，服务器 #141 为 java/lang/Integer，均需要 Class 镜像。该检查没有执行游戏或创建世界。该阶段后续已实现下面的来源校验类镜像，目标保持 active。

```powershell
.\scripts\Test-StringProgram.ps1
.\scripts\Test-ManagedParallel.ps1 -NumericRun .boom/string-program-tests/<通过编号> -StringProgram -Persistent -Count 8195
.\scripts\Build-ManagedProbe.ps1 -StringKernel -Output .boom/native-string-probe
```

## 来源校验类镜像（program-v5）

新增 compiler/mirrors.rs、native/runtime/mirrors.asm，将类型层次与执行期类状态分开。compile-program 可使用 --metadata-lock 和 --jdk-base；compile-locked-program 可指定 --jdk-base。显式开发类保留 explicit-application 定义加载器，锁定原版类保留 vanilla-application；java.base 仍按 bootstrap 父优先解析。所有使用的类保存源摘要，禁止显式覆盖 bootstrap 身份。

Class 常量解析类/数组身份和可访问性，不请求目标 <clinit>。Class、String 及目标层次取自校验过的 JDK/应用字节，不把接口或复杂 JDK 类当作可执行 Object 直接子类。Class 镜像具有自有不可变布局，尚不能交给任意 OpenJDK 私有字段访问或完整反射代码。

镜像池 ABI 1，64 字节；每类型一强根，以堆绑定、冷路径锁和 x86-64 对齐指针发布保证唯一创建。元数据行记录类型描述符、名称字符串、父类和组件。名称使用字面量池，GC 根合并静态字段、字符串及镜像。普通 int.class 产生包装类 TYPE 字段读取，仍拒绝，避免擅自省去包装类初始化；基本类型镜像通过数组组件查询验证。

13 个入口、816 组 JVM 对照、1632 次原生执行全部通过。覆盖名称、类/接口/基本类型/数组标志、父类、组件、赋值关系、Class[]、null、错误顺序、静态根、OOM 后锁释放与静止 GC 恢复、ABI/类型号拒绝和堆绑定。ClassFailure 的 <clinit> 必然失败，Base/Child 含尚不支持的初始化调用；只取这些类的镜像仍正常。8 工作者冷创建 4099 条记录只分配一个镜像、名称 String 和 char[]。另有 491700 条 1/2/4/8 工作者记录逐字段通过。

- `.boom/mirror-program-tests/b60ba825614b4655bb46679cd2c06072/result.json`
- `.boom/numeric-parallel-tests/9bac9ee8e2f4483ba77b26ef808b5242/result.json`
- `.boom/native-mirror-probe/result.json`

独立汇编 EXE 顺序处理 65539 条记录，再以 8 工作者运行三批相同规模任务；跨批 GC 保留镜像及名称，移除输入输出缓冲后仅剩三个对象。EXE 只导入 Windows 系统库。

program-v5 阶段原版主入口编译检查为 `.boom/startup-attempts/63f139fa471d472391af2b2532a927c5/result.json`：客户端字节码 235 遇到 invokedynamic，服务器字节码 228 遇到 checkcast。检查没有执行游戏、创建世界或启用 JVM 回退，目标仍 active。

## invokedynamic 前端接入（program-v5 阶段记录）

classfile.rs 现在保留 MethodHandle、MethodType、InterfaceMethodref、Dynamic、InvokeDynamic 与 BootstrapMethods，检查引导方法种类、索引、静态参数种类、重复属性与截断。concat.rs 识别精确 StringConcatFactory 引导方法和签名，保留参数类型及 UTF-16 配方，分别处理动态参数标记和静态常量标记。静态 String 中的控制码不会再次解释成配方。

当前规划范围为 I/J/Z/C/String 参数及 String 静态常量。F/D 格式转换、任意 Object.toString、其他常量转换和其他动态引导方法仍拒绝。该阶段编译器在验证配方后明确停止，尚未发出或执行动态拼接代码；动态分配与通用 String.intern 的汇编实现必须一起完成，才能开放该字节码。现有仅字面量模式的 intern 不能直接用于动态字符串。

program-v5 后期 `.boom/startup-attempts/ca136bb8adf145119e9ea87a25a6fdeb/result.json` 确认原版客户端字节码 235 的调用为 `(J)Ljava/lang/String;`，配方包含一个动态参数和两个片段，前端已正确解析。服务器仍停在字节码 228 的 Path 类型 checkcast。未执行完整游戏。

## 动态字符串与哈希驻留（program-v6）

numeric.rs 将受支持的 invokedynamic 解码成带签名的 Concat 操作，program.rs 保存去重的调用点配方与来源，concat.rs 输出不可变 MASM 元数据。native/runtime/concat.asm 完成两次遍历、I/J 十进制转换、boolean/char/String/null 转换及 UTF-16 复制；string_dynamic.asm 分配自有 String/char[]，实现通用内容驻留。F/D、Object.toString、非 String 静态常量及其他 bootstrap 仍明确拒绝。一般 Java String 构造器尚未提供。

字符串池 ABI3 扩展至 80 字节：0..55 保持 ABI2 前缀，intern 锁位于 56，动态项数 60，表根槽地址 64，容量 72，保留位 76。根槽位于模块静态根向量。哈希表是引用前缀块，初始容量 64，达到 75% 后翻倍并重排，当前上限 1048576 槽；旧表在静止 GC 时回收。表保存强引用，没有弱驻留和类卸载。分配及 GC 仍受原有堆预算限制，Java 执行中的自动重试与安全点尚未实现。

intern 在加锁前计算并缓存 Java UTF-16 hash；表内用开放寻址，以实际字符内容区分 hash 碰撞。字面量匹配先于动态表，未加载字面量的根可直接采用接收者，无需额外分配。锁序为 intern 锁到字面量锁，普通分配只在首次绑定堆时短暂使用字面量锁；字符串负载填完才返回 Java 或发布为根。扩容或部分字符串分配失败不会发布无效根，释放锁后可在静止 GC 后恢复。

16 个入口通过 1491 组 JVM 对照、2982 次原生执行，逐字符覆盖 int/long 边界及 LONG_MIN，另覆盖嵌套拼接、null、NUL/代理单元、配方控制常量、独立对象身份、驻留先后顺序、hash 碰撞、String[]、静态状态及来源校验的 Class 镜像与拼接混合调用。原生 ABI 验证 200 项扩容与重排后查找、hash 零碰撞、堆绑定、负长度、部分分配 OOM、驻留扩容 OOM、根保留及 GC 后恢复。8 工作者首次驻留 4099 条记录，只保留一个表及一份 String/char[]。

- `.boom/concat-program-tests/32024c9620dc4fdeabc80e54415d67c8/result.json`
- `.boom/numeric-parallel-tests/f1a86ded47c949d5be7f5a3b0419ef5f/result.json`
- `.boom/native-concat-probe/result.json`

1/2/4/8 工作者另完成 491700 条逐字段核对。该固定驻留负载中，线性表改为哈希表后，单线程中位耗时由约 6.82 ms 降至 1.25 ms，8 工作者由约 59.48 ms 降至 6.16 ms（历史线性报告 b604a85d315b4db0b868c33e5734d219）。这是本机微负载测量；8 工作者仍慢于单线程，堆分配与驻留锁竞争尚在，不能据此声称游戏帧率或完整游戏多核优化已达标。

独立汇编 EXE 顺序处理 65539 条记录，再以 8 工作者运行三批，逐字段对比并每批回收 131078 个临时 String/char[]；最后只回收输入输出及参考缓冲，活对象归零。EXE 仅导入 Windows 系统库。

program-v6 阶段原版主入口编译检查 `.boom/startup-attempts/236729a19dff414e8b28a74d05f895e9/result.json`：客户端已越过 bytecode 235 的拼接，停在 bytecode 529 的 java/io/File checkcast；服务器停在 bytecode 228 的 java/nio/file/Path checkcast。没有执行游戏或创建世界，目标保持 active。

## 运行时类型映射（program-v7）

新增 compiler/runtime_types.rs 和 native/runtime/runtime_types.asm，把堆头标签映射到来源校验的 TypeDesc。类型图保留 bootstrap/vanilla-application/explicit-application 定义加载器身份，运行时按描述符身份判断祖先、接口和数组关系。对象映射行检查 payload 大小和引用前缀，基本数组检查元素对齐与长度，引用数组检查槽数与 payload；未知标签报告 VerifyError 状态。原生 API 仍要求调用方提供存活的类型化堆指针与可信元数据，不是任意地址沙箱。

checkcast 的 null 成功，instanceof 的 null 为 false，getClass 的 null 报 NPE；非空错误转换为 Context kind 12（ClassCastException）。getClass 将实际类型号交给同一模块镜像池，保持对象不同、Class 身份相同。编译器还支持接口引用上的 final Object.getClass 调用，验证 InterfaceMethodref、count/reserved 字节以及真实类/接口种类；一般 invokeinterface 仍拒绝。

描述符中的一般 Object/接口引用不再按无身份对象处理。预验证在元数据布局冻结之前完成；局部变量和栈的分支合流可保存最多 64 个已识别类型候选，赋值要求所有候选满足目标类型。合流集合本身不是游戏堆对象。转换指令保留目标类型和 64 位指针宽度，拒绝整数及未初始化引用。未初始化具名对象跨回边的遗漏检查也已补齐。

带 JDK 元数据的锁定发现流程不再因普通描述符引用就请求目标类初始化或可执行闭包，实际 new/方法/字段使用仍由执行链接器处理。metadata-only 的目标包含不可执行或必然失败的 clinit，单纯转换 null 不会编译或运行它。普通可执行对象仍限于当前直接 Object 子类；这不代表一般继承、接口实现对象分派、JNI/JDK 方法执行已完成。

16 个入口、1950 组 JVM 对照、3900 次原生执行通过，覆盖所有基本数组身份、对象/String/Class、接口与数组关系、错误转换与 null 顺序、协变转换后再次收窄、getClass 身份、接口引用上的 getClass、引用合流和动态字符串组合。通用 Object[] 读写与多维数组分配尚未开放。原生 ABI 另核对未知标签、形状相同但身份不同的描述符、ABI/类型号/布局错误及数组对齐。8 工作者冷启动 4099 条 getClass 记录，只创建一份字面量 String/char[] 和一个 Class 镜像，GC 后身份保持。

- `.boom/type-check-tests/c0b0c84814b4411394d70cc2237e7b7d/result.json`
- `.boom/numeric-parallel-tests/70ed61942c6d4d11a7cae41ce36068ba/result.json`
- `.boom/native-typechecks-probe/result.json`

5 个负载在 1/2/4/8 工作者下完成 491700 条逐字段核对；分配密集负载仍受共享堆锁影响，不能据此声称完整游戏多核优化达标。独立汇编 EXE 顺序 65539 条、8 工作者三批同规模任务通过，保留 Class/字面量根，仅依赖 Windows 系统库。

原版最新发现检查 `.boom/startup-attempts/0949316017644d028869010d703e8f0e/result.json`：客户端和服务器都越过先前 File/Path checkcast，停在接口方法 `bnl.a(Lbnj;)Z` 的一般层次方法选择。没有运行完整游戏、创建世界或使用 JVM 回退。目标仍 active。

## 验证结果

| 检查 | 结果 |
| --- | --- |
| Rust 单元与集成测试 | 61 项通过，包含 modified UTF-8、bootstrap 身份拒绝、精确对象/构造身份、数组元素边界、加载器身份、继承和描述符边界、null 合流、64 位数组地址、宽槽、上下文 ABI、有界并发、启动预检和 PE 架构边界检查 |
| 格式与 Clippy | 通过，Clippy 使用 `-D warnings` |
| 发布构建 | 通过 |
| 自有 Java 样例 | 16 个方法，1057 组 JVM 与汇编结果一致 |
| 未支持功能 | 7 类方法被拒绝，覆盖除法、跨类调用、递归、同步、分配、异常处理和类状态 |
| 原版 Minecraft 方法 | 6 个未修改方法，72 组 JVM 与汇编结果一致 |
| 快速示例 | `mix(7,-3)` 的原生结果为 `-39` |
| 原版集合批量编译 | 27,956 个类；438 个整数静态候选；23 个方法生成并链接成功，其他记录拒绝原因 |
| 汇编多核调度 | 65,539 条输入，在 1、2、4、8 工作者下逐项一致；20 次重复调用通过 |
| 无宿主汇编 EXE | 入口、调度器和内核均为汇编，直接执行通过，仅导入 `KERNEL32.dll` |
| 启动器 | C# 独立 EXE 已构建；仅“启动游戏”入口，无编译和开发测试按钮；完整游戏启动仍未实现 |

1057 组样例覆盖最小负数、最大正数、溢出、负移位计数、符号比较、分支合流、循环、稠密/稀疏 switch、嵌套调用、宽 `iinc` 和四参数调用约定。测试输入为实际 javac 输出，原生代码确实经过汇编器和链接器。

原版验证使用固定 1.21.1 服务器输入中的 `net.minecraft.util.FastColor$ARGB32`，混淆名为 `axy$b`。编译的六个方法为 alpha、red、green、blue、opaque 和四参数 color；对照通过反射调用同一个未修改 JAR 中的原方法。只验证这些方法，未编译其容器类中的其他方法。

这些结果不证明完整 Java 或 Minecraft 已兼容。独立计算内核的一次本机测量为 1 工作者 143.29 ms、2 工作者 86.90 ms、4 工作者 41.08 ms、8 工作者 18.71 ms，包含线程创建和等待；这是合成计算负载的单次测量，不是游戏 FPS、MSPT 或通用性能承诺。

## 新增源码与产物

- `src/parallel.rs`：离线有界线程池，动态分配任务，结果保持输入顺序。
- `src/compiler/batch.rs`：按 JAR 分组复用索引，分块并行翻译和汇编，报告完整失败原因。
- `native/runtime/parallel.asm`：游戏侧汇编多核运行时；仅适用于独立纯函数，尚未接入区块、tick 和渲染。
- `native/probe/main.asm`：完全原生的独立汇编测试入口。
- `launcher/Launcher.cs`：玩家界面，只调用 `play`；准备/翻译/编译等开发按钮已移除。
- `src/startup.rs`：统一启动计划和能力预检；当前完整运行时尚缺失，因此在下载、编译和游戏执行之前停止，尚未实现完整自动启动链路。
- `dist/BoomLauncher.exe`：可双击运行的启动器；由已有 Windows .NET Framework C# 编译器构建，没有安装新工具。

成功报告：`.boom/compiler-tests/9e6939e2be954217b0636efe5f8451f6/result.json`、`.boom/runtime-tests/055de73241dd4fbaabfbbd99661bf518/result.json`、`.boom/parallel-compile/server-v2-chunked/report.json`。新启动器使用 `--self-test` 做无界面参数验证，报告在 `.boom/launcher-selftest/result.json`。

用户要求不再使用 Computer Use；此后的检查只使用源码、构建、无界面测试和日志。修改后的简化界面未再做桌面自动操作。

## 复现

```powershell
cargo build --release --locked
.\scripts\Test-AsmCompiler.ps1
.\scripts\Test-MinecraftAsm.ps1
.\scripts\Test-AssemblyRuntime.ps1
.\scripts\Test-ManagedCompiler.ps1
.\scripts\Test-ManagedParallel.ps1 -NumericRun .boom/numeric-tests/<通过的运行编号> -Persistent
.\scripts\Test-AssemblyHeap.ps1
.\scripts\Test-AssemblyArrays.ps1
.\scripts\Test-ArrayCompiler.ps1
.\scripts\Test-ManagedParallel.ps1 -NumericRun .boom/array-compiler-tests/<通过的运行编号> -Persistent -ArrayKernels -Count 8195
.\scripts\Build-ManagedProbe.ps1
.\scripts\Build-ManagedProbe.ps1 -ArrayKernel -Output .boom/native-array-probe
.\scripts\Build-Launcher.ps1
.\scripts\Test-Launcher.ps1
```

第二个测试需要已准备好的 `.boom/locks/server.json`，会先校验原版输入。测试生成的原版 class、汇编和二进制仅保存在 `.boom` 中。

快速查看汇编按 README 示例编译，产物位于：

| 产物 | 路径 |
| --- | --- |
| 汇编源码 | `.boom/demo/mix/method.asm` |
| 对象文件 | `.boom/demo/mix/method.obj` |
| 原生 DLL | `.boom/demo/mix/method.dll` |
| 编译身份 | `.boom/demo/mix/compilation.json` |
| 自有样例报告 | `.boom/compiler-tests/<运行编号>/result.json` |
| 原版方法报告 | `.boom/minecraft-asm-proof/<运行编号>/result.json` |

报告按运行单独保存，保留失败和成功记录。测试宿主用于本项目生成的代码，不提供恶意代码隔离保证。

## 可复用的原版输入工作

此前已完成官方输入校验、服务器内嵌依赖展开、内容锁定和原版类来源检查。真实服务器输入为 33 个文件、31 个 classpath 条目、27,956 个类；离线重复准备产生逐字节相同的锁定文件。

这些能力继续服务自研编译器。模组加载器与字节码变换接口见设计文档，当前未实现模组兼容。

客户端官方输入现已完成无需账号的准备与锁定：71 个 classpath 条目、3972 个文件（含 3890 个唯一资源对象），输入指纹为 `b3f1a34097ddbff273a5e504066309fb8e2afe17a65d74a159a47350f4913fef`。资源使用 8 个受限工作者并行校验和下载；准备过程中不读取登录会话。

1.21.1 的元数据为三种 Windows 架构的 LWJGL 原生库使用相同 OS 规则。提取阶段现读取每个 DLL 的 PE Machine 字段，只把 x64 DLL 放入 x64 natives 目录，避免不同架构同名 DLL 冲突；原始官方依赖仍保留在 classpath。这遵循微软的 [PE/COFF 格式](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)，边界和架构值已增加单元测试。未启动客户端，也没有将文件准备记作游戏启动成功。

## 独立的 GraalVM 对照实验

早期 `build-native` 路线保留为对照，不计入上述自研后端成果。

| 实验 | 结果 |
| --- | --- |
| Log4j 服务发现适配 | 目标类哈希校验后，以 Native Image 替换运行时隐藏类生成路径 |
| 服务发现对照 | 两套 JVM 各 5 种输入场景一致 |
| 原生帮助与配置初始化 | 已通过独立日志检查，原 Log4j 错误已解决 |
| JVM 世界基准 | 已创建世界，写入方块与计分板，保存并正常退出 |
| 原生世界运行 | 已加载 1290 配方、1399 进度并进入世界准备，随后因 Windows 后端 JFR 能力缺失停止 |

GraalVM 21 官方文档明确 Windows 分发不包含 JFR 事件录制。本机也实际输出了 JFR 监控选项不受支持并将被忽略的警告，因此没有将其计作原版功能通过。[GraalVM 21 JFR 文档](https://www.graalvm.org/jdk21/reference-manual/native-image/debugging-and-diagnostics/JFR/)

当前主路线已改为自研后端，没有通过关闭原版功能来伪装完整游戏可用。未完成的 GraalVM 25 下载已停止。

隔离世界测试已获得用户授权，仅在本项目的测试目录接受 Minecraft EULA；该授权不用于现有游戏实例或其他目录。JVM 世界测试使用项目短临时路径，以解决本机默认临时路径造成的 NIO 本地连接错误。

## 下一步

基本数组、同类对象/字段、具名跨类对象、静态状态及有界递归已接入。当前精确对象布局贯穿签名、构造、字段及实例调用；完整层次元数据尚需与这些执行身份统一。基础 String 字面量和 Class 镜像已接入锁定 bootstrap 元数据；基本 invokedynamic 字符串拼接已实现，运行时 checkcast/instanceof/getClass 及引用合流已接入；已接通封闭应用类继承、父类构造、特殊调用和一维引用数组协变；下一步接入所需 bootstrap/JDK 执行、完整异常与 lambda，并减少分配热路径的共享锁竞争。Java 栈映射与安全点、完整异常、所需标准库及平台接口、完整应用链接器、客户端图形/音频和完整自动启动流程仍待实现。每次新增能力都必须有 JVM 差分和实际汇编执行证据。

第一阶段的完整原版目标保持不变。客户端、集成服务器、完整世界规则、认证与联机、存档往返和耐久矩阵仍待完成；多核、GPU 和内存专门优化在正确性基线后推进。模组兼容留在第二阶段。

新工具继续统一存于 `D:\Dev`，现有自研链路使用 `D:\Dev\Java\jdk-21` 与 `D:\Dev\VS2022`，不需要 GraalVM 参与代码生成。
