# 原生服务端启动记录

## 方块初始化推进到 ByIdMap.continuous（v1247）

在三个隔离目录中用 `nogui` 启动同一份原生程序。三次均无需账号，未使用 JVM，均进入原版服务端 `main` 并越过 `StringRepresentableCodec` 创建 `IntFunction` 的位置。`Direction.Axis` 不再出现在类初始化失败记录中。

三次均以代码 86 退出。初始化 `Direction` 时，程序在 `ByIdMap.continuous` 字节码偏移 71 的 `invokedynamic` 指令处停止。原版字节码和已链接的调用地址均已核对。偏移 82 还有一个同类调用，来自静态分析，本次运行没有到达。

翻译器已为这两个回调生成类和汇编，并翻译了两个原版回调实现和一个依赖方法。三个方法共 25 字节、19 条字节码指令，14 个外部符号均可解析。两次汇编结果一致，尚未将这一批链接进实跑程序。

本次程序选入 95,882 个 Java 方法，其中原版服务端 10,338 个、依赖库 15,422 个、JDK 70,122 个。原版服务端有字节码的方法共 55,392 个，选入比例约 18.7%。这个比例只描述编译范围。三次就绪类分别为 3,134、3,134 和 3,132 个，每次跟踪到的 1,401 次原生内存分配均已释放。服务端尚未就绪，未创建世界，客户端未启动。

## 方块初始化进入下一处回调创建（v1246）

在三个隔离目录中，以 `nogui` 启动同一份 Windows x64 原生程序。三次均进入原版服务端 `main`，越过 `StringRepresentable.EnumCodec` 的回调创建，进入 `StringRepresentable.StringRepresentableCodec` 构造函数。测试无需账号，未使用 JVM。

三次均在字节码偏移 16 的 `invokedynamic` 指令停止，退出码为 86。正在初始化的类仍为 `Direction.Axis`。新停点创建 `IntFunction.apply(int)` 的回调，捕获一个 `StringRepresentable[]` 数组。已对照原版字节码和程序内的调用地址核对这一位置。

自动翻译器已为该回调的原版实现生成汇编。方法含 18 字节、12 条指令，检查下标范围后返回数组元素或 `null`。两份汇编结果一致，所需的 10 个外部符号均可解析。该实现尚未链接到本次运行的程序。

本次程序选入 95,881 个 Java 方法，其中原版服务端 10,337 个、依赖库 15,422 个、JDK 70,122 个。三次就绪类分别为 3,121、3,120 和 3,121 个，每次跟踪的 1,401 次原生内存分配均已释放。服务端尚未就绪，未创建世界，客户端未启动。

## 服务端进入方块初始化（v1245）

同一份 Windows x64 原生程序在三个隔离目录用 `nogui` 启动，均进入原版服务端 `main`，越过 `MappedRegistry.keySet()`，到达 `BlockBehaviour` 的静态初始化。三次均以代码 86 退出，未创建世界。测试无需账号，未使用 JVM。

三次都记录了相同的 6 条类初始化失败记录。最内层正在初始化 `Direction.Axis`，停在 `StringRepresentable.EnumCodec` 构造函数偏移 3 的 `invokedynamic` 指令。已从原始类和程序中的实际调用地址核对该工厂入口。它负责创建 `ToIntFunction`，当前程序在创建回调时停止。

已为原始静态实现和回调生成汇编并完成双份汇编结果比对。生成的 `applyAsInt()` 在偏移 2 检查 `Enum` 类型，偏移 5 调用静态实现，偏移 8 返回整数。该实现调用已有的 `Enum.ordinal()`。新类和方法的运行时表已生成，仍需将它们与回调、异常引用存储一起链接并再次启动验证。

本次启动的程序选入 95,880 个 Java 方法，其中原版服务端 10,336 个、依赖库 15,422 个、JDK 70,122 个。三次就绪类分别为 3,119、3,118 和 3,119 个。每次跟踪的 1,401 次原生内存分配均已释放。

## 服务端引导推进到读取注册表键集合（v1244）

同一份 Windows x64 原生程序在三个隔离目录以 `nogui` 启动，均进入原版服务端 `main`，越过 `Lifecycle.add()`。三次运行到停点时均无类初始化失败记录，就绪类分别为 3,106、3,107 和 3,106 个。测试无需账号，未使用 JVM。

三次都在 `Bootstrap.bootStrap()` 的字节码偏移 18 调用 `Registry.keySet()` 时进入 `MappedRegistry.keySet()` 的诊断入口，以代码 86 退出。自动翻译器已为该方法的 5 条指令生成汇编，仍需接入 `Map.keySet()` 的接口调用并重新链接。尚未创建世界或启动客户端。

本次程序选入 95,879 个 Java 方法，包含原版服务端 10,335 个、依赖库 15,422 个、JDK 70,122 个。每次跟踪的 1,401 次原生内存分配均已释放，退出时没有遗留监视器。

## 注册表初始化推进到合并生命周期（v1243）

同一份 Windows x64 原生程序在三个隔离目录用 `nogui` 启动，均进入原版服务端 `main`。在 `MappedRegistry.register()` 内越过偏移 234 的整数映射写入，到达偏移 261 的 `Lifecycle.add()`。四种可能的接收者都指向这个方法的诊断入口。三次均以代码 86 退出，尚未创建世界。测试无需账号，未使用 JVM 或启动客户端。

自动翻译器已为 `Lifecycle.add()` 的 32 条字节码指令生成汇编，12 个外部符号均已找到。已核对 4 处静态字段读取、5 处类型检查，以及两次读取 `Lifecycle$Deprecated.since` 的字段位置。这份方法体还需链接并启动验证。

本次程序选入 95,878 个 Java 方法，其中原版服务端 10,335 个、依赖库 15,421 个、JDK 70,122 个。三次就绪的类分别为 3,028、3,028 和 3,030 个。每次跟踪的 1,401 次原生内存分配均已释放，退出时没有遗留监视器。

## 注册表初始化推进到写入整数映射（v1242）

在三个隔离目录分别启动同一份 Windows x64 原生程序，参数为 `nogui`。三次均进入原版服务端 `main`，在 `MappedRegistry.register()` 中越过上次读取列表大小的位置，从字节码偏移 208 推进到 234。此处调用 `Reference2IntMap.put()`。核对 20 条接收者记录后，确认 `Reference2IntOpenHashMap.put()` 仍指向诊断入口。三次均以代码 86 退出，尚未创建世界。测试无需账号，未使用 JVM 或启动客户端。

自动翻译器已为 `put`、`find`、`insert`、`rehash` 和 `realSize` 生成汇编，覆盖 244 个字节码指令位置。两次汇编生成的目标文件一致。31 个外部符号已匹配 30 个，仍需接入 `insert()` 在偏移 59 对 `rehash(int)` 的虚方法调用。这 5 个方法还没有链接到本轮启动的程序中。

当前程序选入 95,873 个 Java 方法，其中原版服务端 10,335 个、依赖库 15,416 个、JDK 70,122 个。三次均有 3,029 个类就绪，每次跟踪的 1,401 次原生内存分配均已释放，退出时没有遗留监视器。

## 进入 MappedRegistry.register，停在读取列表大小（v1241）

在三个隔离目录用同一份 Windows x64 原生程序执行 `nogui`，均进入原版服务端 `main`。上次停在调用 `MappedRegistry.register()` 的位置，这次三次都进入该方法并到达字节码偏移 208。调用 `ObjectList.size()` 时，接收者对应的 `ObjectArrayList.size()` 仍指向诊断入口。程序主动以代码 86 退出，尚未创建世界。测试无需账号，未启动 JVM 或客户端。

根据原始字节码、链接地址及 283 条接收者记录核对了这次接口调用。自动翻译器已为 `ObjectArrayList.size()` 的 3 条字节码指令生成汇编。两次汇编得到一致的目标文件，6 个外部依赖均已找到。这份代码还需接入服务端并重新启动验证。

当前程序选入 95,872 个 Java 方法，其中原版服务端 10,335 个、依赖库 15,415 个、JDK 70,122 个。三次分别有 3,028、3,029 和 3,029 个类就绪。每次跟踪的 1,401 次原生内存分配均已释放，退出时没有遗留监视器。

## 隔离执行注册表使用的 Function 回调（v1240）

最近一次服务端实测仍是 v1239，停在调用 `MappedRegistry.register()` 的位置。新候选程序选入 95,872 个 Java 方法，尚未链接为完整服务端。该方法偏移 147 的回调工厂为 `Map.computeIfAbsent` 创建一个绑定当前注册表实例的 `Function`。

在 Windows x64 测试库中创建了 9 次回调并调用了 9 次 `apply`。两种接收者和空键用例都执行了 4 个从原版翻译的 Java 方法，核对了接收者、键及构造结果的 5 个字段。另 6 个用例检查空回调、空注册表、类型错误、无效堆引用、调用深度限制和已有异常。

测试库使用模拟的堆、类初始化、字段寻址、栈追踪、枚举静态值和部分 JDK 服务。尚未实际执行 `register()` 方法体。后续需要将回调元数据和原版类状态合入完整运行时，替换 3 个旧诊断入口，再用新程序复测。

## 三次进入注册流程，停在 MappedRegistry.register（v1239）

同一个 Windows x64 原生程序在三个隔离目录中以 `nogui` 启动，均进入原版服务端 `main`，越过创建 `Consumer` 的旧停点。就绪类数分别为 3,028、3,027 和 3,029。三次均以诊断码 86 退出，每次跟踪的 1,401 次原生内存分配均已释放，没有遗留监视器。未使用账号，尚未创建世界或启动客户端。

新停点来自 `BuiltInRegistries.internalRegister()` 偏移 39 的接口调用。对照原始字节码、官方映射、链接地址及两个接收者的分派记录，确认命中 `MappedRegistry.register()` 的诊断行 128389。该方法体尚未在服务端执行。本次程序选入 95,861 个 Java 方法，其中原版服务端 10,324 个、依赖库 15,415 个、JDK 70,122 个。

自动翻译器已为下一批 4 个方法生成汇编，覆盖 152 个字节码指令位置。两次汇编结果一致。仍有 16 个调用入口待接入，包含 7 个接口调用、3 个虚调用和 6 个动态调用。上述 4 个方法尚未计入已运行的程序。

## 隔离验证 MappedRegistry 使用的 Consumer（v1238）

最近一次实际启动仍是 v1237。外层入口停在读取静态字段的指令上，类初始化失败记录指向 `MappedRegistry` 构造函数偏移 26。自动翻译器据此选中了设置映射表默认返回值的原版方法和 3 个依赖库方法。候选版本共选入 95,861 个 Java 方法，尚未链接到服务端。

独立测试库运行了新生成的汇编和现有的虚调用分派代码。23 项验证包括一次工厂创建、16 种接收者和 6 个异常或边界情况。10 种可写映射将默认值设为 `-1`，6 种空映射或只读映射触发了预期异常。测试使用模拟的堆、类信息、字段地址和异常服务，无法据此确认服务端已越过这个停点。

## 越过列表初始化，停在 MappedRegistry 创建 Consumer（v1237）

同一份 Windows x64 原生程序在三个隔离目录中以 `nogui` 启动，都进入原版服务端 `main`，完成了 `ObjectArrayList` 初始化。每次都有 3,022 个类就绪，随后以诊断码 86 退出。每次跟踪的 1,401 次原生内存分配全部释放，没有遗留监视器。测试未读取账号文件，尚未创建世界或启动客户端。未观察到实际合并列表的调用。

对照原版字节码和链接后的调用地址，新的停点是 `MappedRegistry` 构造函数偏移 26 处的 `invokedynamic`。常量池条目 116 要创建一个 `Consumer`，绑定到接收 `Reference2IntOpenHashMap` 的静态方法 489640。三个进程都报告诊断行 4644。自动翻译器查找下一批方法时读到了外层调用的字段读取指令。需要从类初始化失败记录中找到内层构造函数，才能继续自动选择和翻译。

本次选入的 95,857 个 Java 方法中，70,122 个来自 JDK，15,412 个来自依赖库，10,323 个来自原版服务端。原版服务端有 55,392 个带字节码的方法。这些数字反映选入程序的代码范围，无法据此推算可玩进度。

## 在隔离测试中调用列表合并函数（v1236）

最近一次真实服务端启动仍是 v1235。新工厂在候选代码中替换了诊断行 4115，本轮没有用新程序启动服务端。已运行的服务端仍选入 95,855 个 Java 方法。候选版本新增 `combine()` 和 `ObjectList.addAll()`，尚未计入这一数字。

两份隔离测试 DLL 都使用新生成的汇编工厂、`apply()`、两个翻译后的 Java 方法及对应的分派表。测试使用模拟堆、类型检查和类初始化服务。保留原 `size()` 诊断入口时，主动调用合并函数会抵达诊断行 116275。另一份测试用固定的列表长度和记录参数的插入方法，核对接收者、插入位置、第二个列表和返回值。两组共 18 项检查通过，涵盖空引用、转换失败、非法堆引用、栈深度限制和已有异常。

只有实际调用合并函数时才会走到这条路径。创建合并函数本身不会执行 `combine()`。服务端下一次停在哪里仍需实测。

## 开始构造 MappedRegistry，停在 ObjectArrayList 初始化（v1235）

同一份 Windows x64 原生服务端在三个隔离目录中以 `nogui` 启动，都进入了原版 `main`，越过了上轮的 `StrongKeyWeakValueEntry.Helper.copy()`。本次都在初始化内置注册表时以诊断码 86 退出。没有读取账号文件，没有创建世界或启动客户端。

`MappedRegistry` 构造函数在字节码偏移 5 处创建 fastutil 的 `ObjectArrayList`，触发该类的静态初始化。偏移 26 处的 `invokedynamic` 要为 `ObjectArrayList::combine` 创建 `BinaryOperator`。这个调用和 `toListWithExpectedSize()` 偏移 28 处的调用共用常量池条目 172。对照原始字节码和可执行文件，两处都指向诊断行 4115。三次观察到的失败都在静态初始化过程，未观察到 `combine()` 方法体执行。

三次退出时分别有 3,016、3,017、3,016 个类就绪。每次跟踪的 1,401 次原生内存分配均已释放，没有遗留监视器。

自动流程已生成候选 Lambda 类，并把 `combine()` 和它调用的 `ObjectList.addAll()` 默认实现翻译为汇编。两个目标文件均通过双份汇编比对。19 个接收者对应的分派行都保留。仍需接入 Lambda 工厂和 3 个调用入口，继续处理 2 个待解析的方法，再用新程序验证启动。

## 读取链式条目后，复制条目时停在 copy（v1234）

同一份 Windows x64 原生服务端在三个隔离目录中以 `nogui` 启动，均进入原版 `main`，越过了 `LinkedStrongKeyWeakValueEntry.getNext()`。三次都在内置注册表初始化期间以诊断码 86 退出，尚未创建世界或启动客户端。测试未读取账号文件。

这次最深层的类初始化失败位于 Guava 的 `MapMakerInternalMap.Segment.copyEntry`。字节码偏移 13 处调用 `InternalEntryHelper.copy()`。对照原始字节码、链接后的接口表和诊断行 138922，定位到 `StrongKeyWeakValueEntry.Helper.copy()` 的桥接方法 207087。它调用具体实现 207083，后者先用 `Segment.isCollected()` 判断条目是否已经被回收。

三次退出时分别有 3,012、3,013、3,012 个类就绪。每次跟踪的 1,401 次原生内存分配均已释放，没有遗留监视器。

从 3 个相关接口调用点找到 16 个待接入实现。沿直接调用和分派关系展开后，共有 63 个方法、84 处调用。63 个方法的汇编和目标文件已生成并通过双份汇编比对。仍需接入 4 个调用入口并替换 33 个诊断入口，这批代码尚未链接或执行。

## 通过 getHash 后，链式条目的 getNext 仍缺实现（v1233）

同一份 Windows x64 原生服务端在三个隔离目录中以 `nogui` 启动，均进入原版 `main`，通过了上轮停住的 `getHash()`。三次都在内置注册表初始化期间以诊断码 86 退出，尚未创建世界或启动客户端。测试未读取账号文件。

[类初始化失败定位工具](../scripts/original-initializer-dispatch.py)将最深层失败记录与原始字节码、已链接的接口分派表及诊断行 138923 对照。Guava 的 `MapMakerInternalMap.Segment.getEntry` 在字节码偏移 69 处调用 `InternalEntry.getNext()`。表中 15 种接收者里，只有 `LinkedStrongKeyWeakValueEntry` 对应此次停住的桥接方法 207093。这个方法还要调用具体实现 207092。

三次退出时分别有 3,013、3,013、3,012 个类就绪。每次跟踪的 1,401 次原生内存分配均已释放，没有遗留监视器。下轮要把[已翻译的接口实现及依赖](IMPLEMENTATION.md)接入原生程序，再以相同参数复测。

## 创建映射条目后，读取停在 getHash（v1232）

同一份 Windows x64 原生服务端在三个隔离目录中以 `nogui` 启动，均进入原版 `main`，越过 `StrongKeyWeakValueEntry.Helper.newEntry()`。三次都在内置注册表初始化期间，以诊断码 86 退出，尚未创建世界或启动客户端。

最深的类初始化失败记录指向 Guava 的 `MapMakerInternalMap.Segment.getEntry`。字节码偏移 18 处调用 `InternalEntry.getHash()`。对照原始调用、链接后的接口表和诊断行 138904，确认当前缺少 `AbstractStrongKeyEntry.getHash()`。该表的 15 种接收者中有 7 种共享这个实现，凭这条诊断无法唯一确定接收者类型。

三次退出时分别有 3,012、3,011、3,010 个类就绪。每次跟踪的 1,401 次原生内存分配均已释放，没有遗留监视器。

## 原子数组读取通过，映射写入推进到创建新条目（v1231）

同一份 Windows x64 原生服务端程序在三个隔离目录中以 `nogui` 启动，均进入原版 `main`，越过 `AtomicReferenceArray.get(int)` 的旧停点。三次都在 `MapMakerInternalMap.Segment.put` 的字节码偏移 250 处触发诊断行 138941，以诊断码 86 退出。

原始指令调用 `InternalEntryHelper.newEntry`。链接后的接口表包含 6 个接收者类型，诊断行对应 `StrongKeyWeakValueEntry.Helper.newEntry`。同一接收者的 `setValue` 也已纳入[下一批翻译](IMPLEMENTATION.md)，本轮未执行到该写入操作。

三次退出时分别有 3,007、3,008、3,009 个类就绪。每次跟踪的 1,401 次原生内存分配均已释放，没有遗留监视器。服务端仍在初始化内置注册表，尚未创建世界或启动客户端。

## 并发映射写入推进到原子数组读取（v1230）

同一份 Windows x64 原生服务端程序在三个隔离目录中以 `nogui` 启动。三次均进入原版 `main`，越过 `MapMakerInternalMap.putIfAbsent(Object, Object)` 的旧诊断。初始化内置注册表时，三次都在 `AtomicReferenceArray.get(int)` 的字节码偏移 8 处触发诊断行 5814，以诊断码 86 退出。

最外层仍指向 `Bootstrap`。按类初始化失败记录追到最深一层后，原始指令和可执行文件里的实际调用都指向常量池第 24 项，对应 `VarHandle.getVolatile(Object[], int)`。调用方已经翻译，仍缺少把数组与下标传给对应实现的汇编入口。

三次退出时分别有 3,008、3,007、3,007 个类就绪。每次记录的 1,401 次原生内存分配均已释放，没有遗留监视器。服务端尚未就绪，未创建世界或启动客户端。[下一批 8 个数组访问入口](IMPLEMENTATION.md)已单独测试，尚未链接到这份程序。

## 资源键完成哈希计算，下一步进入并发映射写入（v1229）

同一份 Windows x64 原生服务端程序在三个隔离目录中以 `nogui` 启动。三次都进入原版 `main`，越过 `ResourceKey.InternKey.hashCode()` 的旧停点，在 `ConcurrentMap.computeIfAbsent()` 的字节码偏移 34 处报告了相同的诊断行 61566。原始调用、链接后的接口分派表和三个运行报告都指向 Guava 的 `MapMakerInternalMap.putIfAbsent(Object, Object)`。

[自动翻译流程](IMPLEMENTATION.md)找到了下一批 5 个方法，包括 `putIfAbsent` 和 `Segment` 的 `put`、`preWriteCleanup`、`expand`、`setValue`。自研后端已为这 5 个方法生成汇编，覆盖 307 个字节码位置。两次独立汇编的目标文件校验一致。接入服务端前还需生成 6 个分派入口，处理 12 个接口分派目标和 5 条异常处理记录。

三次均以诊断码 86 退出，分别有 3,008、3,007、3,008 个类就绪。退出时跟踪的 1,401 次原生内存分配均已释放，未遗留监视器。内置注册表仍未完成初始化。服务端尚未就绪，未创建世界或启动客户端。

## 注册表初始化推进到资源键的哈希计算（v1228）

在三个隔离目录中以 `nogui` 启动同一份 Windows x64 原生服务端程序，三次都进入原版 `main`，随后以诊断码 86 退出。服务端尚未就绪，没有创建世界或启动客户端。

上次缺失的 `MapMakerInternalMap.get(Object)` 已接入。三次运行的首条诊断都移到 `ResourceKey.InternKey.hashCode()`（方法 178465，字节码偏移 1，诊断行 1194）。根据 1.21.1 服务端映射和原始类文件，常量池第 49 项的 `invokedynamic` 由 `java.lang.runtime.ObjectMethods.bootstrap` 引导。下一步要让汇编后端按记录组件计算哈希值，再复测注册表初始化。

三次运行分别有 3,008、3,007 和 3,009 个类就绪。每次退出时，跟踪的 1,401 次原生内存分配均已释放，未遗留监视器。`BuiltInRegistries` 和 `Registries` 仍未完成初始化。

| 已选入原生程序的方法 | 数量 |
| --- | ---: |
| 原版服务端 | 10,323 / 55,392 |
| JDK | 70,121 |
| 依赖库 | 15,289 |
| 合计 | 95,733 |

本轮[新增的 51 个方法](IMPLEMENTATION.md)都来自 Guava。原版服务端中具有字节码的方法覆盖率仍为 18.64%，字节码字节数覆盖率仍为 22.88%。这些数据衡量编译范围，无法据此估算可玩版本的完成度。

## 验证并发映射查询的候选代码（v1227）

本轮没有重新启动服务端。最近三次原生运行仍为 v1226，均在内置注册表初始化时停在 `MapMakerInternalMap.get(Object)`，退出码为 86。服务端方法覆盖率仍为 18.64%，字节码覆盖率仍为 22.88%。

[候选代码验证](IMPLEMENTATION.md)覆盖 867 个方法和 8 个 Lambda 工厂。11 个 Lambda 调用入口中还需处理 `ProfileResult.profile`、`ProfileAction.type` 和一个接收 3 个整数、返回布尔值的静态方法。另有 73 个延后解析的方法目标，后续还要补齐调用和元数据，完成链接并用新程序复测。

## 接入线程持锁查询，服务端仍停在并发映射查询（v1226）

同一份 Windows x64 原生服务端程序在隔离目录中以 `nogui` 启动三次，均进入原版 `main`。三次都在初始化内置注册表时，以诊断码 86 退出。调用位置仍为 `ConcurrentMap.computeIfAbsent()` 内的 `MapMakerInternalMap.get(Object)`。服务端尚未就绪，没有创建世界，也没有运行客户端。

三次分别有 3,008、3,008 和 3,009 个类就绪。每次退出时，跟踪的 1,401 次原生内存分配均已释放，未遗留监视器。初始化失败记录仍为 `BuiltInRegistries` 和 `Registries`。

本轮接入了汇编版 `Thread.holdsLock(Object)`。独立测试验证了锁归属，启动记录尚未显示服务端执行到该方法。原版服务端仍选入 10,323 / 55,392 个带字节码的方法，方法覆盖率为 18.64%，字节码覆盖率为 22.88%。

从当前停点出发，[依赖分析](IMPLEMENTATION.md)已展开到 634 个候选方法。两处 Lambda 调用和 62 个待展开的目标仍需处理。这批候选方法尚未接入启动程序。

## 越过分段创建，进入并发映射查询（v1225）

同一份 Windows x64 原生服务端程序在隔离目录中以 `nogui` 启动三次。三次都越过了 Guava 的 `createSegment(int)`，随后在 `ConcurrentMap.computeIfAbsent()` 调用 `MapMakerInternalMap.get(Object)` 时以诊断码 86 退出。服务端尚未就绪，未创建世界，未运行客户端。

### 调用位置

最外层位置仍为 `Bootstrap.bootStrap()` 的字节码偏移 15。三份报告中，初始化失败的类从三个降到两个。`ResourceKey` 不再出现在失败记录中，`BuiltInRegistries` 和 `Registries` 仍在其中。

最深的失败记录来自 `Registries`，位置是 `ConcurrentMap.computeIfAbsent()` 的字节码偏移 7。核对原始接口调用、最终程序的调用地址和分派表的 1,812 行后，确认 `MapMakerInternalMap` 对应的目标与三次命中的诊断行 61562 一致。

### 本轮验证范围

自动分批和类初始化分析共接入 26 个 Guava 方法，覆盖 300 字节、176 个字节码位置。调用和接收者核对方式见[实现记录](IMPLEMENTATION.md)。三次运行分别有 3,009、3,007 和 3,008 个类就绪。每次退出时受跟踪的 1,401 次原生内存分配都已释放。

当前构建选入 95,682 个带字节码的方法，其中 JDK 70,121 个、第三方库 15,238 个、原版服务端 10,323 个。原版服务端的方法覆盖率仍为 18.64%，字节码覆盖率仍为 22.88%。这两项只衡量构建范围。

下一批已从 `get(Object)` 识别出 49 个方法和 108 处调用。八张新接口表仍有 67 个目标待核对。这批请求尚未编译、链接或执行。

## 内置注册表初始化推进到 Guava 分段创建（v1224）

同一份 Windows x64 原生服务端程序在隔离目录中以 `nogui` 启动三次。三次都越过了上轮的 `MapMaker.getKeyEquivalence()`，随后在 `MapMakerInternalMap` 构造方法调用 `createSegment()` 时以诊断码 86 退出。服务端尚未就绪，没有创建世界。本轮未运行客户端。

### 调用位置

三份运行报告的最外层位置仍是 `Bootstrap.bootStrap()` 的字节码偏移 15。`BuiltInRegistries`、`Registries` 和 `ResourceKey` 的初始化仍然失败。对照最深处的 `ResourceKey` 失败记录、原始字节码和最终程序的调用地址，得到以下变化。

| 验证项 | v1223 | v1224 |
| --- | --- | --- |
| 记录到的调用方 | `MapMaker.getKeyEquivalence()` | `MapMakerInternalMap.<init>()` |
| 字节码偏移 | 8 | 153 |
| 尚未接入的目标 | `defaultEquivalence()` | `createSegment(int)` |
| 诊断行 | 61596 | 61559 |

下一批已识别 `createSegment(int)` 及其对 `InternalEntryHelper.newSegment()` 的接口调用。当前仅生成了编译请求，尚未接入或执行这条路径。

### 本轮验证范围

从上轮识别的两个 Guava 方法出发，编译器自动补出两个构造方法和一个类初始化方法。五个方法均已编译、链接，合计 29 字节、15 个字节码位置。[实现记录](IMPLEMENTATION.md)列出了调用和分派表的核对方式。

当前构建选入 95,656 个带字节码的方法，其中 JDK 70,121 个、第三方库 15,212 个、原版服务端 10,323 个。原版服务端的方法覆盖率仍为 10,323 / 55,392（18.64%），字节码覆盖率仍为 542,945 / 2,373,202 字节（22.88%）。这两项只衡量构建范围，不能用来估算距离可玩的时间。

三次运行各有 3,001 个类就绪。每次退出时，受跟踪的 1,401 次原生内存分配都已释放。这只验证了当前路径的退出清理。

## 从崩溃报告预加载进入内置注册表初始化（v1223）

同一份 Windows x64 原生程序在隔离目录中连续三次以 `nogui` 启动。三次都越过了 `CrashReport.preload()`，进入 `Bootstrap.bootStrap()`，随后在初始化内置注册表时以诊断码 86 退出。服务端尚未就绪，没有创建世界。本轮未运行客户端。

### 确认停点

将 1.21.1 服务端映射、原始字节码、最终程序的调用地址和三份进程报告对照后，确认了以下位置。

| 原始方法 | 字节码偏移 | 核对结果 |
| --- | ---: | --- |
| `Main.main()` | 243、268 | 先调用崩溃报告预加载方法，再调用 `Bootstrap.bootStrap()` |
| `Bootstrap.bootStrap()` | 15 | 读取静态字段，触发 `BuiltInRegistries` 初始化 |
| `BuiltInRegistries.<clinit>()` | 16 | 触发 `Registries` 初始化 |
| `MapMaker.getKeyEquivalence()` | 8 | 虚方法调用命中 Guava 中尚未接入的 `MapMakerInternalMap$Strength$1.defaultEquivalence()` |

三次都命中诊断行 61596。`BuiltInRegistries`、`Registries` 和 `ResourceKey` 均记录了初始化失败，其中 `ResourceKey` 的报告给出了最深的调用位置。下一批已识别两个 Guava 方法，分别是 `defaultEquivalence()` 和它调用的 `Equivalence.equals()`，本轮尚未接入。

### 本轮验证范围

上轮识别的 20 个方法已编译并链接，包括 11 个原版方法、8 个第三方库方法和 1 个 JDK 构造方法。独立汇编比对覆盖 953 字节、493 个字节码位置。最终程序中的 103 处调用和 4 个异常处理项均通过核对。

当前构建选入 95,651 个带字节码的方法，其中 JDK 70,121 个、第三方库 15,207 个、原版服务端 10,323 个。原版服务端的方法覆盖率为 10,323 / 55,392（18.64%），字节码覆盖率为 542,945 / 2,373,202 字节（22.88%）。两项指标只衡量构建范围。

三次运行分别有 2,999、2,999、3,000 个类就绪。每次退出时，受跟踪的 1,401 次原生内存分配都已释放。这组结果只验证本次启动路径的清理情况。

## 越过 JMX 初始化，进入服务端主方法（v1222）

同一份 Windows x64 原生程序在隔离目录中连续三次以 `nogui` 启动，三次都进入了 Minecraft 1.21.1 服务端的 `Main.main()`。程序在启动时预加载崩溃报告，调用 `CrashReport.getFriendlyReport(ReportType)` 时命中尚未编译的方法，均以诊断码 86 退出。服务端尚未就绪，没有创建世界。本轮未运行客户端。

### 如何确认已经进入主方法

核对最终可执行文件中的调用和阶段标记后，确认三次运行均完成 System 初始化，主方法的三个标记均为 `[1, 1, 0]`。程序已完成主类初始化并调用主方法，尚未正常返回。上轮三次均为 `[0, 0, 0]`。

| 原始字节码位置 | 最终程序中的调用 |
| --- | --- |
| `Main.main()` 偏移 243 | 调用 `CrashReport.preload()` |
| `CrashReport.preload()` 偏移 23 | 通过虚方法表调用 `getFriendlyReport(ReportType)`，命中诊断行 128696 |

三次运行分别有 2,965、2,965、2,967 个类就绪，均未记录类初始化失败。每次退出时，受跟踪的 1,401 次原生内存分配全部释放，未留存监视器、性能查询或计数器。

### 这次补齐了什么

自动翻译器从一个 `isRegistered()` 请求找到了同一接口的三个实现和它们依赖的 `Repository.contains()`。四个 JDK 方法共 147 字节，覆盖 67 个字节码位置。在最终程序中核对了这批方法的 19 处调用，并对照 9 张分派表的全部 45 行检查了相关调用路径。没有根据某次运行的接收者裁剪分派表。

当前构建选入 95,631 个有字节码的方法，其中 JDK 70,120 个、第三方库 15,199 个、原版服务端 10,312 个。原版服务端共有 55,392 个带方法体的方法，选入部分占 18.62%，按字节码长度计算为 542,140 / 2,373,202 字节（22.84%）。这些数字衡量构建范围，无法推算可玩进度。

下一批已识别 20 个方法，涉及 103 处调用，包括 11 个原版方法、8 个第三方库方法和 1 个 JDK 方法。这批请求尚未计入当前构建。

## 从查询到注册前的检查（v1221）

同一份 Windows x64 原生程序连续三次以 `nogui` 运行，都越过了 `DefaultMBeanServerInterceptor.queryNames()`。Log4j 随后在 `Server.register()` 的字节码偏移 2 检查管理对象是否已经注册。核对原始指令、最终程序中的调用地址和接口表 15462 的全部 4 行后，确认三次都停在 `JmxMBeanServer.isRegistered()`（方法 5517，诊断行 130740）。

三次均完成 System 初始化，分别有 1,969、1,969、1,968 个类就绪。每次都以诊断码 86 退出，受跟踪的 43 块原生内存均已释放。游戏的 `Main.main()` 仍未执行，未创建世界。

### 自动补齐查询依赖

上轮找到的 16 个方法涉及 155 处调用。初次展开得到 80 个方法，其中部分方法缺少声明类的状态。补齐后重新展开，五轮分别选入 23、38、65、72、98 个方法。最终新增的 98 个 JDK 方法包括 37 个构造方法、4 个类初始化方法和 57 个普通方法，共 5,114 字节、2,325 个字节码位置。

- 核对 422 处调用在最终程序里的地址，覆盖原先的全部 155 处调用。保留完整的虚方法和接口分派表，未裁掉尚未实现的目标。
- 新增 15 个类的状态和 29 个静态字段，按字段编号重新核对已有的 51,941 行记录。另核对了 36 条异常处理记录、8 处字符串拼接和同步方法的加锁与释放路径。
- 711 项专项测试和 3,451 项回归测试通过，两组有重叠。链接检查覆盖全部新增方法，运行日志只能证明实际经过的路径。

### 当前范围

程序已选入 95,627 个方法，其中 JDK 70,116 个，第三方库 15,199 个。原版服务端自身仍为 10,312 / 55,392 个带字节码的方法（18.62%），占原版服务端字节码的 22.84%。这些数字反映编译覆盖范围，无法换算为游戏完成度。

下一批请求从 `isRegistered()` 开始。这个方法只有 11 字节，在偏移 5 还会通过 `MBeanServer` 接口继续转发。需要接入并运行后再确认下一处停点。

## 核对 JMX 查询的入口和转发（v1220）

三次以 `nogui` 运行同一个 Windows x64 程序，均执行到了 `JmxMBeanServer.queryNames()` 的字节码偏移 10。这里通过 `MBeanServer` 接口转发查询，实际目标是 `DefaultMBeanServerInterceptor.queryNames()`（方法 5233，诊断行 130111）。三次均完成 System 初始化，随后以诊断码 86 退出。游戏 `Main.main()` 还没执行，未创建世界。

### 为什么核对三处调用

新增的 `JmxMBeanServer.queryNames()` 共 16 字节，包含 8 个字节码位置。偏移 6 调用已经链接的 `cloneObjectName()`，偏移 10 再次调用选择了当前方法的接口。只从 Log4j 的启动记录出发，会漏掉另一个也能调用此方法的 JDK 入口。

| 调用方 | 字节码偏移 | 接口分派表 |
| --- | ---: | ---: |
| `Server.unregisterAllMatching()`（Log4j） | 12 | 15461 |
| `ManagementFactory.getProxyNames()` | 48 | 15493 |
| `JmxMBeanServer.queryNames()` | 10 | 15461 |

[调用路径验证器](../scripts/original-call-path-linked.py)在最终程序中核对了两张表的全部 9 行、三个调用点和对应的转发代码。表中保留了尚未实现的目标。这些校验能证明调用关系，不能证明每个调用方都执行过。

### 覆盖范围与下一批请求

当前构建选入 95,529 个方法，其中 JDK 70,018 个，其他依赖库 15,199 个。原版服务端自身仍为 10,312 / 55,392 个带字节码的方法（18.62%），覆盖原版字节码的 22.84%。三次分别有 1,966、1,967、1,967 个类就绪。每次分配的 43 块受跟踪原生内存均已释放。703 项专项测试和 3,443 项回归测试通过，两组有重叠。

自动分析从拦截器的查询方法展开了 16 个 `java.management` 模块的方法，涉及 155 处调用，包括一处 `invokedynamic` 和一处 `String.intern()`。这批方法尚未接入当前程序。

## 从 JFR 工厂到 Log4j 的 JMX 查询（v1219）

同一份 Windows x64 原生程序以 `nogui` 运行三次，均越过了 JFR 工厂的 `Callable.call()`，在 Log4j 的 `Server.unregisterAllMatching()` 中停下。三次都完成了 System 初始化，随后以诊断码 86 退出。游戏的 `Main.main()` 还没执行，未创建世界。

### 这批方法怎样进入程序

1. 上一轮识别的 5 个方法包括两个 `call()`、两个构造方法和 `createNotificationInfo()`。依赖分析又加入了 `StreamManager`、`FlightRecorderMXBeanImpl` 的类初始化方法。7 个方法共 201 字节、108 个字节码位置，两次独立汇编得到一致的目标文件。
2. [调用计划生成器](../scripts/original-method-call-plan.py)从原始类重新构建调用关系。原请求的 13 处调用全部保留，类初始化新增 2 处。对 `Class.getName()` 的直接调用也重新核对了原始声明。
3. 已在链接后的程序中核对 15 处调用、2 个构造方法入口、1 张新分派表和 11 个静态字段。9 个引用字段加上 2 个类初始化失败引用，共新增 11 个垃圾回收根槽位。

当前构建共选入 95,528 个方法，其中 JDK 70,017 个，其他依赖库 15,199 个。原版服务端自身仍为 10,312 / 55,392 个有字节码的方法（18.62%），覆盖原版字节码的 22.84%。本轮新增的 7 个方法全部来自 JDK。以上数字只统计编译范围，不代表运行时覆盖率或整体完成度。

### 下一处停点

三次启动分别有 1,966、1,966、1,967 个类就绪。每次分配的 43 块受跟踪原生内存均已释放。680 项专项测试和 3,439 项回归测试通过，两组有重叠。

三份运行记录都指向 Log4j 方法 506080 的字节码偏移 12。实际程序中 `MBeanServer.queryNames()` 的分派表包含 4 行，接收类 911 对应 `JmxMBeanServer.queryNames()`（方法 5516，诊断行 130739）。自动翻译器已生成下一批请求。该方法会先调用已选入的 `cloneObjectName()`，再通过接口转发查询。下一次实际执行才能确认转发后的去向。

## JFR 管理组件工厂（v1218）

同一个 Windows x64 程序以 `nogui` 参数启动三次，都越过了上一版的 `nameToMBeanMap()`。三次均在 `FlightRecorderMXBeanProvider.getFlightRecorderMXBean()` 的字节码偏移 34 调用 `Callable.call()` 时到达诊断行 51501，退出码为 86。System 初始化完成，游戏的 `Main.main()` 还没执行，未创建世界。

### 本次编译与执行

1. 原计划请求 62 个方法。自研后端生成了全部 62 份汇编，每份两次独立汇编的目标文件一致。单独核对这批目标文件时，有 67 个外部符号还需要提供。
2. [启动依赖分析](../scripts/original-retained-interface-batch.py)复用已有分派表后，当前入口只需直接请求 5 个方法。异常消息的 62 组接收类完整保留，其中 33 组已有实现，29 组保留原有诊断。只有运行时实际选中某个接收类，才能知道会走哪条路径。
3. 类初始化又带入 3 个方法。反射目录还需要一个以 `SettingDescriptor` 为参数的构造方法和它调用的 4 个读取方法。[依赖选择器](../scripts/original-entry-closure.py)经过两轮检查，最终选出 13 个方法并链接到原生程序。

这 13 个方法均来自 JDK。当前程序共选入 95,521 个方法，包含 70,010 个 JDK 方法、15,199 个其他依赖库方法，以及原版服务端的 10,312 / 55,392 个方法（18.62%）。原版服务端字节码覆盖率为 22.84%。这些数据只表示构建覆盖范围。

### 验证与下一处停点

已核对 56 处调用、10 张分派表的 8,936 行、4 条异常处理记录、1 处字符串拼接和 3 个构造方法入口。三次启动分别有 1,957、1,957、1,958 个类就绪。每次均分配并释放了 43 块受跟踪的原生内存。672 项专项测试与 3,431 项回归测试均通过，两组有重叠。

程序中的 `Callable.call()` 分派表包含 264 行。类 13096 对应的是 `SettingDescriptorInfo$1.call()Ljava/lang/Object;`，方法编号 122555。下一批已识别出 5 个方法，包括两个 `call()` 方法、`FlightRecorderMXBeanImpl` 的构造方法及 `createNotificationInfo()`、`StreamManager` 的构造方法。尚未将这批方法链接到当前程序。

## Windows 文件映射参数与 JFR 注册入口（v1217）

三次原生服务端启动均越过 `FileDispatcherImpl` 的两个文件参数查询，随后停在 `FlightRecorderMXBeanProvider$SingleMBeanComponent.nameToMBeanMap()`。启动仅传入 `nogui`，无需账号。就绪类数依次为 1,956、1,957、1,956。三次均记录一个初始化失败的类，首个诊断为 51505，退出码为 86。游戏 `Main.main` 仍未调用，未创建世界。

### 当前构建包含哪些方法

按输入归档逐个核对类与方法字节码摘要。分母只包含有 Java 字节码的方法。原版服务端一行仅统计 `server-1.21.1.jar` 本身。

| 输入 | 已选入构建 | 有字节码的方法 | 已选比例 |
| --- | ---: | ---: | ---: |
| 原版 1.21.1 服务端 | 10,312 | 55,392 | 18.62% |
| JDK | 69,997 | 191,944 | 36.47% |
| 其他依赖库 | 15,199 | 251,570 | 6.04% |

原版服务端已选方法的字节码共 542,140 字节，占 2,373,202 字节的 22.84%。合计 95,508 个已选方法包含游戏入口。选入构建和实际执行分别记录，上述比例无法衡量进入世界、客户端渲染或整项工程的完成度。

### 原生调用验证

[汇编生成与链接检查](../scripts/nio-dispatcher-properties.py)核对原版静态初始化方法 PC 15、21 的调用和对应的两次字段写入。按 [OpenJDK 21 Windows 实现](https://github.com/openjdk/jdk21u/blob/master/src/java.base/windows/native/libnio/ch/FileDispatcherImpl.c)，映射粒度取自 [SYSTEM_INFO.dwAllocationGranularity](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/ns-sysinfoapi-system_info)，直接传输长度上限为 2,147,483,646 字节。

本机隔离测试通过独立的系统调用核实映射粒度为 65,536 字节，页大小为 4,096 字节。共验证 133 次带上下文调用和两次空指针调用。[相关测试](../tests/nio_dispatcher_properties.py)覆盖声明、指令顺序和字段身份。最终程序含 1,474 个目标文件、115,854 个栈保护点。

### 下一批 JFR 依赖

[普通方法依赖分析](../scripts/original-direct-virtual-batch.py)与 Lambda 分析共用继承方法检查。`Messages.message` 在 PC 45 调用的 `MessageFormat.format(Object)` 解析到已经选入的 `Format.format(Object)`。另有一处调用经子类自身访问直接父类的受保护 `final` 方法，[直接调用分析](../scripts/original-entry-call-batch.py)将其原始方法体列入待翻译清单。两次重新分析得到相同的 62 个方法和 162 处调用。清单包含 24 处 `invokedynamic`，另需 16 个接口调用点和 2 张接口分派表。此批尚未编译、链接或执行。

专项测试 667 项、回归测试 3,426 项通过，包含[继承解析](../tests/original_inherited_virtual_batch.py)和[直接调用](../tests/original_entry_call_batch.py)的正反例。

## 从 IOUtil 初始化进入文件映射参数查询（v1216）

三次无账号的 Windows x64 原生服务端启动均越过 `IOUtil.<clinit>`，停在 `FileDispatcherImpl.allocationGranularity0()`。三次启动都只使用 `nogui`，有 1,948 个类就绪、4 个类初始化失败。首个诊断为 52591，退出码为 86。系统初始化完成，游戏 `Main.main` 尚未调用，未创建世界。

- [汇编生成器](../scripts/nio-io-util.py)从原始类、方法和字段布局确认三个静态原生方法。`initIDs()` 复用[文件描述符注册服务](../native/runtime/file_descriptors.asm)。按 [OpenJDK 21 Windows 实现](https://github.com/openjdk/jdk21u/blob/master/src/java.base/windows/native/libnio/ch/IOUtil.c)，`iovMax()` 返回 16，`writevMax()` 返回 `Long.MAX_VALUE`。
- [链接检查](../scripts/nio-io-util-linked.py)核对文件描述符表、三个目标地址、两处静态字段写入和指令顺序。启动程序共有 1,473 个目标文件和 115,852 个栈保护点。没有新增 Java 方法。
- [专项及回归测试](../tests/nio_io_util.py)分别通过 645 项和 3,413 项。另有 24 项隔离用例使用生成的原生入口、测试字段表和实际汇编注册服务，覆盖重复注册、表冲突、重叠字段、异常保留和返回值。三次服务端退出后均无遗留监视器，记录的 43 次原生分配均已释放。
- 已核对下一处原始初始化方法，在 PC 15 查询文件映射粒度，在 PC 21 查询最大直接传输长度。[Windows 参考实现](https://github.com/openjdk/jdk21u/blob/master/src/java.base/windows/native/libnio/ch/FileDispatcherImpl.c)使用系统信息取得映射粒度。实际启动只观察到前一个停点。

## 诊断管理组件与 NIO 初始化（v1215）

三次无账号的 Windows x64 原生服务端启动均已越过 `PlatformMBeanProviderImpl$4.nameToMBeanMap()`，在获取缓冲池信息时停在 `sun.nio.ch.IOUtil.initIDs()`。三次参数均为 `nogui`，退出码均为 86，首个诊断为 52605。系统初始化完成，游戏 `Main.main` 尚未调用，未创建世界。

- 上轮单独翻译的注册入口、静态同步获取方法和构造方法已接入启动程序。[调用计划](../scripts/original-method-call-plan.py)区分同批新增方法和已有方法，核对声明、字节码摘要和调用位置。最终程序中核实了两处同批调用与两处已有目标调用，另核实类监视器的获取、释放和异常路径。这些检查不涵盖诊断管理接口的全部功能。
- 启动程序含 1,472 个目标文件、115,849 个栈保护点和 95,508 个已选原始方法，包含 JDK 与依赖库。[调用测试](../tests/original_method_call_plan.py)新增 6 项。专项测试 637 项、回归测试 3,405 项均通过。三次分别有 1,947、1,948、1,948 个类就绪，退出时监视器计数均为零，记录的 43 次原生内存分配均已释放。
- 外层上下文是 `VM.getBufferPools()`。核对原始字节码和最终程序后，定位到 `IOUtil.<clinit>` 的三个静态调用，依次为 PC 34 的 `initIDs()`、PC 37 的 `iovMax()` 和 PC 43 的 `writevMax()`。本轮只实际观察到第一个停点。
- [OpenJDK 21 的 Windows 实现](https://github.com/openjdk/jdk21u/blob/master/src/java.base/windows/native/libnio/ch/IOUtil.c)在初始化时查找 `FileDescriptor.fd` 和 `handle`。本项目已核对原始类、[布局表](../scripts/file-bootstrap-source.py)与最终程序，两个字段在当前对象载荷内的偏移分别为 32 和 24 字节。后续适配可复用[汇编字段注册服务](../native/runtime/file_descriptors.asm)。

## 从垃圾回收器注册入口进入诊断管理组件（v1214）

三次 Windows x64 原生服务端启动都已越过 `PlatformMBeanProviderImpl$1.nameToMBeanMap()`，随后在 `PlatformMBeanProviderImpl$4.nameToMBeanMap()` 处停止。后者通过 `getDiagnosticMXBean()` 获取 `HotSpotDiagnostic` 对象。三次均使用普通 `nogui` 参数，无需账号，未使用 JVM 或 GraalVM。首个诊断为 131701，退出码为 86，游戏入口尚未调用。

### 原版调用验证

- 本次把上轮单独翻译的 85 字节原方法接入启动程序。新增一个栈帧记录和一个可调用方法，删除该方法原有的诊断入口。程序共有 1,471 个目标文件、115,846 个栈保护点、95,505 个已选原始方法，后者包含 JDK 与库代码。
- [调用计划](../scripts/original-method-call-plan.py)按原始字节码位置匹配 3 处直接调用、7 处接口调用和 1 处虚方法调用，再用[链接检查](../scripts/original-method-steps-linked.py)核对最终程序里的目标地址。即使两次调用使用同一常量池项，也要分别验证。
- 8 处动态调用复用 8 张已链接的分派表，保留并核对全部 10,092 行。表内仍有 4,009 个目标方法未选入本次 Java 代码，不能据此推断全部接收类型可执行。
- [相关测试](../tests/original_method_call_plan.py)覆盖常量池索引、声明、接收类型约束、重复调用和位置缺失。专项测试 631 项、回归测试 3,399 项，均通过。三次启动就绪类数依次为 1,942、1,943、1,942，退出时无遗留监视器。

下一步所需的注册方法、同步获取方法和构造方法均已单独译成汇编。三者共 34 字节、15 个指令位置，21 个外部引用均可解析。它们尚未链接到上述三次启动使用的程序中。

## 从内存管理器查询进入垃圾回收器注册（v1213）

下一处停点对应的方法已单独译成汇编，覆盖全部 85 字节与 34 个指令位置，两次汇编的目标代码一致。还需接入 7 个接口调用点和 1 个虚方法调用点。本轮三次启动使用的程序尚未包含这段新代码。

三次独立的 Windows x64 原生服务端启动均已越过 `MemoryImpl.getMemoryManagers0()`，停在 `PlatformMBeanProviderImpl$1.nameToMBeanMap()`。启动参数只有 `nogui`。系统初始化完成，游戏 `Main.main` 尚未调用，未创建世界。三次均返回 86，首个诊断为 131670，就绪类数依次为 1,942、1,943、1,942。

### 内存管理对象

[原版查询](https://github.com/openjdk/jdk21u/blob/master/src/java.management/share/classes/sun/management/MemoryImpl.java)保留了静态同步和缓存写入。两个查询分别调用[汇编适配器](../scripts/management-memory-beans.py)，通过原有的 `ManagementFactoryHelper` 工厂构造管理对象。当前[汇编堆](../native/runtime/heap.asm)有一个标记清扫回收器和一个堆内存池，对应名称为 `Boom Mark Sweep` 和 `Boom Heap`。池构造时的两个阈值传入 −1，表示当前不支持阈值通知。

适配器先检查返回对象能否赋给目标接口，再分配具有原版类型信息的单元素数组。异常会保留在调用上下文里。两条路径均已[核对链接地址](../scripts/management-memory-linked.py)，本轮直接观察到的启动变化是越过管理器查询。尚未逐项验证池使用量、回收计数和耗时等查询。

### 验证范围

- 新增两个汇编入口，替换两个原生声明的诊断出口。程序共有 1,469 个目标文件、115,845 个栈保护点。本次复用 95,504 个已选原始方法，其中包含 JDK 和库代码。
- [专项测试](../tests/management_memory_beans.py)检查原版缓存分支、构造参数、类型和链接目标。相关测试 625 项，扩展回归 3,393 项，均通过。
- 隔离夹具使用真实汇编堆和类型化数组分配器，替换工厂和类型检查以注入故障。18 次调用覆盖正常和异常分支。保留数组根时元素存活，撤去根后数组和元素均可回收。普通启动使用原版工厂。

## 从操作系统管理组件进入内存管理器查询（v1212）

Windows x64 原生服务端在相同的隔离环境中以 `nogui` 启动三次。三次均越过 `PlatformMBeanProviderImpl$3.nameToMBeanMap()`，随后在 `sun.management.MemoryImpl.getMemoryManagers0()` 处以诊断码 86 退出。系统初始化三阶段均完成，游戏 `Main.main` 尚未调用。未使用账号、JVM 或 GraalVM，未创建世界。

### 本轮接入

- 自研后端把本地 JDK 21 的四个方法译成 x64 汇编，覆盖提供者入口、静态同步的 `getOperatingSystemMXBean()`、`OperatingSystemImpl` 构造方法和类初始化方法。共 52 字节原始 Code、23 个字节码位置。保留 17 行接口分派表和原类对象锁，登记 `psapiLock` 与类初始化失败异常两个引用根。
- [初始化适配器](../scripts/management-os-initializer.py)核对本地类摘要、原始字段、调用点和原生声明，再生成汇编。原版类初始化先创建锁对象，在 PC 10 调用 `initialize0()`。汇编检查管理扩展已加载，通过 Win32 的 [InitOnceExecuteOnce](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-initonceexecuteonce) 发布当前进程伪句柄和临界区。两者的用途参照 [OpenJDK 21 的 Windows 实现](https://github.com/openjdk/jdk21u/blob/master/src/jdk.management/windows/native/libmanagement_ext/OperatingSystemImpl.c)。本轮未实现系统性能计数器采样。
- [链接检查](../scripts/management-os-linked.py)核对原生入口、扩展模块、初始状态和三个 Win32 调用。新程序链接 1,468 个目标文件，新增 2 个，替换 5 个。已核对 7 处原版调用及静态同步方法的类加载、加锁、方法体调用、解锁和异常路径。115,843 个栈保护点通过检查。

### 启动与测试

三次进程各完成 43 次受跟踪的原生分配和 43 次释放，退出时未持有监视器。就绪类数依次为 1,897、1,897、1,898。三次首个诊断均为 52273，目标为方法 132996。保存的上下文指向 `MemoryImpl.<clinit>` 的 PC 36。另从原始字节码和链接地址核对到 `getMemoryManagers()` 的 PC 6 调用 `getMemoryManagers0()`，两处位置分别记录。

[专项测试](../tests/management_os_initializer.py)覆盖声明、调用点和链接目标异常。相关测试 618 项，扩展回归 3,386 项，均通过。独立 Win64 夹具由 8 个线程重复调用 128 次，验证递归进入和跨线程互斥，并在初始化前后各检查 11 个异常输入。该夹具只验证初始化服务。

下一步要让内存管理器查询返回与[汇编堆](../native/runtime/heap.asm)一致的管理对象。已核对管理器与内存池两个查询的调用位置，当前仅确认前者触发实际停点。

## 进入操作系统管理组件注册（v1211）

最终版本的三次无账号原生 `nogui` 运行均越过线程管理组件的初始化，分别有 1,896、1,895、1,896 个类就绪。三次都停在 `PlatformMBeanProviderImpl$3.nameToMBeanMap()` 的诊断入口 131689，以退出码 86 结束。服务端主类仍在初始化，尚未执行 `Main.main()` 或创建世界。

### 从原版方法到管理模块

第一版程序接入了 `PlatformMBeanProviderImpl$2.nameToMBeanMap()` 和 `HotSpotThreadImpl` 构造方法。已核对 17 行接口分派表、同步入口的加锁和解锁、反射构造入口及 5 处方法调用。原始方法选集增至 95,500 个，包含 JDK 和依赖库。

三次运行均在 `ThreadImpl` 构造方法偏移 19 停下，缺少 `isThreadCpuTimeEnabled()`。同一构造方法还会在偏移 32 调用 `isThreadAllocatedMemoryEnabled()`。两个目标都是 `VMManagementImpl` 的原生声明。

第二版程序为这两项查询生成了独立的汇编入口，保留原管理模块的 7 项操作。每次查询都检查模块状态和接收者，再读取运行时启用位与支持位。两者对应的位同时置位才返回真。当前运行时未启用线程计时或内存分配统计。锁竞争监测的查询处理程序也经过独立测试，当前程序没有需要替换的 Java 入口。

[生成和链接验证](../scripts/management-thread-queries.py)覆盖原生声明、分派表、读取地址和能力掩码。[回归用例](../tests/management_thread_queries.py)还会检测入口错配和错误的内存权限。独立汇编测试库验证了 72 组状态组合。609 项专项测试和 3,377 项回归测试通过。两版程序共六次普通启动，每次都释放了记录的 43 次原生内存分配。

### 下一处依赖

注册操作系统管理组件需要 `getOperatingSystemMXBean()` 和 `OperatingSystemImpl` 构造方法。自动分析还发现该类的静态初始化方法依赖原生声明 `OperatingSystemImpl.initialize0()`。当前程序停在组件注册入口，尚未执行这项原生调用。

上述三个 Java 方法和组件的 `nameToMBeanMap()` 已生成汇编，覆盖 52 字节原始代码中的 23 个指令位置。逐方法汇编得到的两份目标文件一致。28 个外部符号中已有 25 个可用，仍需接入类记录、静态字段和 `initialize0()`。这 4 个方法尚未链接进启动程序。

## 进入线程管理组件注册（v1210）

三次无账号原生 `nogui` 启动均完成系统初始化，分别有 1,888、1,888 和 1,889 个类就绪。上轮初始化失败的 `MXBeanMappingFactory` 和 `DefaultMXBeanMappingFactory` 均已就绪。三次均在服务端主类初始化时以诊断码 86 退出，尚未调用 `Main.main()`，没有创建世界。

### 静态引用的读取

原生程序已接入上一轮捕获的 1,030 字节 `LambdaForm$MH`。这是第 126 种动态类模板，新增 8 个槽位，共 1,008 个。每个新槽位包含 `invoke` 和 `<clinit>` 两个方法，共 16 个方法实例。原始方法选集仍为 95,498 个。

核对了 40 个调用点和 8 个接口分派键。[链接验证器](../scripts/lookup-field-native-linked.py)从每个槽位偏移 22 的调用出发，检查接收者约束、分派表、类初始化与异常分支，最后确认 `Unsafe.getReference` 进入汇编静态内存处理程序的操作 9。[回归测试](../tests/lookup_field_native_linked.py)覆盖错误重定位、漏掉调用点、接收者变化和只读约束失效。

本次链接保留 1,387 个目标文件，替换 75 个，新增 2 个。验证了 2,596,128 处重定位。580 项专项测试和 3,370 项回归测试通过。三次普通运行中，每次记录的 43 次原生内存分配均已释放。

### 下一处缺失的原版方法

另做三次只读跟踪。三次都观察到新模板首个槽位和两个映射类已就绪。停下时，`ManagementFactory.lambda$getPlatformMBeanServer$0` 的偏移 1 指向接口方法 `PlatformComponent.nameToMBeanMap()`。诊断记录 131677 对应具体实现 `PlatformMBeanProviderImpl$2.nameToMBeanMap()`，其偏移 15 还需要 `HotSpotThreadImpl` 的构造方法。

自动翻译器已为这两个方法生成汇编，覆盖 39 字节原始代码的 18 个指令位置。逐方法重编译与合并构建得到相同的 4 个过程，18 个外部符号都有实现。这两个方法尚未链接到本轮运行的程序中。

## 进入 MXBean 映射初始化（v1209）

三次无账号原生 `nogui` 运行均有 1,867 个类就绪，比上一版多 26 个。系统初始化完成，进程自然退出，退出码为 70。服务端仍在初始化主类，未调用 `Main.main()`，没有创建世界。

### 类加载器仓库

已链接 `JmxMBeanServer$3.run()` 的两个方法。返回 `Object` 的桥接方法在偏移 1 通过表 643 调用具体实现。具体实现在偏移 7 通过表 659 调用 `getClassLoaderRepository()`。两处调用均核对了原始指令、汇编目标文件、链接后地址和接收者分派。特权操作的分派表保留 661 行。

本次构建保留 1,457 个目标文件，替换 3 个，新增 2 个。累计选入 95,498 个原始方法，包含 JDK 和依赖库。该数字不能用于推算游戏完成百分比。

### 找到第一次失败的位置

另做三次只读跟踪。三次都只观察到一次错误类型 20 的写入，位于 `MethodHandles$Lookup$ClassDefiner.defineClass` 偏移 57，调用 `JavaLangAccess.defineClass`。普通启动与跟踪程序记录的失败类、位置和深度一致。跟踪运行的就绪类计数为 1,867、1,868 和 1,867。

| 初始化失败的类 | 保存的调用位置 | 保存时的深度 |
| --- | --- | --- |
| `DefaultMXBeanMappingFactory` | `defineClass` 偏移 57 | 51 |
| `MXBeanMappingFactory` | `<clinit>` 偏移 0 | 50 |
| `net.minecraft.server.Main` | `ConvertingMethod.<init>` 偏移 9 | 0 |

[来源核对](../scripts/lookup-direct-definition-source.py)会比对两次运行的失败记录和最终退出位置。这样能追溯到实际请求动态类的指令，避免把最外层读取 `MXBeanMappingFactory.DEFAULT` 的操作误判为根因。

### 静态引用字段读取

三份 `LambdaForm$MH` 类文件均为 1,030 字节，逐字节相同，与已安装的 125 个模板均不同。[字段读取检查](../scripts/lookup-field-flow-source.py)现在支持原始方法带有或省略 `ensureInitialized()` 的两种形式。此次原始指令依次调用 `staticBase`、`staticOffset`、`Unsafe.getReference` 和 `checkCast`。读取仍经过已验证的汇编分派，长整数偏移量不计入垃圾回收引用。

候选类的 `invoke` 和 `<clinit>` 各生成 8 个槽位实例，完成两次独立编译和成对汇编。[目标文件检查](../scripts/lookup-typed-call-review.py)核对了 32 处字段读取相关调用及 8 处类数据读取调用。这些候选代码尚未链接进本次运行的程序。

本轮通过 575 项针对性测试和 3,365 项回归测试，两组有重叠。回归集新增 15 项。

## 进入类加载器仓库初始化（v1208）

三次独立的无账号原生 `nogui` 启动都越过了 `preRegister()`，每次有 1,841 个类就绪。新停点是 `JmxMBeanServer$3.run()` 的入口（方法 5562，诊断行 130754）。三次均以退出码 86 结束，服务端主类仍在初始化，`Main.main()` 尚未执行，也没有创建世界。

### 选择和链接回调

[回调选择器](../scripts/original-callback-selection.py)从缺少外部符号或依赖诊断入口的方法开始，沿调用关系排除依赖它们的方法。互相调用的方法只要外部依赖齐备，就能一起保留。[回归测试](../tests/original_callback_selection.py)覆盖了循环依赖、间接缺失、原始字节码变化和目标文件不匹配等情况。

本轮链接了 18 个候选中的 15 个，覆盖 107 字节原始代码和 66 个指令位置，累计选中 95,496 个原始方法，含 JDK 和依赖库。已逐行核对注册前后两张表的全部 40 个接收者记录。14 个入口直接跳转到方法体，另一个同步入口按原始方法标志核对了进入监视器、释放监视器和异常分支。8 个方法句柄入口已就绪，另外 7 个仍需接入所属类的初始化状态。

| 仍保留诊断入口的回调 | 未解析的依赖 |
| --- | --- |
| `MLet.preRegister` | 接口调用、字符串拼接和方法 78550 |
| `Monitor.preRegister` | 接口调用 |
| `HotspotInternal.preRegister` | 静态字段 `boom_s14350_1` |

### 下一次特权调用

三个进程最后记录的位置都是 `AccessController.executePrivileged()` 的偏移 29。这里调用 `PrivilegedAction.run()`。已核对其完整分派表，包括 508 行原始记录和 153 行生成类记录。方法 5562 是返回 `Object` 的桥接方法，转调返回 `ModifiableClassLoaderRepository` 的方法 5561。

两个方法共 16 字节、8 个指令位置，已生成 6 个汇编过程。代码和分派数据各自通过了独立的目标文件比对。新表 643 和复用表 659 覆盖两处虚调用，12 个外部符号均能在当前程序中找到，下一次链接需替换方法 5562 的诊断入口。这两个方法尚未链接执行。

本轮通过 490 项针对性测试和 3,350 项回归测试，两组有重叠。

## 进入注册拦截器（v1207）

三次独立的无账号 `nogui` 启动都越过了上一版的 `registerMBean()` 停点。每次有 1,835 个类就绪。最后记录的位置是 `DefaultMBeanServerInterceptor.preRegister()` 的偏移 15，指令为 `invokeinterface`，常量池索引为 520。诊断行 130804 对应 `MBeanServerDelegateImpl.preRegister()`（方法 5641）。三次都以退出码 86 结束，未执行 `Main.main()`，未创建世界。

### 已链接的代码

依赖分析从 80 个方法扩展到 123 个，第三轮收敛到 125 个。自研编译器重放了 10,433 字节的原始代码和 4,623 个指令位置。新增 92 个普通方法、28 个构造器和 5 个类初始化方法，累计选中 95,481 个原始方法，包含 JDK 和依赖库。

| 检查项 | 结果 |
| --- | --- |
| 原生程序 | 1,459 个目标文件，10 个变更单元，新增 125 处栈保护 |
| 虚方法和接口调用 | 173 个调用点，46 张新表和 49 张复用表，逐行核对 135,585 条记录 |
| 类初始化 | 42 个静态字段，31 个引用字段和 5 个初始化失败对象分别登记为根 |
| 其他元数据 | 42 条异常处理记录、63 个字符串拼接点、10 个类字面量 |
| 方法句柄 | 79 个普通方法入口已就绪。另 13 个实例方法已有直接调用代码，所属类的初始化状态尚未接入，方法句柄入口保持原状 |
| 自动化测试 | 482 项针对性测试和 3,342 项回归测试通过，两组有重叠 |

[接口分派校验](../scripts/original-dispatch-expanded-source.py)现在能处理接口调用解析到 `Object.toString()` 的情况。表 9168 在原有 47,854 行之外还有 5,886 个生成类接收者。校验器按继承关系解析这些接收者，并保留接口自身的表编号和接收者约束。

[原生调用校验](../scripts/original-native-selected-calls.py)按实际编入的方法、字节码偏移和汇编过程核对调用来源。全局记录曾把 `executeDiagnosticCommand` 关联到未选中的方法 7884。本批调用来自方法 7868 的偏移 153。它与 `getDiagnosticCommands`、`getDiagnosticCommandInfo` 仍保留显式诊断入口，三个原生方法均未实现。

### 下一批回调

`MBeanRegistration.preRegister` 和 `postRegister` 各有 20 行接收者记录，分别指向 11 个实现。每组已有 2 个实现入选。其余 18 个实现均已生成汇编并通过两次独立汇编的目标文件比对，覆盖 178 字节和 100 个指令位置。这批代码尚未链接，也未执行。

其中 15 个方法的外部符号已齐备，包括当前停点对应的方法。另 3 个方法还需要补齐 5 个符号，涉及 `MLet`、`Monitor` 和 `HotspotInternal`。这里只确认了注册前的实测停点，注册后的回调按原始字节码提前准备。

## 进入第二个 JMX 回调（v1206）

三次独立的无账号原生 `nogui` 启动都进入了 `JmxMBeanServer$2.run()`。偏移 17 的 `invokeinterface` 调用命中 `DefaultMBeanServerInterceptor.registerMBean()` 的诊断入口（行 130041）。三次分别有 1,826、1,825、1,826 个类就绪，退出码均为 86。服务端主类仍在初始化，`Main.main()` 未执行，没有创建世界。

另六次只读跟踪都复现了同一停点。最后三次在停点读取了全部 46,938 个类描述符。隐藏类槽位以外的 1,778 个就绪类完全一致。变化的 31 个编号都属于 `java.lang.invoke.LambdaForm$MH`，这个类型的就绪数量分别为 40、40、39。尚未确定变化原因。常规报告只保存总数和失败类，无法回溯前三次启动各自的就绪类清单。

本轮链接了第二个回调，覆盖 25 字节原始代码和 11 个指令位置。累计选中 95,356 个原始方法，包含 JDK 和依赖库。已核对特权异常回调的 136 行分派记录，以及注册接口的 4 个接收者和 3 个方法。当前程序仍保留这 3 个方法的诊断入口。

### 下一批汇编

[接口实现选择器](../scripts/original-retained-interface-replay.py)把实测命中的方法排在首位，保留完整接收者表，合并继承同一实现的接收者。每次展开依赖都会重新核对类文件和方法字节码的哈希。已选方法不会重复编译，原生声明单独记录。

从 41 个初始方法和 176 处调用出发，两轮选择分别得到 46 和 80 个方法。80 个方法均已生成 x64 汇编，通过独立汇编的目标文件比对，覆盖 5,552 字节原始代码和 2,565 个指令位置。它们尚未链接或执行。仍有 25 个分派目标待展开，单方法目标文件引用的 171 个待绑定符号分为以下几类。

| 依赖 | 数量 |
| --- | --- |
| 虚调用和接口调用 | 65 和 51 |
| `invokedynamic` 调用 | 25 |
| 类状态和静态字段 | 4 和 23 |
| JDK 原生方法 | 3 |

原始字节码确认，`DiagnosticCommandImpl.getMBeanInfo()` 在偏移 30 和 36 调用 `getDiagnosticCommands()` 和 `getDiagnosticCommandInfo()`。内部类 `Wrapper.execute()` 在偏移 35 和 109 调用 `executeDiagnosticCommand()`。这些原生声明仍需适配，本轮启动未验证其执行。

回归测试 3,332 项通过，含 9 项新增测试。另跑的 472 项专项测试与回归集有重叠。

## 通过首个 JMX 回调（v1205）

三次独立的原生 `nogui` 启动均通过 `JmxMBeanServer$1.run()`，随后停在 `JmxMBeanServer$2.run()Ljava/lang/Object;` 的诊断入口。三次退出码均为 86，每次有 1,825 个类就绪。服务端主类仍未完成初始化，`Main.main()` 没有执行，未创建世界。

另外三次只读跟踪均重现了第 130753 行诊断。两个回调都位于 `AccessController.executePrivileged()` 的字节码偏移 29，但属于不同重载。首个回调使用 `PrivilegedAction`，第二个使用 `PrivilegedExceptionAction`。在本轮可执行文件中分别核对了两张分派表的 661 行和 136 行。第二个回调的原始字节码在偏移 17 调用 `MBeanServer.registerMBean()`，本轮尚未执行这条调用。

| 项目 | 结果 |
| --- | --- |
| 原始方法 | 新增 11 个，覆盖 3,508 字节原始代码和 2,159 个指令位置。累计选中 95,355 个方法，包含 JDK 和依赖库 |
| 接口与虚调用 | 核对 4 个新增调用点和 4 张表的 8 行，保留已有接收者 |
| 字符串拼接 | [链接检查器](../scripts/original-concat-linked.py)核对了 `MBeanPermission.getMask()` 的拼接数据、20 个 UTF-16 码元和参数顺序，并检查汇编调用传给 `boom_java_concat` 的数据地址。未主动触发权限错误分支 |
| 回归 | 3,323 项通过，含 7 项新增检查。另跑的 428 项专项测试与回归集有重叠 |

第二个回调已经单独生成汇编。合并后的方法入口、方法体和调用适配代码通过了目标文件比对，尚未链接进本轮启动程序。既有的 `registerMBean()` 接口表保留了 4 个接收者，分别指向 3 个实现（5226、5512、6122）。逐项检查目标文件后确认，这 3 个实现目前都只有诊断入口。

## 进入 JMX 服务器初始化（v1204）

三次独立的无账号 `nogui` 启动都通过了此前缺失的 `MBeanServerBuilder.newMBeanServer()` 入口。初始化过程中，JDK 在 `AccessController.executePrivileged()` 的字节码偏移 29 调用 `PrivilegedAction.run()`。诊断行 130752 指向 `JmxMBeanServer$1.run()Ljava/lang/Object;`，该方法尚未链接。三次退出码均为 86，均有 1,822 个类就绪。Minecraft 服务端主类仍在初始化，`Main.main()` 未执行，没有创建世界。

另外三次只读跟踪与正常启动一致。首次写入诊断时，`ClassLoaderRepositorySupport`、`MBeanInstantiator` 和 `JmxMBeanServer$1` 已完成类初始化。所有运行均使用项目隔离目录和原生汇编运行时，无需账号或 JVM。

### 本轮链接与验证

| 项目 | 结果 |
| --- | --- |
| 原始方法 | 新增 20 个，覆盖 832 字节原始代码和 426 个指令位置。已选方法共 95,344 个，包含 JDK 和依赖库 |
| 调用与异常 | 核对 9 个调用点、8 张分派表的 2,415 行和 11 个构造入口。`initialize()` 中保护区间为 `[18, 30)` 的两条记录仍先匹配 `SecurityException`、再匹配 `Exception` |
| 类状态 | 新增两个静态引用字段和两个类初始化异常引用，均已登记为 GC 根 |
| 回归 | 3,316 项通过。另跑的 421 项专项测试与回归集有重叠 |

### 编译前补齐依赖

[原始方法编译入口](../scripts/original-entry-replay.py)现在可以接收[依赖选择器](../scripts/original-entry-closure.py)，先反复检查新出现的虚调用目标和构造方法，再一次性提交编译请求。入口方法排在首位，原始类和方法字节码的摘要必须一致。缺少接口实现或超出方法上限时，编译器不会收到不完整的请求。

用上一版的 15 个请求复跑，第一轮找到了两个静态初始化方法和仍需翻译的 `addClassLoader()`。第二轮补齐该方法及它依赖的 `add()` 和构造方法。所得 20 个方法与本轮已链接清单一致。

[接口分派检查器](../scripts/original-dispatch-expanded-source.py)也能还原捕获引用的隐藏 Lambda。它按原始定义核对宿主类、接口和方法字节码，并逐个检查隐藏类的独立方法编号。当前 `PrivilegedAction.run()` 表有 508 行原始记录和 153 行生成记录，其中 32 行来自 4 份捕获类定义。已逐行核对可执行文件中的 661 个接收类、错误码和目标地址。

### 下一批尚未链接

从新停点选出的 11 个方法包括 `run()` 的桥接方法与实现、类加载器仓库访问和 `MBeanPermission` 的权限解析。它们覆盖 3,508 字节原始代码和 2,159 个指令位置。逐方法与合并生成的汇编已比对，4 个虚调用入口和 1 个字符串拼接入口均有对应代码和数据。与当前程序对照后，73 个外部符号均可解析。仍需替换两个诊断入口，更新构造方法、调用目录及栈信息，重新链接并运行验证。

## 创建委托对象后调用服务器工厂方法（v1203）

三次独立的无账号 `nogui` 启动都通过了 `newMBeanServerDelegate()` 和随后的非空检查。在 `MBeanServerFactory.newMBeanServer(String)` 中，停点从字节码偏移 14 移到 40。诊断行 131452 对应 `MBeanServerBuilder.newMBeanServer(String, MBeanServer, MBeanServerDelegate)`。这里的服务器是 JDK 管理组件，Minecraft 的 `Main.main()` 尚未执行。

| 检查项 | 结果 |
| --- | --- |
| 新增原始方法 | 两个工厂方法、一个构造方法和一个静态初始化方法，均已链接 |
| 静态引用 | 两个数组字段与一个类初始化异常引用已登记为 GC 根 |
| 已选原始方法 | 95,324 个，包含 JDK 和依赖库 |
| 已就绪的类 | 1,821、1,821、1,820 |
| 退出状态 | 三次退出码均为 86，只有服务端主类初始化失败 |

额外三次只读跟踪都确认委托实现类、它的父类和 `JmxMBeanServer` 已完成类初始化。跟踪报告与正常启动一致，未访问账号文件。

### 通过接口调用 getClass

`JmxMBeanServer.initialize()` 在偏移 111 通过 `MBeanServer` 接口调用 `getClass()`。[依赖选择器](../scripts/original-entry-call-batch.py)现在会确认接口身份、调用参数和引导类加载器中 `Object.getClass()` 的声明，再决定是否需要分派表。[接口检查](../scripts/original-retained-interface-batch.py)会重新核对原始字节码，防止错误标记跳过正常分派。

生成的汇编先检查接收对象是否为空，再调用 [Object.getClass 的原生入口](../src/compiler/batch_classes.rs)。已在当前可执行文件中核对该入口使用的类对象池和汇编运行时查询操作。其余 7 处接口调用仍按原始接收类表处理。

自动翻译器由这次停点选出了 15 个方法，覆盖 655 字节的原始代码和 326 个指令位置。逐方法汇编比对通过。134 个外部符号中还有 9 个需要接入，包括 6 个分派入口、2 个类记录和 1 个静态字段。这批代码尚未链接或运行。

3,306 项回归测试通过，包含 4 项新增的 [getClass 测试](../tests/original_retained_interface_batch.py)。另跑的 303 项专项测试与回归集有重叠。

## 启动结果（v1202）

三次独立的 Windows x64 `nogui` 启动都通过了 [上次的构造方法停点](INTERFACE_TEMPLATE_LAUNCH.md)。原版服务端在初始化主类时开始创建 JMX 委托对象，随后以退出码 86 结束。三次都没有调用 `Main.main()`，也没有创建世界。

| 检查项 | 结果 |
| --- | --- |
| 已链接的构造方法 | `javax.management` 中 8 个无参构造方法，含 `MBeanServerBuilder()` |
| 实际启动 | 就绪类数依次为 1,788、1,789、1,788，三次均只有服务端主类初始化失败 |
| 失败位置 | `MBeanServerFactory.newMBeanServer(String)` 的字节码偏移 14 |
| 缺失的目标 | 诊断行 131451 指向 `MBeanServerBuilder.newMBeanServerDelegate()` |

三次额外的只读跟踪与正常启动报告一致。写入诊断时，Log4j 和 `MBeanServerBuilder` 都已完成类初始化。其余七个构造方法只验证了链接结果。所有运行均使用隔离目录，无需账号，未启动 JVM。

链接后核对了 8 个构造方法的分派记录、汇编入口和栈展开信息。重新检查的 4,701 个接口分派入口和 8 个接口签名均通过。当前镜像包含 95,320 个已选原始方法，这个数量包含 JDK 和依赖库，不能用来估算可玩进度。

## 自动翻译如何处理这次停点

[启动诊断解析器](../scripts/original-entry-next-batch.py)现在可以处理服务端主类初始化期间的源码诊断。它会核对 System 初始化、主类加载器、失败位置和进程报告。初始化前后的记录不能混用。此处调用方已有汇编代码，诊断行标出的目标才需要翻译。

解析器据此选出 `MBeanServerBuilder` 和 `JmxMBeanServer` 的两个同名工厂方法，以及 `MBeanServerDelegateImpl` 构造方法。[调用解析器](../scripts/original-entry-call-batch.py)确认接收类为 `final`，且直接父类声明了公开的 `getNotificationInfo()` 实例方法。生成的汇编在构造方法偏移 19 处直接调用了已选中的父类方法。可重写的接收类仍走原有分派流程。

这三个方法的 41 字节原始代码覆盖 21 个指令位置。首次汇编后有两个外部符号尚未解析，分别对应委托实现类的类记录和 `attributeInfos` 字段。依赖选择器又找到了该类 187 字节的静态初始化方法，它负责构造 `attributeNames` 和 `attributeInfos` 两个数组。

加入静态初始化方法后，四个方法共覆盖 140 个字节码指令位置。逐方法翻译与合并生成的 8 个汇编过程核对一致。合并目标文件引用了 48 个外部符号，当前程序可以提供其中 45 个。下一次链接需要增加委托实现类的类记录和两个静态引用字段，并接入初始化及垃圾回收流程。四个方法尚未链接或执行。

3,302 项回归测试通过，其中 8 项新增用例覆盖[初始化诊断](../tests/original_entry_next_batch.py)和[继承调用](../tests/original_entry_call_batch.py)。另跑的 173 项专项测试与回归集有重叠。
