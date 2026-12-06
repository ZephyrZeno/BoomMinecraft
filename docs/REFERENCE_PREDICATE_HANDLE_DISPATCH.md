# 引用参数布尔谓词汇编后端

2026-12-07：本批已接入并实际运行包含 541 个对象的汇编映像，越过 `aya.<clinit>` 的工厂停点。当前首次实际缺项是 `sun.security.provider.DRBG` 的类初始化状态。完整原版、世界创建、客户端界面、Vulkan 游戏渲染及游戏内性能优化尚未完成。前一轮范围见[整数谓词工厂验证](INT_PREDICATE_HANDLE_DISPATCH.md)。

## 实现范围

针对上一轮实际停止处 `aya.<clinit>` 的 CP 179，新增独立的静态引用谓词规则。SAM 参数和捕获值均为引用，原始静态实现返回精确的 `boolean`；保留原始引用转换、私有目标访问、模块和加载器边界，不引入装箱或数值转换。

当前实际诊断清单中有 187 个符合规则的调用点、291 个原始调用指令。它们生成 187 个类、561 个方法及 17 个引用字段。原有编号和生成类前缀保持不变。原始依赖选择另纳入 219 个 Java 方法、694 个原始函数及三个原始类状态，所有代码均从锁定输入重放。

来源规则保留声明于 SAM 接口中的 `<clinit>` 身份，并按真实状态记录核对初始化方法编号、Code 摘要和初始化包装入口。该记录不表示提前初始化所有接口：生成类仍按原始父类、默认方法接口和静态目标声明类的初始化规则运行。

汇编继续使用原始静态方法的正常入口、完整 Context 检查、首个错误保留和实际 Class PC 映射。布尔返回取低位，引用参数按原值及来源要求转换。未将活动帧或并发 GC 纳入新能力。

## 已验证范围

| 检查 | 当前结果与范围 |
| --- | --- |
| 原始来源与生成 Class | 187 个类；九项伪造、遗漏和错误返回拒绝检查通过 |
| 原始调用绑定 | 187 个目标；16 项目标、Class 状态及 `<clinit>` 绑定拒绝检查通过 |
| 受控原生执行 | 19,085 项通过，覆盖全部 187 处、布尔返回位、引用参数、空引用、捕获布局及错误清理 |
| 开发 JDK 对照 | `aya` 原始私有静态方法与生成 Class 的六项比较通过；校验宿主和生成 Class 摘要、加载器、模块及 nest 身份 |
| 初始化依赖 | 187 个生成类所需的 120 个原始类状态已核对，无缺项 |
| 继承解析 | 2,441 个实际解析与闭合图拒绝检查通过；本批没有额外父接口默认方法用例，不计作覆盖该形状 |
| 保留整数捕获字段 | 四个既有类的独立 Class 与布局重放、五项拒绝检查通过 |

受控原生测试中的原始业务目标、堆及跟踪服务是明确声明的汇编夹具，不证明完整原版业务执行。开发 JDK 对照不属于交付运行时，也不作为原版启动成功证据。

合并元数据时发现原字段读取器尚不认识前一批整数谓词规则。新增独立适配器，重新核对保留 Class、Code、字段声明、引用前缀与整数宽度；没有将旧规则改名为原始 primitive 规则，也没有改写已发布的读取器。

## 完整调用表与原版状态接入

运行时覆盖检查发现 19 个新回调缺少当前映像中的接口表。新增[原版 SAM 调用表投影](../scripts/normal-lambda-original-sam-tables-source.py)，从锁定的原版索引和缓存汇编中接入五张既有表，独立按原始 Class 重放全部接收类选择。保留原来的 11 条接收类记录，包括错误项；其中两处回调实现非公开接口，没有修改原始访问权限或声称新增 Java 调用者。

[调用表测试](../tests/normal_lambda_original_sam_tables_source.py)通过完整重放及五项重复所有者、错误覆盖、删除接收类、替换目标和篡改错误项检查。此前的 113 张编译器声明表也按完整的 6,075 个派生候选重新核对，原对象字节不变。本批 187 个 SAM 全部由原版调用表覆盖。

原版依赖合并加入三个类状态和八个引用静态字段，物理普通根从 34,114 增至 34,125，保留已有字段索引和存储地址。完整根消费者包含 87 段，其中 77 段为选入的提供者根，共 54,149 个槽位。新增 219 条原版可见堆栈记录，原版记录合计 90,599 条；生成类的密集堆栈元数据另行保留。

完整调用表仍包含 131 个尚未选入的原版目标：原始 Code 和操作数来源核对通过，运行时继续保留明确的未实现诊断。另有一个新发现的 `azb` CP 124 工厂通过现有引用谓词来源规则检查，但尚未接入。本次实际停点是 DRBG 状态，未把来源预扫描当作执行结果。

## 实际映像与运行

- 19 组运行时及 38 组消费端完成接线；签名覆盖 293 个完整键，保留 413 次实际汇编规范化调用的独立回执。
- 完整映像包含 541 个对象：替换 60 个、新增三个、保留 478 个；259 个有效元数据所有者均属于实际链接对象。
- PE 核对覆盖全部 63 个变更对象和三个补充保留对象，检查机器码、重定位、初始 BSS、展开信息及完整命名依赖；没有声称逐一物化所有 541 个对象。
- 无调试运行自然退出，未超时。System 三阶段完成，Main 标记为 `[1,1,0]`，资源清理标记为 7、原生错误为零、残留监视器为零。
- 仅使用硬件调试寄存器的独立观察捕获了 `aya` 工厂返回：生成类 115840、工厂方法 548211、零捕获字段，Context 无错误或待处理异常。未写入 Context、Java 对象或代码。本次未观察到其 SAM 返回，受控测试与 JDK 对照仍保留各自范围。

首次实际诊断是原版类 15387 的 `boom_batch_initialize_15387`，对应 `sun.security.provider.DRBG`，原输入无 `<clinit>`。该状态尚未选入。首次 Context 保留在 `ConcurrentHashMap.get` 的方法 67878、PC 73；该指令是 `Object.equals` 调用，未把调用者 PC 误记成 DRBG 的方法或推测具体虚调用接收者。

本轮清理两个确认无引用的链接副产物，删除逻辑大小 22,072,979 字节。源码、原版输入、存档、回执、EXE 及所有实际链接对象保留。

## 接入与回执

- [来源规则](../scripts/normal-lambda-reference-predicate-source.py)、[汇编后端](../scripts/normal-lambda-reference-predicate-assembly.py)、[元数据](../scripts/normal-lambda-reference-predicate-runtime-source.py)、[保留字段适配](../scripts/normal-lambda-retained-int-predicate-fields-source.py)。
- [来源检查](../tests/normal_lambda_reference_predicate_source.py)、[绑定检查](../tests/normal_lambda_reference_predicate_binding_source.py)、[受控原生检查](../tests/normal_lambda_reference_predicate_native.py)、[开发 JDK 对照](../tests/normal_lambda_reference_predicate_jdk.py)。
- [完整诊断追加检查](../tests/original_selected_protocol_append_source.py)保留原始调用者 Code、混合诊断追加及完整来源逆变换检查；仅把“调用者 Code 已选入”的明确注解与基础事实分开核对。
- 本地回执位于忽略目录 `.boom/reference-predicate-v784-a/`：组件检查见 `source-tests-a`、`binding-tests-a`、`native-tests-a`、`jdk-reference-a`、`initialization-tests-a`、`inherited-tests-a`、`retained-field-tests-a`；物理及实际运行见 `image-a`、`PE-a`、`run-a/strict-reports.json`、`capture-factory-a`、`capture-sam-a`、`frontier-a`、`next-source-stop-a.json` 和 `context-current/handoff.json`。

下一步继续接入 DRBG 的原版状态和真实依赖。当前结果不代表世界、客户端、Vulkan 游戏渲染或游戏内多核优化完成。
