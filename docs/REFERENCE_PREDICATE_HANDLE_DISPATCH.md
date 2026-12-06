# 引用参数布尔谓词汇编后端

2026-12-07：本页记录已验证的编译扩展。当前实际原版入口仍以[整数谓词工厂验证](INT_PREDICATE_HANDLE_DISPATCH.md)的 538 对象映像为准；本批完整映像接入正在进行，完整游戏与游戏内性能优化尚未完成。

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

## 接入与回执

- [来源规则](../scripts/normal-lambda-reference-predicate-source.py)、[汇编后端](../scripts/normal-lambda-reference-predicate-assembly.py)、[元数据](../scripts/normal-lambda-reference-predicate-runtime-source.py)、[保留字段适配](../scripts/normal-lambda-retained-int-predicate-fields-source.py)。
- [来源检查](../tests/normal_lambda_reference_predicate_source.py)、[绑定检查](../tests/normal_lambda_reference_predicate_binding_source.py)、[受控原生检查](../tests/normal_lambda_reference_predicate_native.py)、[开发 JDK 对照](../tests/normal_lambda_reference_predicate_jdk.py)。
- 本地回执位于忽略目录 `.boom/reference-predicate-v784-a/`：`source-tests-a`、`binding-tests-a`、`native-tests-a`、`jdk-reference-a`、`initialization-tests-a`、`inherited-tests-a` 和 `retained-field-tests-a`。

后续需完成运行时及完整调用表合并、物理映像校验和实际入口执行。当前组件结果不代表已越过 `aya` 停止点，也不代表世界、客户端、Vulkan 或游戏内多核优化完成。
