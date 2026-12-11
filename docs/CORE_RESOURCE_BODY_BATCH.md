# 原始区域资源方法批次与真实执行（v911）

## 当前结论

5 个基础 `getContents()[[Ljava/lang/Object;` 方法已通过自研后端生成真实汇编，接入 881 对象实际图。
原版调用链中的中文和基础 FormatData 均已观察到正常返回，不再仅凭翻译、探针或类初始化推断执行。
**System 111 / Main 000，完整原版、客户端、世界、汇编 Vulkan 和游戏内性能验收仍未完成。**

## 批量来源与编译

[来源工具](../scripts/original-resource-body-source.py)扫描明确的加载器、原始模块和资源包范围。
本批范围为 bootstrap / java.base 下的 `sun/text/resources` 与 `sun/util/resources`。
每个候选及其祖先重新读取锁定原始 Class，核对摘要、版本、声明、方法槽、Code 和 ResourceBundle 继承。
已选中方法也核对原始身份；遗漏类状态会明确记录，不通过默默删除候选制造完整闭包。

工具不改写方法体、不限制为固定指令模板、不分配 ID，也不授予编译或 VM 执行资格。
平台资源必须明确扩展加载器范围；普通编译、支持表、机器绑定和真实入口仍是独立步骤。

| 原始 UID | 原始类 | Code 字节 |
| --- | --- | ---: |
| 149211 | `sun/text/resources/BreakIteratorInfo` | 90 |
| 149215 | `sun/text/resources/CollationData` | 22 |
| 149227 | `sun/text/resources/cldr/FormatData` | 17530 |
| 149229 | `sun/text/resources/cldr/FormatData_en` | 10670 |
| 149231 | `sun/text/resources/cldr/FormatData_en_US_POSIX` | 138 |

合计 28450 字节 Code。当前 448 输入的原版重放工具独立运行两次；完整原始 Class/Code/PC、
缓存过程与 actual/canonical 汇编一致。10 个原始 entry/body 过程和三个支持单元共 8 次独立汇编通过。
已有普通调用目标行仅提升这五项就绪状态，STE 增加五项，仅退休对应五个规范诊断入口。
原版方法选择 93187 → 93192，STE 95535 → 95540；名义 ID、类状态和静态根容量未扩张。

## 物理绑定与真实返回

- 4 个变更对象完成完整 COFF/PE、初始状态、展开信息和命名重定位闭包核对；877 个旧对象保留。
  389 个旧 Java 符号对象中，388 个保持原字节；另一个诊断对象只退休五个已提供入口。
- 定义目录仍为 1099 行，JRT 仍为两个平台类；注册表和 epoch 保持。有限查询按当前选择重新核对，
  输出数据与实际保留对象完全一致，没有通过削弱“命名空间扩展必须使用新 epoch”的规则过关。
- 普通运行与完整 VM 报告回归通过，14 个具名代理保持；自然诊断退出 70、清理标志 7、native error 0。
- 另一个只读进程在两个原始方法的精确 native `ret` 前使用硬件执行断点，观察干净 Context 和非空堆结果：
  `FormatData_zh`（UID171932）658 行，基础 `FormatData`（UID149227）657 行。
  实际 RTYP 类型为 `Object[][]`，行数与原始 Code 中外层数组分配一致；不声称逐个结果元素都已比对。
  未插入测试调用，未写 Context、Java 对象、代码或定义状态；仅改变并恢复调试寄存器。
- 前轮三个资源类和依赖仍保持真实 E1 提交与初始化。其他三个新方法未单独观察返回，不扩大执行范围。

新增来源工具有 12 个单元测试；连同既有来源回归和资源构造案例，共 137 项通过。
既有生成代码工具的整体输出等价性仍未声称得到验证；本批只重新发射普通原版 Code，旧对象保留其历史来源。

## 下一真实边界

下一首错在 `boom_class_bytes_match`，不是 Context 中已选中的调用者 UID50646/PC122 缺少方法体。
首错进程实际 2852 字节输入重新读取后，与独立干净 `defineClass1` 请求的 Classfile 摘要一致：

- 名称 `jdk/proxy2/$Proxy14`，父类 `java/lang/reflect/Proxy`。
- 接口 `org/apache/logging/log4j/core/config/plugins/validation/constraints/Required`。
- 实际应用加载器 2、已发布模块 66 `jdk.proxy2`，原始 NULL PD 请求与模块/包归属核对通过。
- 8 个原始方法、5 个静态 Method 字段；当前 14 项具名来源中尚无该类，尚未编译或定义它。

后续使用既有普通代理准备器、自研后端及完整命名空间/定义流程推进，不手写代理替身或绕过匹配器。
回执和必要生成物保留在忽略的 `.boom/core-resource-body-v911-a`；不提交原版输入、运行文件或临时脚本。
