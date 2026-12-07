# 原版 SHA 批量接入与 VarHandle 读取停点

本轮将 50 个原版 Java 方法接入自研字节码到汇编执行图。实际原版入口已越过上一轮 `SHA.<init>()V`，进入 `ByteArrayAccess.b2iBig64`，当前停在其中的 `VarHandle.get` 调用适配。

**完整原版游戏、世界创建、Vulkan 游戏画面和游戏内多核/GPU/内存优化仍未完成。完整 SHA 摘要结果及 DRBG 随机字节生成也尚未验证完成。**

## 本轮代码与运行时数据

来源检查覆盖 SHA、SHA-2、SHA-224、SHA-256、DigestBase、ByteArrayAccess、HashDrbg 和 AbstractHashDrbg 八个类。先选择其中 43 个尚未接入的普通方法，再根据构造器目录补入两个字节序辅助类构造器；类初始化方法由原版依赖规则自动选择。

最终新增 50 个原版方法、121 个汇编函数，包含构造、重置、分块压缩、摘要写出、克隆和字节序转换等原版实现。SHA 计算继续使用原版 Java Code 翻译的汇编；本轮没有用系统摘要 API 替换它。接入代码不等于已验证完整算法结果。

同时接入：

- 五个原版类状态：`ByteArrayAccess$BE`、`ByteArrayAccess$LE`、`SHA2`、`SHA2$SHA224`、`SHA2$SHA256`。
- 七个静态引用字段、两个静态标量字段；加上类失败引用，共新增 12 个根单元，原版静态根总数为 72,930。
- 19 处分派位置、四张完整分派表、三份异常处理数据和两个数组克隆入口。
- 两个已补齐构造器的旧诊断入口被移除；其余 42,468 个构造器诊断源码保持不变。这个数量不是实际启动必经方法数。
- 原版可见栈帧记录增加 50 条至 90,708，完整 Trace 元数据保持 518,979 条；二者均不是执行覆盖率。

没有新增命名空间 ID、隐藏类模板或 Java native 实现。上一轮汇编 Windows 熵源继续保留，其原生测试与实际自检返回回执保持上一轮的验证范围。

## Class 字面量与未实现调用的处理

新增四处 `[I`、`[J` Class 字面量调用，复用当前 Class 运行时已有入口。新增来源检查逐一核对原版常量池、调用指令、Code 摘要、类型 ID 和保留的完整汇编过程；八项拒绝检查通过。当前 PE 又验证了四处类型立即数、Class 池地址及对应 Class 行，未生成替代 Class 元数据。

另外四处 `VarHandle.get/set` 尚未接入。本轮增加独立的诊断来源检查，核对真实 `public final varargs native` 声明、`PolymorphicSignature` 注解、调用描述符、缓存绑定和原版指令。九项拒绝检查及完整诊断追加逆向检查通过。原有仅处理 invokedynamic 的来源检查保持原样，并继续拒绝这些调用。

这些适配缺口仍是明确的开发诊断，没有伪造访问结果、实现声明或 Java 异常。已有的普通字节数组视图 GET 来源模块可识别 CP 22、29 两个候选位置；识别候选不等于接入运行时。

## 实际启动验证

实际链接图由 558 个对象增加至 561 个：替换五个、新增三个、保留 553 个。八个变更对象通过实际/规范汇编的完整 COFF 比较。PE 逐段核对覆盖八个变更对象及八个保留对象，共 16 个；其余引用目标另行核对，未声称对全部 561 个对象重新逐段验证。

本轮只增加一个用于观察的 PE 导出锚点，保留全部 50 个方法代码，避免为所有批量选择入口重复消耗 PE 导出名额。

隔离目录中的实际原版入口自然退出 86，未超时。Main 初始化/调用/返回标记为 `1/1/0`，清理标记为 7，原生错误码为 0，退出后持有监视器数为 0；严格报告检查通过。退出仍然表示命中明确诊断，不是完整游戏启动成功。

| 当前实际停点 | 结果 |
| --- | --- |
| 原版调用者 | `sun/security/provider/ByteArrayAccess.b2iBig64([BI[I)V`，UID 141191 |
| 首次 Context | kind 45057，PC 7，深度 24，pending 0 |
| 原版指令 | CP 22，`invokevirtual`，`VarHandle.get([BI)I` |
| 实际诊断 | `boom_batch_call_15379_22_182`，行 138327，类别 3 |
| 声明目标 | `java/lang/invoke/VarHandle.get(Object[])Object`，UID 47574；无 Java Code |
| 退出时父层 Context | UID 141165，PC 87；与首次观察为同一诊断行 |

硬件观察只改变调试寄存器，没有改写机器码、Context 或 Java 数据。下一步接入普通字节数组视图 GET 的真实调用适配，保留接收者类型、字节序、索引边界和原版目标方法验证；随后补 SET 并校验摘要结果。

## 本机回执

必要输入和回执保留在忽略目录 `.boom/sha-digest-batch-v794-a`，不提交生成物。

| 回执 | SHA-256 |
| --- | --- |
| `original-code-b/verification.json` | `a2d3201487d41a3b473e5ae25f67f44f36022d52583a2beb643065835590973f` |
| `components-source-c/verification.json` | `f94a6602ae4eaae70458e15eca68cdad3e40a4004c40f556084f813dffd5c505` |
| `literal-tests-a/verification.json` | `7425752a434af61428829c65a8391b8ec24e5c92adf2925abf6d22f4dc98ed21` |
| `protocol-tests-b/verification.json` | `8367c71e8dec5161f1f5a4d02cfe4e3379a0afbfdab129864ca2d85ffce6b191` |
| `image-a/verification.json` | `31fe2cc427e133bcae4227ef29ceadc7629dc841713d69570998329de9079313` |
| `PE-a/verification.json` | `50b918689b907191f4fe251bd578151dc84f6e2b682c14746cd36483d61f5998` |
| `run-a/strict-reports.json` | `5a645c7abda79a85a6d3ac86ce8644af69ed6d1ae85f7e4e2aedd20c7f92a32f` |
| `next-source-stop-a.json` | `1d2efbeb52eb5c2c45117de8575668bf1bb48c3e943573081abfd9db1a05e3c6` |

旧产物删除此前被自动审批以 `blocked by policy` 拒绝，本轮没有重试该删除或声称回收空间。

前一轮：[汇编 Windows 熵源](WINDOWS_ENTROPY_STARTUP.md)。
