# NULL 加载器的原生类定义路径

本轮扩展 `ClassLoader.defineClass1` 的汇编服务，使原版传入的 NULL 加载器作为引导加载器身份 0 继续执行完整字节匹配。原版 `jdk.proxy1.$Proxy0` 已实际走到匹配器，仍因生成类尚未进入编译和准入目录而明确报错。完整原版启动、世界、客户端、Vulkan 和游戏内性能优化均未完成。

## 运行时边界

[汇编实现](../native/providers/class_define_builtin.asm.inc)核对规范引导加载器根仍为 NULL；这条分支不初始化 Java `ClassLoaders`，也不向其写入对象。既有非空平台/应用加载器仍须通过实际单例身份校验。原始 byte[]、偏移、长度和加载器键继续交给原有精确匹配器，后续仍须检查名称、定义行、模块、依赖、保护域和定义事务。

原生入口新增独立策略 4，用于将来经完整来源验证的可执行引导加载器类。策略 0 继续表示仅供依赖使用的原始引导类；策略 2/3 仍属于已有受信 VM 接口路径，均不会因 NULL 参数而自动获准。**本轮没有新增策略 4 的数据行，也没有把代理类标为已定义。**

定义事务区分原来的 VM 根入口、原生 NULL 加载器入口和非空加载器入口。原生引导加载器路径要求读出的规范保护域与原始参数精确相同，包括 NULL；非空加载器仍要求非空保护域。只有非空加载器调用原版 `addClass`，引导类通过已有规范 JCLS 根区保留。既有预留、提交、失败回滚和错误传播检查继续执行。

[来源变换工具](../scripts/class-define-bootstrap-loader-source.py)对完整编译单元逐项保存可逆修改，并核对实际函数与正式汇编源码一致。[ABI 说明](../native-config/class-define-builtin-abi.json)记录新分支和策略；编译工具不能凭新策略编号跳过 Code、TYPE、成员、模块或依赖的来源证明。

## 验证范围

- [来源测试](../tests/class_define_bootstrap_loader_source.py)：8 项，检查完整逆变换、边界缺失/重复的拒绝、策略隔离，以及原有 VM 入口保持不变。
- [汇编分支测试](../tests/class_define_bootstrap_loader_native.py)：9 项，执行实际保护域/保留分支的汇编片段，覆盖 NULL、精确/不一致的保护域、非空回调参数及回调 pending Throwable 传播。这里使用不透明测试指针和计数回调，仅证明分支协议，不代表托管对象、原版 Java `addClass` 或完整类定义成功。
- 实际图替换一个非元数据对象，仍为 596 个对象和 316 个元数据所有者。配对汇编和完整 COFF 比较通过；当前 PE 核对变化服务、保留入口及四个模块/容量对象，共六个完整对象和命名重定位闭包。另核对实际匹配器和定义数据两个对象，共八个不同对象；未宣称全部 596 个对象重新完成来源审计。

## 原版实际观测与下一步

调试观测先定位原生引导加载器分支，再捕获该分支调用字节匹配器的参数：加载器为 NULL、键为 0，类名为 `jdk.proxy1.$Proxy0`，原始 2842 字节与上一轮捕获的实际生成类文件逐字节相同，Context 和 pending Throwable 均为空。没有修改 Java 数据、Context、指令或通用寄存器；只设置硬件调试寄存器。早期观测误捕获前面的正常非空加载器定义，随后改为只在引导加载器分支布置目标观测；失败记录没有作为成功证据。

当前实际匹配目录有 1071 项，其完整行表和 3589504 字节的类数据均与锁定来源及 PE 一致，目标代理类字节确实不在其中。实际 Context 20 首次写入来自汇编匹配器内偏移 737；最终 Context 仍为原版 `Proxy$ProxyBuilder.defineProxyClass`（UID 50646、PC 122），两者分别记录。

原版入口自然退出 70，未超时；System 初始化完成，Main 标记仍为 000。错误前一个监视器由中止流程释放，最终为零；清理标志为 7、原生错误为 0，目录资源检查通过。先前登记的 `jdk.proxy1` 模块根与读/导出状态仍在，模块临时缓冲计数为零。没有执行登录、世界或图形测试。

下一步需要通用的运行时生成类来源准入：保留这份真实类文件的 8 个方法、334 字节 Code、异常表、常量池和 5 个静态字段，通过自研字节码后端翻译全部方法，并同步追加 TYPE、类、方法、字段及相关元数据，最后绑定真实动态模块身份并加入匹配/定义目录。这些工作属于自动启动编译流程；不能只追加一个哈希、删去方法、返回伪造 Class 或添加玩家编译按钮。

本地 `.boom/bootstrap-proxy-v820-a` 的主要回执为 `source-b/verification.json`、`machine-b/verification.json`、`PE-a/verification.json`、`matcher-call-e/verification.json`、`matcher-writer-PE-a.json`、`matcher-data-PE-a.json`、`module-lifecycle-a/verification.json`、`run-a/strict-reports.json` 和 `next-original-Source-a.json`。
