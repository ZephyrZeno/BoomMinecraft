# 原版内建加载器的有界汇编定义路径

`ClassLoader.defineClass1` 的新适配保留原 native 身份、Java 包装方法和
方法栈。游戏执行代码全部使用 x64 汇编。构建工具将锁定的原 Class 字节、
名字、定义加载器、模块、直接父依赖和保护域来源编成只读表；运行时先匹配
完整原始字节，再按实际 VM 状态提交定义。

当前字节账本只有四个原类。可由普通内建加载器定义的条目与仅供引导依赖的
条目分开。引导接口只接受来源检查过的 `java/lang/Object`，不把已经存在的
Class mirror 当作定义完成。未知 Class、变换过的字节、自定义加载器和不匹配的
定义域仍显式拒绝；这不是完整 JVMS 验证器，也还不支持任意模组定义。

## 执行顺序

1. 保留既有 Context 错误，核实真实加载器、当前堆的 byte[] 切片、完整名字、
   来源 epoch、模块与实际已定义的直接父依赖。
2. 在与 loaded-class 表相同的 SRW 锁下预留定义槽，获得不复用的令牌。
3. 锁外取得规范 Class mirror，核对其实际加载器、模块和已有保护域。普通加载器
   通过原 `ClassLoader.addClass` Java 方法保留 Class；引导 Object 使用既有根槽。
4. 再次持锁，验证令牌、所有者、生命周期及空的 loaded-class 表项，原子提交。
   任一步在提交前失败都撤销本次预留并保留首个 Context 错误。

重复定义不能作为幂等成功。预留冲突、错误令牌、过期 heap/cookie/epoch 和他人
提交的表项都有独立状态。内核不在持锁期间调用 Java、分配 Class 或取得模块。
当前适配仍将重复／竞争等尚未完成的 Java 异常或等待语义报告为显式诊断20。
后续需要补原 `LinkageError` 等异常与并发等待，才能声称完整 ClassLoader 行为。

加载记录的完整性标记保持零；未登记的查询不因此得到健康的负结果。
定义不会触发目标 `<clinit>`，也不会修改已经绑定的保护域或在宿主侧填充 Java 字段。
模组变换、动态加载器和资源重载必须重新建立字节、定义域和 epoch 的对应关系。

## 当前验证范围

实际／规范对象已分别组装并比较完整非调试 COFF。定义状态内核有三个公开入口、
一个 FRAME；定义服务有两个公开入口、六个 FRAME；原 native 适配有两个公开入口、
一个 FRAME。数据对象没有执行代码，初始定义状态和加载表仍为零。

隔离399对象 EXE 夹具复用当前原版入口的真实堆、System 三阶段、保护域初始化和
清理路径，仅将最后的 Main 调用换成汇编测试驱动。12个新增／替换对象的全部机器
字节、重定位、BSS、权限和 unwind 经实际 PE 核对，既有对象沿用其来源准入并核对
实际引用的保留目标；这里没有宣称重新完成全部387个既有对象的完整来源审查。

一次实际运行自然退出0，十个用例全部通过：已有 kind／完整64位 pending、缺父依赖、
真实引导 Object 定义、错误 PD 的预留撤销、原41573定义包装器、原41585查询返回同一
Class、严格重复拒绝、未发起加载的平台查询以及空 byte[]。目标类的原 ArrayList
保留数从0增至1；Main 的三个标记和 CLAS 初始化状态前后均为0。

严格报告同时验证原 System 三阶段和线程／监视器／文件等资源清理。原 Signal
线程确实 attach、正常返回、detach 并关闭；本次没有投递 signal handler 请求，
dispatch 计数为0。解析器删除了误要求收到至少一个信号的条件，保留旧源码并对
同一原始报告重放，九个单字段错误仍被拒；没有重跑或改写原始机器报告。

| 忽略的验证记录 | SHA256 |
| --- | --- |
| `.boom/class-define-builtin-v715-a/source-d/verification.json` | `e968cba806df69696c8c0724b166aff20a590bd4cf3a924be9075475ec965c00` |
| `.boom/class-define-builtin-v715-a/units-c/verification.json` | `303d57e9fc4461f3afdcf81a3177caae9b7dc6a89fc2a61f818fedb88f31f408` |
| `.boom/class-define-builtin-fixture-v715-a/machine-c/verification.json` | `127645c9a9283a0ed15ae58ee930eb190ad090096f9a43c513924fbe2b70b107` |
| `.boom/class-define-builtin-v715-a/image-a/verification.json` | `1ab2d4429a1e87c8f43d679dbad0ab8f255703be73546f1727b21f234e3a86d1` |
| `.boom/class-define-builtin-v715-a/PE-b/verification.json` | `f069b61e1eb53334f771a0721bb07cd53a7128d9eec9496a0d701a59c6416511` |
| `.boom/class-define-builtin-v715-a/run-a/execution.json` | `44520f7364f3dcd0c5e2d4c4c080d832c67e3d8eccb8d8181f741e55af286b59` |
| `.boom/class-define-builtin-v715-a/run-a/parsed-report-v2.json` | `c76c0da3d560172fc5d78cd9e507eb7ad79b11c541f3af52a7f319a7dccff57d` |

该夹具自身不改变游戏启动结论。后续[403对象原版归档加载镜像](CLASS_SHARED_ARCHIVE.md)
保留原版 Main 调用并已实际提交 Object 与请求的 App 类，最新观察归档完成计数为12。
Main 初始化、调用和返回仍未完成；完整客户端、世界和性能仍未验证。

正式实现：

- `native/runtime/class_definition.asm`：预留、提交与撤销。
- `native/providers/class_define_builtin.asm.inc`：实际原 Class 定义协调。
- `scripts/class-define-builtin-source.py`：原始来源检查、只读数据和 native 适配生成。
- `tests/class_define_builtin.py`：开发用隔离 EXE 夹具的来源准备。
- `native-config/class-definition-state-abi.json` 与 `class-define-builtin-abi.json`：调用契约。

一次性机器驱动、原始 Class、机器对象和报告全部留在忽略的 `.boom` 中。
