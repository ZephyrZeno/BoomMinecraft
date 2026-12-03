# 原版 GUI 必需 uniform 字段的汇编检查

`boom_vulkan_java_uniform_presence_read_v1(Context32*, gfn)` 从真实客户端对象读取
ModelViewMat、ProjMat 和 ColorModulator 对应的三个原引用字段。返回位分别为1、2、4；
健康的0表示三个字段都为空，健康的7才表示三个字段都存在。调用方仍须检查 Context，
并在后续渲染适配中验证程序身份、资源代次、线程和根作用域。

原入口是客户端 `gfn` CID36567、UID298413。来源工具保留其原 IFNULL 与 setter
调用位置；三个字段分别是 b/c/f，原 FMAP ID152427/152428/152431，实际偏移
80/88/112。原 gfn 完整布局为205字节、25个前缀引用；原 faz CID35094 为45字节、
4个前缀引用。工具同时重开其父类，核实继承字段闭包，未套用服务器布局。

汇编先确认 gfn 的真实堆归属、布局和 RTYP，再通过三个原 FMAP 读取字段。非空
字段也必须是同一堆内的真实 faz 对象；宿主裸指针、外堆引用和无关对象都被拒。
本配置只准入原 faz 类型，尚未准入自定义子类。每个运行时调用后均检查 kind 和
完整64位 pending，失败保留首个错误，不修改 Java 字段。

## 实际验证

六组来源检查及九个来源篡改拒例通过。两次 ML、一次 LINK、完整实际／规范 COFF、
单对象 PE 的全部字节／重定位／权限和 unwind 核对通过。

六组原生 CPU 测试完成36次实际读取，覆盖全部八种 mask、三个字段的错误引用、
错误 receiver、完整 Context、空值及未绑定堆。一次真实静止回收仅以 gfn 为根，
由其25引用前缀传递保留三个 faz；额外未引用的 faz 被回收并在后续读取时拒绝。
这些测试使用真实运行时分配和字段映射，没有执行原 Java constructor 或绘制方法。

测试初次把对象类型错误与数组访问错误混淆。依据实际 `objects.asm` 修正预期为
kind7，并保留旧 ABI 及完整版本桥接；汇编和已验证机器对象未改，未重复 ML／LINK。

| 忽略的验证记录 | SHA256 |
| --- | --- |
| `.boom/vulkan-java-uniform-presence-v717-a/source-b/verification.json` | `ce43ac6ec391773e03e89dd1782050c24918cf1dfd6482f682185f29271c2843` |
| `.boom/vulkan-java-uniform-presence-v717-a/source-tests-b.json` | `f78860270afbc350767331478a7a480c4a39bf726fd57db35de834542c99213d` |
| `.boom/vulkan-java-uniform-presence-v717-a/machine-a/verification.json` | `3e8bc099465c897ee731e5a82117c5add2cf06bc78ce8d356754cbf8dd1fc2e4` |
| `.boom/vulkan-java-uniform-presence-v717-a/machine-a/native-b.json` | `ef28840394f5ef61a3df9e8d7bc8d4f6f13ce55f086bbe31ae781c5733f20311` |

该检查器补充了已有的矩阵与颜色读取器。三个字段非空仍不足以授予绘制权限：
uniform 名称／位置、着色器对象和资源版本、真正的渲染线程与 Java 根作用域还需
组合接入。这里没有生成 Ready snapshot、录制 Vulkan 命令或执行 GPU／完整游戏。
