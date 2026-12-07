# 汇编网络元数据初始化与地址族查询停点

新增四个原版 `init()` native 的汇编入口，覆盖 `NetworkInterface`、`InetAddress`、`Inet4Address` 和 `Inet6Address`。实际原版入口已进入新实现，基础 InetAddress 缓存完成准备；其后的类初始化停在尚未实现的 `InetAddress.isIPv6Supported()`。**NetworkInterface 整体初始化尚未完成，完成状态保持为 0。**

完整原版游戏、世界创建、Vulkan 游戏画面、游戏内多核/GPU/内存优化，以及完整 SHA、DRBG 结果验证仍未完成。

## 实现与来源

依据 [OpenJDK 21u Windows NetworkInterface 初始化源码](https://github.com/openjdk/jdk21u/blob/jdk-21.0.9%2B10/src/java.base/windows/native/libnet/NetworkInterface.c)及相应原版 Class 字节实现适配：

- 准备 NetworkInterface 的六个字段及 InterfaceAddress 的三个字段，覆盖引用、`int` 和 `short` 的实际布局。
- 缓存两个原版无参构造器的符号标识，不调用构造器。InterfaceAddress 构造器代码仍未接入，这不会被写作已执行代码。
- 按依赖顺序准备基础、IPv4 和 IPv6 三组 InetAddress 缓存，复用现有汇编缓存服务，并通过真实类初始化入口处理依赖。
- 所有依赖成功后才原子发布 NetworkInterface 完成状态。已有错误、pending 异常或依赖失败均保留，不发布成功。

来源检查逐项核对七个原版 bootstrap 类、继承布局、字段描述符及偏移、构造器 Code 摘要、四个 native 声明、当前 Trace 行和实际旧诊断。没有新增 Java Code、类状态、命名空间 ID 或 Java 根单元。

这是针对固定原版输入的构建期绑定：镜像内固定生命周期的 TYPE/Class/布局元数据代替 JNI 字段查找和 GlobalRef。它不提供完整 JNI 资源及失败行为，也不实现网卡枚举、DNS、TCP/UDP 或虚构网卡结果。游戏运行中的实现全部为汇编，未接入 JVM。

## 验证范围

29 个原生测试使用同一个生产对象，控制 Class/Trace 同伴，调用实际保留的汇编 Inet 缓存服务。覆盖四个原版入口、重复初始化、字段布局及构造器元数据拒绝、依赖失败、部分缓存已完成后的失败、已有错误和 pending 异常保留。另有八项来源拒绝检查及完整旧诊断移除逆向检查。受控测试不执行原版类初始化，也不代表原版启动完成。

实际链接图为 562 个对象、280 个源码所有者：新增一个、替换一个、保留 560 个。两个变更对象均通过实际/规范汇编的完整 COFF 比较。当前 PE 完整逐段检查覆盖两个变更对象与十二个保留对象，共 14 个；没有宣称对全部 562 个对象重新完成全段检查。PE 导出为 65,286 个。

静态根 72,930、静态字段行 50,481、原版可见栈帧 90,708 及 Trace 元数据 518,979 保持不变，均不代表执行覆盖率。上一轮实际 int GET 返回值验证保留历史范围，没有被改写为本轮重新执行的证据。

实际原版入口自然退出 86，没有超时。Main 初始化/调用/返回标记为 `1/1/0`，清理标记 7，原生错误码 0，退出后持有监视器数 0；严格报告检查通过。

独立硬件观察在 `NetworkInterface.init()` 的新汇编服务返回后确认：Context 为原始诊断 kind 45057，pending 为 0；三个 Inet 缓存状态为 `2/0/0`，NetworkInterface 完成状态为 0。它只证明基础缓存已就绪和依赖失败被保留，不能证明完整网络初始化成功。观察仅修改调试寄存器，没有修改机器码、Context 或 Java 数据。

| 当前停点 | 验证结果 |
| --- | --- |
| 原版 native 声明 | Class 5325，`java/net/InetAddress.isIPv6Supported()Z`，UID 51842 |
| 声明属性 | private static native，无 Java Code |
| 实际诊断 | `boom_m51842`，行 129872，类别 2，CP 579，`invokestatic` |
| 首次 Context | UID 56330，PC 99，深度 22，pending 0；属于 `BasicPermission.init`，不是 native 调用位置 |
| 最终父层 Context | UID 141165，PC 87；与首次观察对应同一诊断行 |

下一步接入真实地址族查询，保留原版 IPv4 偏好属性及系统探测语义，再继续网络初始化。此前两个字节数组 SET 位置、完整摘要与 DRBG 生成仍待完成。

## 本机回执

必要输入与回执位于忽略目录 `.boom/network-interface-init-v796-a`。

| 回执 | SHA-256 |
| --- | --- |
| `source-b/verification.json` | `503725564c832fcc4ec4a9c83db785ab4e0634a9e51677891b16697b70955956` |
| `machine-b/verification.json` | `1b32b5c2d54991848b7cca9551ccbbfe90ae3e5bc75f11468f25795c291b625c` |
| `native-tests-a/verification.json` | `bb837a9d4d1b5719b4546b90506a28c0d336d05d1d48aa6212dc54a972d25557` |
| `image-a/verification.json` | `c49a088c396ea539abd29dd67f9ccdd89ed74c11484ba3db7bac7f05d4f76ec0` |
| `PE-a/verification.json` | `54f64c29d1affb977141e0b11c1ce1aca93d14f2df910202c57411608cf2145a` |
| `run-a/strict-reports.json` | `4a9c7d307d16341b841eb36bf13df4db5d0510068b6b37cd77ca98bea33da58e` |
| `native-return-a/verification.json` | `7b6194fd269f7115435f1edfa6054034ff2d0056ab8aafdf0b94ae532d70826a` |
| `next-source-stop-a.json` | `6c95a20e21a1e5baa80210aff7e68789ba21530f95127c3e244959ebfdbe06e0` |

旧产物删除此前被自动审批以 `blocked by policy` 拒绝，本轮没有重试该删除或声称回收空间。

前一轮：[原版字节数组 GET 接入](BYTEARRAY_GET_COHORT_STARTUP.md)。
