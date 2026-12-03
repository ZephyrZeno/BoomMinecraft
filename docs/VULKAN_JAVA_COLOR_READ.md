# 原版 UI 颜色的汇编读取器

`boom_vulkan_java_color_read_v1` 从当前 ASM 管理堆的真实 `float[4]` 复制四个
binary32 分量到独占的16字节 native scratch。它与矩阵读取器共同提供 Vulkan UI
uniform 适配所需的值读取能力；这个切片本身不录制绘制或调用 GPU。

来源工具重新读取锁定的1.21.1客户端：原 `gfn` 的 UID298413 在 PC80 调用
`RenderSystem.getShaderColor`（UID232376），PC83 将结果传给原 uniform setter。
getter 的7字节 Code 在 PC0 检查渲染线程、PC3读取 `shaderColor`。原静态初始化在
PC159/160创建四元素 float 数组，在PC178存入 `boom_s27944_19`。
客户端 `[F` 类型是60282，元素类型123642，运行时类型 tag262、数组 kind6、
引用数0、元素宽度4字节。工具没有套用服务器字段偏移或新增 Java ID。

读取器只接收显式数组参数。它先检查完整 Context，再排除输出与 Context、堆、
堆工作区及自有元数据的重叠。堆归属检查早于对象读取；实际 RTYP、数组长度和
四次数组读取分别通过现有汇编运行时验证。四个分量全部进入私有栈后，才复制到
调用方输出。失败保留输出和首个错误；输出只需4字节对齐。

数据按位保留，包括正负零、NaN payload、无穷和 subnormal；不夹取颜色、不预乘
alpha。既有 uniform snapshot writer 的有限值政策仍单独生效。调用方必须保活数组、
稳定元素并使堆静止。此读取器不分配，不触发 GC，也不提供并发 Java 写入的原子快照。

## 实际验证

六组来源检查及八个来源篡改拒例通过。实际／规范汇编经两次 ML，完整非调试 COFF
一致；一次 LINK 后核对单对象实际 PE 的全部字节、类型化重定位、BSS、权限和 unwind。
导出只有读取器、只读 pool 和 heap cell，导入只有四个既有汇编验证服务。

七组原生 CPU 测试通过50次实际读取。测试通过真实 `boom_array_new` 和
`boom_array_store` 准备输入，覆盖特殊浮点位、后续更新、非8字节对齐输出、错误长度／
种类、外堆／裸指针、完整64位 pending 和各种部分重叠。一次真实静止收集验证根保活，
撤根后已释放的数组被拒。未通过宿主直接写 Java payload 来伪造测试对象。

首次 native 测试的工具 schema 不匹配发生在 DLL 加载前；修复只改变测试工具，
保留完整旧文件和源码逆回，复用原机器对象及 PE，未重复 ML／LINK。

| 忽略的验证记录 | SHA256 |
| --- | --- |
| `.boom/vulkan-java-color-v716-a/source-a/verification.json` | `9cbb47fb9b203e9b57e145b427b3f789bdbdd855e4f8173a104d2342518f4165` |
| `.boom/vulkan-java-color-v716-a/source-tests-a.json` | `e839154b3bd20172e735b442ee2170ff107fdf3aae3be2181a7113d3002debf5` |
| `.boom/vulkan-java-color-v716-a/machine-a/verification.json` | `34e0345da097ceb0b0608e6d13dbafbc828de8627b8d5c5e33dc3640e58bf041` |
| `.boom/vulkan-java-color-v716-a/machine-a/native-a.json` | `f0e8442d8f20fdfb0ab56b4d6f64b0db0abb4727c2c33c41deb74e9acc26a3c6` |

## 后续接线

这里没有执行原 getter、原渲染线程检查、`shaderColor` 静态根登记、`gfn` 的三个
required 字段检查或 shader 对象／资源代次登记。下一步需在真实渲染线程和根作用域
内组合两个矩阵及颜色，再交给 snapshot writer 和既有 Vulkan 帧协调器。
原版绘制入口、客户端游戏图、世界启动和游戏性能仍待验证。

正式工具为 `scripts/vulkan_java_color_source.py`、`scripts/vulkan_java_color_build.py`
及两个对应测试。构建工具默认只准备，执行机器／原生阶段需开发命令显式选择；
玩家启动器仍只有启动入口，交付运行时代码全部为汇编。
