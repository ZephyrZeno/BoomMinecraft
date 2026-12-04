# 原版 GUI 参数的汇编捕获与 Vulkan 组合

交付图形后端使用自研 x64 汇编 Vulkan。新增捕获入口把此前独立的 Java
渲染线程、uniform 字段、矩阵和颜色读取器组合起来，生成真正供 Vulkan
uniform 上传使用的不可变快照。执行代码、对象读取、参数打包和 GPU 资源管理均为
汇编；Python 仅负责来源重放、构建和隔离测试。

## 捕获协议

`boom_vulkan_gui_uniform_capture_v1(Context32*, Request48*, output176*, bytes)`
采用 Win64 的 RCX、RDX、R8、R9 参数，返回 DWORD 状态。Request 按8字节对齐，
output 按16字节对齐，bytes 必须精确为176。

| Request 偏移 | 类型 | 内容 |
| --- | --- | --- |
| 0 / 4 / 8 / 12 | 四个 DWORD | magic `0x31434756` / ABI1 / bytes48 / program1 |
| 16 | QWORD | 实际客户端 `gfn` 对象 |
| 24 / 32 | 两个 QWORD | 原调用 local2 的 ModelViewMat / local3 的 ProjMat |
| 40 | QWORD | 保留，必须为0 |

当前 program1 固定为 `rendertype_gui`，对应144字节 std140 数据和32字节快照头。
它不以相同顶点格式推断其他程序身份，也不把任意 `gfn` 对象认作已登记的 GUI 程序。

捕获顺序为：真实 Java Thread 身份查询、三个必需 uniform 的存在与类型检查、
ModelView 和 Proj 的16分量读取、再次检查渲染线程、读取绑定的 shaderColor
静态单元，再读取其真实 float[4]。所有结果先进入私有160字节栈包，最后调用现有
汇编 writer，原子认领并发布 Ready176。第二次线程检查及静态读取对应原
`getShaderColor` 的 assert → GETSTATIC 成功路径；这不表示执行了原 getter 的
完整 Java 入口或其异常分支。

`boom_vulkan_gui_uniform_color_static_cell_address_v1` 初始为0。生产 VM 必须将它
绑定到原 `RenderSystem` CID27944、声明字段19 `shaderColor:[F` 的真实已登记静态根
`boom_s27944_19`。未绑定报告 kind20；已绑定单元内保存 Java null 则由真实数组
读取器报告 kind4。测试使用明确标记的原生单元，不冒充该生产根。

| 返回值 | 含义 |
| --- | --- |
| 0 | 完整 Ready176 已发布 |
| 1 | 保留原 Context 错误，或依赖产生新错误 |
| 2 | Request、输出跨度或别名不合格；Context 不变 |
| 3 | 健康的渲染线程身份不匹配；Context 不变 |
| 4 | 健康的必需字段缺失；Context 不变 |
| 256 + writer 状态 | writer 拒绝，例如非有限值263、已占用输出264 |

入口和每个有 Context 的读取调用后均检查 kind 与完整 pending QWORD。它不会清除
首错，不会伪造原 Java 异常，也不把线程不匹配或缺字段当作成功。

四个读取器必须绑定同一个真实、非移动的汇编堆。输出不得与 Context、Request、
全部读取器的只读或可写元数据、整个堆 arena/worklist、捕获绑定以及两个实际静态
单元重叠。调用者必须维持这些 native 范围有效，并持有对象与静态根的稳定生命周期，
排除并发 GC、修改、重绑和销毁。私有栈值本身不提供 GC 根或安全点协议。

## 来源与构建

来源工具重新核对五个已有组件的完整原版 Class、Code、布局和参数契约，并比较完整
派生契约。客户端 namespace 固定为既有1.21.1域，不使用服务器字段偏移，不新增
Java Class、method 或 field ID。新组合对象的实际和规范 COFF 逐字节规范化比较，
其余五个已验证对象直接复用；新 DLL 中六个对象的完整代码、数据、重定位、初始
BSS、unwind 和 import 来源均重新核对。

GPU 组合构建进一步复用已有 GUI 管线、uniform 上传、Vulkan 帧组件和 Win32 窗口
对象。十个对象共享同一个 writer，只执行一次新的 LINK，不重复组装。组合 DLL
导出49个明确入口或数据符号，导入来源限于 KERNEL32、USER32 和本项目汇编运行时；
它不导入 OpenGL、WGL 或 JVM。

这些命令是开发验证工具。玩家启动器仍只有正常启动入口，着色器转换和 SPIR-V
生成仍通过自动启动流程进行。

```text
python -B -I scripts/vulkan_gui_uniform_capture_source.py --output .boom/<fresh-source>
python -B -I scripts/vulkan_gui_uniform_capture_build.py --source-verification .boom/<fresh-source>/verification.json --output .boom/<fresh-build> --execute-root
python -B -I tests/vulkan_gui_uniform_capture_native.py --machine-verification .boom/<fresh-build>/verification.json --receipt .boom/<fresh-build>/native-verification.json --execute-root-native
python -B -I scripts/vulkan_gui_uniform_capture_gpu_build.py --capture-machine .boom/<fresh-build>/verification.json --output .boom/<fresh-gpu-build> --execute-root
python -B -I tests/vulkan_gui_uniform_capture_gpu_native.py --machine-verification .boom/<fresh-gpu-build>/verification.json --output .boom/<fresh-gpu-tests> --execute-root-native
```

## 验证范围

六对象组合已通过完整实际／规范 COFF 和实际 DLL 核对。独立审查核验了 Win64
栈、全部调用和输出发布边界，没有发现必修项。CPU 测试完成9组、234次捕获调用，
其中228个拒绝用例保持全部输出不变，144个非有限值用例覆盖36分量中的每一项。
显式静止回收释放4个不再可达对象，保留直接根及三个传递 uniform；清理后所有
绑定归零、线程登记解除、两个隔离堆关闭。

十对象 GPU 组合通过一次重新链接及全部对象的实际 PE 物化，覆盖87个运行时函数
和1,044字节 pdata；独立来源审查通过。真实 GPU 完成三次索引绘制，三个独立 UBO
和 descriptor 使用本次实际堆捕获值。读回的4×4 RGBA图像全部64字节与参考完全
一致，低于预设每分量1字节的容差。背景及前景分别为 `[61,61,68,156]` 和
`[54,94,59,181]`，深度拒绝与 alpha 混合的反例结果可区分。组合运行还在同一 DLL
上完成9组、237次 CPU 捕获调用，其中三次供真实 GPU 场景使用；它与前面的独立
CPU 运行分别记录，不累加为新的独立用例数。全部 GUI、UBO、帧、窗口和 Java
输入夹具清理通过。

CPU 测试在真实汇编堆中创建完整客户端布局的 Thread、gfn、faz、Matrix4f、
Matrix4fStack 和 float[]，用真实 FMAP、数组操作及 registry/FLS 建立输入。它核对
完整176字节输出、所有36个原始 float 分量，以及失败后整个输出和首 Context。
显式静止回收在捕获调用之外执行，并验证 gfn 到三个 uniform 的传递引用保留。

GPU 组合测试让三个此类捕获快照进入真实 Vulkan uniform 缓冲和原版 GUI SPIR-V。
它以显式的有限场景验证三次索引绘制、深度拒绝、混合及独立4×4 RGBA 图像的
16个像素，共64字节。场景参数来自受控 native fixture；像素参考从实际 Ready
数据反解，并另核对其场景范围。读回对象是自有离屏图像，不是交换链图像。

本组件仍不替换原 `gfn.a` 入口。生产 shader/program/resource 归属、真实静态根与
安全点作用域、原异常分支、完整渲染队列、纹理与其他管线、客户端游戏图及世界
启动仍待接通。当前原版入口镜像没有链接图形组件；本次验证不能记作完整原版
启动、游戏帧率或多核收益。
