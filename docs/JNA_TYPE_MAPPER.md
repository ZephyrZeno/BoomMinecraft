# JNA 类型转换与两条启动诊断（v1015）

在[指针清零](JNA_POINTER.md)之后，Windows 类型映射器需要注册双向转换器。六次独立的 Windows x64 无账号 `nogui` 运行均进入原版 `Main`，越过注册调用，最终以诊断码 86 退出。服务端仍未启动完成。

## 实际链接内容

本次接入 `DefaultTypeMapper.addTypeConverter`、`addFromNativeConverter`、`addToNativeConverter`、`getAltClass` 和 `DefaultTypeMapper$Entry.<init>`。五个原版方法覆盖 288 字节 Code、150 个指令位置，生成 13 个汇编过程。新程序包含 1,133 个目标文件，其中新增两个、替换五个。

| 原版调用 | 字节码偏移 | 接入的分派表 |
| --- | --- | --- |
| `W32APITypeMapper.<init>` 调用 `addTypeConverter` | 21 | 43241，原有入口 |
| `addTypeConverter` 调用 `addFromNativeConverter` | 3 | 43240，新建 |
| `addTypeConverter` 调用 `addToNativeConverter` | 9 | 43239，复用 |
| 两个注册方法调用 `List.add` | 各为 13、42 | 12748，复用，共享同一个接口入口 |

[入口校验器](../scripts/original-virtual-bridge-linked.py)现在同时核对虚调用和接口调用。对最终程序的检查覆盖 4 个入口、4 张表、292 行接收者记录、4 个普通方法目录项、1 个构造器槽和 8 处类常量加载代码。三个新入口的六处直接调用与原版字节码顺序一致。已有表仍保留 64 个未选入 Java Code 的目标，当前运行未验证所有分支。

只读视图中的单比特改动覆盖 4,896 个分派数据字节、128 个方法目录字节、76 个入口指令字节、16 个构造器槽字节和 144 个类常量加载字节，合计 5,260 处，全部触发校验失败。121 组离线测试共 1,082 项通过。

## 两条诊断如何区分

[汇编入口](../native/entry/vm_process.asm.inc)将进程首条诊断写在 ABI 14 报告的偏移 32，主线程自己的诊断写在偏移 312。[构建工具](../scripts/original-entry-stop-routing.py)将两条记录与同一次运行和原版方法声明核对。六份报告均显示以下结果，诊断映射丢失数均为零。

| 范围 | 诊断行 | 原版目标 | 下一步 |
| --- | --- | --- | --- |
| 主线程 | 134723 | `Native.open(String, int)`，方法 223816 | 需要汇编原生服务。原版声明无 Code |
| 全进程最早记录 | 64467 | `Cleaner$CleanerThread.run()`，方法 224371 | 需要编译并链接原版字节码 |

独立时间线首次观察到主线程诊断状态时位于 `Logger.log` 偏移 2，该位置调用的是 `isLoggable`。仅凭这个位置无法推断上述两条诊断的直接调用者。原版 `NativeLibrary` 的已选方法中有八处引用常量池第 73 项的 `Native.open` 调用，实际触发位置仍待确认。

## 后续编译范围

[虚调用依赖收集器](../scripts/original-direct-virtual-batch.py)核对并复用了已有的 `Object.toString` 原版表 9167。表内 47,854 条接收者记录、数组目标和错误行保持不变，4,400 个未选入的目标仍单独列出。此处只验证了编译输入，后续链接还需核对实际表和生成类扩展。

清理线程相关的九个方法已经完成双份独立汇编和目标文件字节比对，覆盖 368 字节 Code、185 个指令位置。尚缺十个调用入口，尚未链接到本次运行的程序。主方法前偶发退出本轮未复现，原因仍未确认。客户端、世界创建、启动器完整流程、汇编 Vulkan 和游戏内多核优化仍待验证。
