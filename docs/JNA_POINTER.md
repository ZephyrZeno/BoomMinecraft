# JNA 指针清零与虚调用入口（v1014）

[清理注册](JNA_CLEANER.md)之后，`Memory.clear()` 通过继承的 `Pointer.clear(long)` 清零内存。本轮在 Windows x64 上独立运行了六次无账号 `nogui` 服务端。六次均进入原版 `Main`，越过清零调用，在 Windows 类型转换注册处以诊断码 86 退出。服务端尚未完成启动。

## 原版执行路径

| 调用位置 | 当前接收者与目标 |
| --- | --- |
| `Memory.clear()` 偏移 5 | 保留表 43329 中的 `Memory` 行命中 `Pointer.clear(long)` |
| `Pointer.clear(long)` 偏移 4 | 新表 43376 中的 11 行命中 `Pointer.setMemory`，另 1 行命中 `Pointer$Opaque.setMemory` |
| `Pointer.setMemory` 偏移 9 | 直接调用已接入的 [JNA 汇编内存填充入口](JNA_MEMORY.md) |
| `Pointer$Opaque.setMemory` 偏移 8 | 调用 `UnsupportedOperationException` 构造器，保留原版异常路径 |

本轮接入三个原版方法，共 33 字节 Code、20 个字节码指令位置和七个汇编过程。受限指针的 `setMemory` 已链接，但此次实际启动使用普通内存对象。旧表 43329 中另一个独立方法 `Pointer$Opaque.clear(long)` 仍指向诊断行 138795。

## 构建与核对

[分派表生成器](../scripts/original-dispatch-batch.py)根据每个调用点引用的表和当前目标文件选择生成新表、复用已有表或组合两者。共享表的调用点分别保留各自的类型约束。此次只需生成一张新表，沿用原有构造器目录，新增两个目标文件并替换三个，共链接 1,131 个。

[Win64 入口检查](../scripts/original-virtual-bridge-linked.py)从最终程序读取两条 RIP 相对寻址指令和尾跳转，分别核对 R8 表地址、R9 约束地址和汇编虚调用目标。实际检查覆盖两个入口、两张表、24 条接收者记录及三个普通方法目录项。对只读视图中 496 个分派数据字节、96 个方法目录字节和 38 个指令字节分别翻转一位，630 处变化全部被检测到。[新增测试](../tests/original_dispatch_batch.py)与原有离线测试共 120 组、1,066 项通过。

## 当前停点

独立时间线首先记录到 `W32APITypeMapper.<init>(Z)V` 偏移 21。常量池第 5 项引用的虚方法解析到 `DefaultTypeMapper.addTypeConverter`，对应诊断行 134712。六次普通启动均出现同一诊断，均完成退出清理。此前偶发的主方法前退出本次未复现，原因仍待查。

下一批五个方法已经过原版字节码核对与两次独立汇编，共 288 字节 Code、150 个指令位置。仍需链接两个虚调用入口和一个 `List.add` 接口调用入口。客户端、世界创建、启动器完整流程、汇编 Vulkan 和游戏内多核优化仍待验证。
