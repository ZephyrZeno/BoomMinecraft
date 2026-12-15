# JNA 输出指针的 Java 读取路径（v1064）

6 次独立的 1.21.1 服务端无账号 `nogui` 启动中，5 次进入 `Main`，越过[上轮停止的 getValue 调用](JNA_WBEM_LOCATOR.md)。运行时已到达原生读取请求，尚未取回指针。服务端仍未就绪，未创建世界。

## 自动翻译和链接

自研后端翻译了 JNA 5.14.0 的 `PointerByReference.getValue()`。9 字节代码包含 5 条字节码指令，其中有两次虚调用。[分派检查](../scripts/original-retained-virtual-imports.py)把独立编译所需的入口与成组汇编后的导入、导出、接收者表和约束数据逐一比对。

| 字节码位置 | 方法 | 本轮处理 |
| --- | --- | --- |
| 1 | 继承的 `getPointer()` | 复用已有入口和 150 条接收者记录 |
| 5 | `Pointer.getPointer(long)` | 新增入口，使用已有的 12 条接收者记录。实际对象 `Memory` 关联到方法 223681 |

开发程序选入 94,406 个 Java 方法，含 JDK 和依赖库。新增 2 个目标文件、替换 3 个，共链接 1,241 个。最终 EXE 核对了 11 个上下游调用位置、9 个入口、3 张表的 166 条记录及 5 个目标方法体。运行时只覆盖其中部分分支。链接器提示入口已导出，实际入口与 `boom_process_entry` 一致。

## 无账号运行

- 5 次到达诊断行 138825，原生声明是 `Native._getPointer(long)`，方法 223842，退出码 86。原始 `Native.getPointer(long)` 在位置 1 发起该调用。最后记录的 `Memory.getPointer` 位置 6 是边界检查。每次创建和释放本地 WMI 定位器各 1 次，原生内存分配与释放各 59 次。
- 1 次在 `MethodHandles$Lookup$ClassDefiner.defineClass` 位置 57 提前退出，退出码 70。未进入 `Main`，未创建定位器。原生内存分配与释放各 43 次。仍需追查这个间歇性问题。
- 6 次退出均无未归还的内存借用或分配。本轮复用上轮经 124 项 Rust 测试验证的编译器，重新核对了编译器输入。1,709 项 Python 回归测试通过，包含[混合使用已有入口和新增入口的检查](../tests/original_retained_virtual_imports.py)。未验证完整客户端或游戏内性能。
