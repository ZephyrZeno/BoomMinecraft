# JNA BSTR 构造方法与反射入口（v1070）

在 Windows x64 上独立执行 6 次无账号的 1.21.1 原版服务端 `nogui` 测试。全部进入 `Main`，越过[上轮的构造方法停点](JNA_WIDE_STORE.md)，随后都在 JNA 的 `Native.invokePointer` 入口以 86 退出。本轮没有复现进入主方法前的类定义错误，原因仍待查。服务端尚未就绪，未创建世界或运行客户端。

## 直接调用和反射

链接了原始 `WTypes.BSTR()` 的 4 条 Java 指令。已在 EXE 中核对字节码位置 1 对应的 `Pointer` 类初始化、静态字段 `Pointer.NULL` 读取，以及位置 4 对父类 `PointerType(Pointer)` 的调用。已撤下该方法的待实现入口，保留其余 40,290 项。

反射表新增两个可用入口。一个指向本次链接的构造方法，另一个指向之前已编入的 `StringArray(String[], boolean)`。[反射入口验证](../scripts/original-constructor-family-linked.py)现在会追踪实际跳转，核对目标方法体的地址、代码段属性和异常展开记录。[测试](../tests/original_constructor_family.py)覆盖长短跳转、待实现入口、错误目标、展开记录不符和可写代码段。

1,261 个目标文件中新增 1 个、替换 3 个，4 个改动文件均通过双份汇编比对。核对 1,220,309 处重定位，1,751 项 Python 测试通过。

## 下一处原生调用

每次运行都创建并释放了 WMI 定位器，完成 1 次 22 字节的宽字符串写入，原生内存分配和释放各 60 次。退出清理后没有遗留分配或借用。

主线程与全进程首个诊断都指向第 138822 行。最终上下文中的 `Function.invoke` 字节码位置 374 对应加载 `Pointer` 类常量。原始类和诊断表确认，直接调用方是 `Function.invokePointer`，它在位置 7 通过常量池项 142 调用原生方法 223811。该方法没有 Java 方法体。

原始 `IWbemLocator.ConnectServer` 中有多处 `OleAuto.SysAllocString` 调用。上述诊断只能确认抵达指针返回入口，尚未验证实际调用了哪个 Windows 导出函数，也未验证 WMI 连接。
