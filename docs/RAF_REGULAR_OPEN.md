# RandomAccessFile 普通文件打开（v964）

**3 次独立的服务端入口运行中，2 次创建了空的 `logs/latest.log`，1 次在创建日志目录之前停止。**
本轮从[目录创建](WINDOWS_NIO_CREATE_DIRECTORY.md)推进到了文件创建。两个日志文件长度均为 0，
尚未验证写入日志内容，也没有完成服务端 `Main` 的静态初始化。

## 打开模式

[来源检查](../scripts/raf-regular-open-source.py) 将前一版两个独立诊断进程记录到的模式值 2，
与 Java 21 的 `java.io.RandomAccessFile.open0(String,int)`、原生适配器和平台源文件核对。
[汇编实现](../native/providers/raf_regular_open.asm.inc) 沿用既有路径、文件描述符、资源回收和异常处理。

| Java 模式 | 标志值 | Windows 打开方式 | 文件不存在时 |
| --- | --- | --- | --- |
| `r` | 1 | `OPEN_EXISTING`，只读 | 返回失败 |
| `rw` | 2 | `OPEN_ALWAYS`，读写 | 创建 |
| `rws` | 6 | 读写，增加 `FILE_FLAG_WRITE_THROUGH` | 创建 |
| `rwd` | 10 | 读写，增加 `FILE_FLAG_WRITE_THROUGH` | 创建 |

四种模式都允许其他句柄共享读写，不会截断已有文件。临时文件及关闭时删除等模式仍然拒绝。
同步模式的测试检查了传给系统的参数，未测试断电持久性。Java 的写入和截断方法不在本次改动范围内。

## 验证范围

- [汇编投影测试](../tests/raf_regular_open_source.py) 检查旧实现能否完整还原，并拒绝不匹配的调用序列、
  异常检查和参数。共运行 380 项回归测试。
- [原生测试](../tests/raf_regular_open_native.py) 从真实对象链接独立测试库，核对 34 组标志值。
  测试覆盖含中文和空格的路径、新建、重开、共享、只读写入失败以及缺少父目录等情况。
  测试程序调用 Win32 读写函数来验证句柄权限。
- 正常镜像的 998 个对象中仅替换文件服务所在的 1 个。两次汇编的对象一致。已在链接后的镜像中核对
  UID 40489 的原生入口、操作号、服务地址和文件池。保留原有 90 个隐藏类模板、720 个槽位及根范围。
- 3 次免登录运行均在独立目录执行原版服务端入口，完成了 `System` 的 3 个阶段和 17 组既有代理类初始化。
  退出码均为 70，清理标志 7，原生错误码 0，未进入 `main(String[])`。未运行客户端或创建世界。

## 下一个停止位置

3 次正常进程都在 `MethodHandles$Lookup$ClassDefiner.defineClass` 的 PC 57 记录到状态 20。
该位置通过常量池第 71 项调用 `JavaLangAccess.defineClass`。两次创建文件的进程中，
`Species_LI` 已完成初始化，另一次未提交该类。

另外 6 次独立诊断只替换了隐藏类定义内核，均在错误分支中取得完整的 `LambdaForm$MH` 请求。

| 诊断进程 | 日志文件 | 类文件 | 原始字节码 |
| --- | --- | --- | --- |
| 5 次 | 已创建 | 934 字节 | 读取 `Species_L.argL0`，在 PC 18 调用接收三个引用的 `invokeBasic` |
| 1 次 | 未创建 | 1,279 字节 | 在 PC 2 检查数组展开参数，随后调用 6 次 `invokeBasic` |

第二种请求与 v963 的独立诊断记录逐字节相同。两种请求都通过了[原始字节码检查](../scripts/lookup-request-preflight-source.py)，
均未匹配当前 90 个模板，尚未编入本版镜像。正常进程只记录了调用位置和类状态，无法确认每一次的类文件内容。
