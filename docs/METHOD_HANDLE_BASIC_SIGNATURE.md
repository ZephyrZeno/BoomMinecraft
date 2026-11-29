# 方法句柄签名的汇编规范化

`native/kernels/mhn_basic_signature.asm.inc` 提供纯原生接口：

```text
boom_mhn_basic_signature(BSPC128*, BSIN64*, output*, outputBytes) -> status
```

它把已经核对的 canonical 类型 ID 向量转换成 native BasicSignature，供后续签名多态缓存及调用桥使用。对象、接口和数组参数／结果规范化为 Object，Z/B/C/S 规范化为 I，其余基本类型保持；四种 Java linkTo 操作的最后一个 MemberName，以及 linkToNative 的 NativeEntryPoint 保持精确类型。virtual、special 和 interface 操作须有引用 receiver；void 仅用于返回类型，参数槽总数包含末尾目标，最多255个。

该内核没有导入、可变全局状态、Java oop 访问、分配、类初始化或新增根。输入是本次调用期间不变的可读 native span，输出是调用者提供的可写 span；地址映射有效性由 VM 调用方负责。内核核对长度、整数溢出、类型与写入区重叠，全部拒绝路径均保持输出原样。

`scripts/method-handle-basic-signature-source.py` 提供纯 `assembly` 与 `pool_assembly` 源生成 API。BSPC128 包含来源 epoch、固定 namespace token、已核类型排序表和 canonical IDs；未知类型或未核 generated 尾部保持 sort0。生成源码不会自行准入运行时，也不把 namespace token 当作权限或普通 MethodUID。

BSIN64 记录 intrinsic kind、参数个数、返回类型、epoch／namespace、参数 DWORD 向量及精确字节长度。成功输出为 BSGN64 头加 canonical 参数 ID：记录 kind、个数、槽数、返回类型、同一 epoch／namespace 及类型容量。未使用的输出后缀保持。该记录不包含 Java 对象、输入地址、RMN、普通方法 UID、可调用地址或 resolved 标志。

`tests/method_handle_basic_signature_native.py` 已通过12组、1,633次实际原生调用，覆盖已观测的 Static LLM→L、错误字符串确认的 Special LM→V、480组同时对照原签名 API 和 ID 原型的向量、基本类型／接口／数组、255／256槽、拒绝时不写输出、别名及4个 OS 线程的1,024次独立输出。实际／独立 COFF及小 DLL 字节相等，正式文件保持已测算法和测试用例的完整源逆。

当前只完成签名规范化组件。尚未接入主镜像的 resolver、signature-specific cache 或 typed dispatch，未执行原版游戏路径中的新内核，也不代表 MethodHandle 已可调用。实际启动仍缺 `linkToStatic(Object,Object,MemberName)Object` 与 `linkToSpecial(Object,MemberName)void` 等 VM 链接入口；其观察与边界见 [构造器方法句柄记录](METHOD_HANDLE_CONSTRUCTORS.md)。
