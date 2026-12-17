"""Check linked x64 Context32 bridges for noncapturing static callbacks.

The factory, receiver tables and target are verified separately by
original-static-lambda-implementation-linked.
"""
from struct import pack, unpack_from


def _need(value, message):
    if not value:
        raise ValueError(message)


def _pc(method, pc):
    # Trace frame slot, Context32.pc and Context32.method.
    return (b'\xc7\x84\x24\x18\x01\0\0' + pack('<I', pc) + b'\xc7\x43\x04'
            + pack('<I', pc) + b'\xc7\x43\x08' + pack('<I', method))


class _Reader:
    def __init__(self, code, base, offset):
        self.code = code
        self.base = base
        self.pos = offset

    def take(self, data):
        _need(self.code.startswith(data, self.pos), 'Unexpected callback instruction at ' + str(self.pos))
        self.pos += len(data)

    def relative(self, opcode, width=4):
        self.take(opcode)
        _need(self.pos + width <= len(self.code), 'Truncated callback displacement')
        offset = unpack_from('<b' if width == 1 else '<i', self.code, self.pos)[0]
        self.pos += width
        return self.base + self.pos + offset

    def status(self):
        # Any Runtime status or pending Java exception must use the same cleanup.
        for check in (b'\x83\x3b\x00', b'\x48\x83\x7b\x10\x00', b'\x83\x3b\x00'):
            self.take(check)
            if self.code.startswith(b'\x75', self.pos):
                yield self.relative(b'\x75', 1)
            else:
                yield self.relative(b'\x0f\x85')


def _frame(image, symbols, method, pcs):
    start = symbols[f'boom_m{method}_body']
    ends = [end for begin, end, _ in image.frames if begin == start]
    _need(len(ends) == 1 and ends[0] > start and
          image.virtual_section(start, ends[0] - start)['flags'] & 0xa0000000 == 0x20000000,
          'Expected one read-only executable callback frame')
    code = image.at(start, ends[0] - start)
    _need(all(code.count(_pc(method, pc)) == 1 for pc in pcs), 'Ambiguous callback trace')
    return _Reader(code, start, code.index(_pc(method, pcs[0])))


def _static_call(cursor, symbols, method, member, factory, errors):
    start = cursor.base
    _need(cursor.relative(b'\x48\x8d\x0d') == symbols[f"boom_class{member['class_id']}"],
          'Wrong initialization owner')
    cursor.take(b'\x48\x8b\xd3')
    ensure = start + cursor.pos
    _need(cursor.relative(b'\xe8') == symbols['boom_class_ensure32'], 'Wrong initialization helper')
    errors.extend(cursor.status())
    cursor.take(bytes.fromhex('488bcb 488d542440'))
    call = start + cursor.pos
    dest = cursor.relative(b'\xe8')
    _need(dest == symbols[f"boom_m{member['method']}"] and
          [edge for edge in factory['edges'] if edge['caller'] == method] == [
              dict(caller=method, callee=member['method'], call_RVA=call, target_RVA=dest)],
          'Static target differs from the verified factory edge')
    errors.extend(cursor.status())
    return ensure, call, dest


def _cleanup(cursor, errors, bad=None):
    start = cursor.base
    done = cursor.relative(b'\xeb', 1)
    _need(bad is None or bad == start + cursor.pos, 'Invalid argument bypasses failure handling')
    cursor.take(bytes.fromhex('c70307000000 eb06 c70304000000'))
    _need(set(errors) == {start + cursor.pos}, 'Exception bypasses cleanup')
    cursor.take(bytes.fromhex('48c784244001000000000000'))
    _need(done == start + cursor.pos, 'Return bypasses cleanup')
    cursor.take(bytes.fromhex('c78424e000000000000000'))


def verify(image, symbols, record, bindings, factory):
    """Verify the narrowed type, target owner, argument slot and all error branches."""
    contract = record['contract']
    member = contract['implementation_member']
    bridge = record['methods'][2]
    method = bridge['id']
    args = contract['instantiated_arguments']
    _need(len(args) == 1 and not contract['captures'] and args == contract['implementation_arguments']
          and contract['implementation']['reference_kind'] == 6
          and contract['interface']['name'] == 'java/util/function/Consumer'
          and bridge['class_id'] == record['type_id'] and bridge['code_length'] == 9
          and (bridge['name'], bridge['descriptor']) == ('accept', '(Ljava/lang/Object;)V')
          and member['descriptor'] == contract['instantiated_descriptor'] == '(' + args[0] + ')V',
          'Expected a narrowing static Consumer bridge')
    arg = args[0]
    _need(arg.startswith('[') or arg.startswith('L') and arg.endswith(';') and arg != 'Ljava/lang/Object;',
          'Expected a narrower reference type')
    name = arg if arg.startswith('[') else arg[1:-1]
    _need(name in bindings and bindings.get(member['owner']) == member['class_id'],
          'Missing cast or declaring class binding')
    cursor = _frame(image, symbols, method, (2, 5, 8))
    start = cursor.base
    cursor.take(_pc(method, 2))
    # Load argument one after the receiver. A null argument skips the ownership check.
    cursor.take(bytes.fromhex('498b442408 4889842448010000 4885c0'))
    null = cursor.relative(b'\x74', 1)
    _need(cursor.relative(b'\x48\x8b\x0d') == symbols['boom_heap_ptr'], 'Wrong heap')
    cursor.take(b'\x48\x8b\xd0')
    _need(cursor.relative(b'\xe8') == symbols['boom_heap_contains'], 'Wrong ownership check')
    cursor.take(b'\x85\xc0')
    bad = cursor.relative(b'\x0f\x84')
    _need(null == start + cursor.pos, 'Null argument bypasses the cast')
    cursor.take(bytes.fromhex('488b8c2448010000'))
    _need(cursor.relative(b'\x48\x8d\x15') == symbols['boom_runtime_type_map'] and
          cursor.relative(b'\x4c\x8d\x05') == symbols[f'boom_t{bindings[name]}'], 'Wrong checkcast type')
    cursor.take(b'\x4c\x8b\xcb')
    cast = start + cursor.pos
    _need(cursor.relative(b'\xe8') == symbols['boom_runtime_cast'], 'Wrong cast helper')
    errors = list(cursor.status())
    cursor.take(bytes.fromhex('4889442440'))
    cursor.take(_pc(method, 5))
    ensure, call, dest = _static_call(cursor, symbols, method, member, factory, errors)
    cursor.take(_pc(method, 8))
    _cleanup(cursor, errors, bad)
    return dict(verified=True, method=method, argument=arg, type_id=bindings[name],
                cast_RVA=cast, ensure_RVA=ensure, call_RVA=call, target_RVA=dest,
                failure_branches=len(errors), execution_inferred=False)


def _callback_exit(cursor, symbols, method):
    """Follow the return value across trace_leave, including exceptional cleanup."""
    def here():
        return cursor.base + cursor.pos

    def split():
        # Save the first failure on entry to trace_leave. On exit, clear the
        # result if either the runtime status or the pending throwable is set.
        cursor.take(bytes.fromhex('833b00'))
        failure = cursor.relative(b'\x75', 1)
        cursor.take(bytes.fromhex('48837b1000'))
        success = cursor.relative(b'\x74', 1)
        _need(failure == here(), 'Wrong status branch')
        return success

    clean = split()
    cursor.take(bytes.fromhex('c78424e000000001000000'))
    # Save all four words of Context32 at rsp+192.
    for offset in range(0, 32, 8):
        cursor.take(b'\x4c\x8b\x53' + bytes([offset]) if offset else b'\x4c\x8b\x13')
        cursor.take(b'\x4c\x89\x94\x24' + pack('<I', 192 + offset))
    _need(clean == here(), 'Missing trace cleanup')
    _need(cursor.relative(b'\x48\x8d\x0d') == symbols['boom_trace_pool'], 'Wrong trace pool')
    cursor.take(bytes.fromhex('488d942400010000 4c8bc3'))
    leave = here()
    _need(cursor.relative(b'\xe8') == symbols['boom_trace_leave'], 'Wrong trace cleanup')
    cursor.take(bytes.fromhex('83bc24e000000000'))
    skip = cursor.relative(b'\x74', 1)
    for offset in range(0, 32, 8):
        cursor.take(b'\x4c\x8b\x94\x24' + pack('<I', 192 + offset))
        cursor.take(b'\x4c\x89\x53' + bytes([offset]) if offset else b'\x4c\x89\x13')
    _need(skip == here(), 'Wrong context restore branch')
    cursor.take(bytes.fromhex('ff4b0c'))
    clean = split()
    cursor.take(bytes.fromhex('48c784244001000000000000'))
    cleared = cursor.relative(b'\xeb', 1)
    cursor.take(bytes.fromhex('c7030a000000 c7430400000000 c74308') + pack('<I', method))
    _need(clean == cleared == here(), 'Wrong callback result exit')
    # Load the entire saved value, deallocate the frame and return.
    cursor.take(bytes.fromhex('488b842440010000 4881c460010000 415f415e415d415c5f5e5bc3'))
    _need(cursor.pos == len(cursor.code), 'Unexpected bytes after callback return')
    return leave


def verify_long_unary(image, symbols, record, bindings, factory):
    """Bind the linked lload, invokestatic and lreturn to an exact long callback."""
    p = record['contract']
    member, target = p['implementation_member'], p['implementation']
    bridge = record['methods'][2]
    method = bridge['id']
    _need(not p['captures'] and p['interface']['name'] == 'java/util/function/LongUnaryOperator'
          and (p['sam_name'], p['sam_descriptor']) == ('applyAsLong', '(J)J')
          and all(p[k + '_arguments'] == ['J'] and p[k + '_result'] == 'J'
                  for k in ('sam', 'instantiated', 'implementation'))
          and member['descriptor'] == target['descriptor'] == p['instantiated_descriptor'] == '(J)J'
          and target['reference_kind'] == 6 and member['access'] & 0x508 == 8
          and bindings.get(member['owner']) == member['class_id']
          and bridge['class_id'] == record['type_id'] and bridge['code_length'] == 6
          and (bridge['name'], bridge['descriptor']) == ('applyAsLong', '(J)J'),
          'Expected a noncapturing exact static long callback')
    cursor = _frame(image, symbols, method, (0, 2, 5))
    cursor.take(_pc(method, 0))
    # argv[0] is the receiver. The two JVM local slots occupy one x64 word.
    cursor.take(bytes.fromhex('498b442408 4889442440'))
    cursor.take(_pc(method, 2))
    errors = []
    ensure, call, dest = _static_call(cursor, symbols, method, member, factory, errors)
    cursor.take(bytes.fromhex('4889842440010000'))  # mov [rsp+320],rax
    cursor.take(_pc(method, 5))
    _cleanup(cursor, errors)
    leave = _callback_exit(cursor, symbols, method)
    return dict(verified=True, method=method, argument='J', result='J', argv_offset=8,
                value_bits=64, ensure_RVA=ensure, call_RVA=call, target_RVA=dest,
                leave_RVA=leave, failure_branches=len(errors), execution_inferred=False)


def verify_thread_handler(image, symbols, record, bindings, factory):
    """Verify Thread and Throwable forwarding and the entire exceptional return path."""
    p = record['contract']
    member, target = p['implementation_member'], p['implementation']
    bridge = record['methods'][2]
    method = bridge['id']
    args = ['Ljava/lang/Thread;', 'Ljava/lang/Throwable;']
    desc = '(' + ''.join(args) + ')V'
    iface = 'java/lang/Thread$UncaughtExceptionHandler'
    _need(not p['captures'] and p['interface']['name'] == iface
          and p['factory_descriptor'] == '()L' + iface + ';'
          and bindings.get(iface) == p['interface']['class_id']
          and p['sam_name'] == bridge['name'] == 'uncaughtException'
          and all(p[k + '_arguments'] == args and p[k + '_result'] == 'V'
                  for k in ('sam', 'instantiated', 'implementation'))
          and p['sam_descriptor'] == p['instantiated_descriptor'] == bridge['descriptor'] == desc
          and member['descriptor'] == target['descriptor'] == desc
          and member['owner'] == target['owner'] and member['name'] == target['name']
          and target['reference_kind'] == 6 and member['access'] & 0x508 == 8
          and bindings.get(member['owner']) == member['class_id']
          and bridge['class_id'] == record['type_id'] and bridge['code_length'] == 8,
          'Expected an exact static uncaught exception handler')
    cursor = _frame(image, symbols, method, (4, 7))
    # Two aload instructions precede the first traced PC (invokestatic).
    # Skip the generated receiver and copy the two references without narrowing.
    moves = bytes.fromhex('498b442408 4889442440 498b442410 4889442448')
    _need(cursor.pos >= len(moves), 'Missing callback arguments')
    cursor.pos -= len(moves)
    cursor.take(moves)
    cursor.take(_pc(method, 4))
    errors = []
    ensure, call, dest = _static_call(cursor, symbols, method, member, factory, errors)
    cursor.take(_pc(method, 7))
    _cleanup(cursor, errors)
    leave = _callback_exit(cursor, symbols, method)
    return dict(verified=True, method=method, arguments=args, result='V', argv_offsets=[8, 16],
                ensure_RVA=ensure, call_RVA=call, target_RVA=dest, leave_RVA=leave,
                failure_branches=len(errors), execution_inferred=False)
