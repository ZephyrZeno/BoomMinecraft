"""Check the x64 Context32 bridge for a narrowing, noncapturing Consumer.

This validates the linked instruction sequence between checkcast and the
void return. The factory, receiver tables and original target are checked
separately by original-static-lambda-implementation-linked.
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
        _need(self.code.startswith(data, self.pos), 'Unexpected Consumer instruction at ' + str(self.pos))
        self.pos += len(data)

    def relative(self, opcode, width=4):
        self.take(opcode)
        _need(self.pos + width <= len(self.code), 'Truncated Consumer displacement')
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
    start = symbols[f'boom_m{method}_body']
    ends = [end for begin, end, _ in image.frames if begin == start]
    _need(len(ends) == 1 and ends[0] > start and
          image.virtual_section(start, ends[0] - start)['flags'] & 0xa0000000 == 0x20000000,
          'Expected one read-only executable Consumer frame')
    code = image.at(start, ends[0] - start)
    marker = _pc(method, 2)
    _need(all(code.count(_pc(method, pc)) == 1 for pc in (2, 5, 8)), 'Ambiguous Consumer trace')
    cursor = _Reader(code, start, code.index(marker))
    cursor.take(marker)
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
          'Consumer target differs from the verified factory edge')
    errors.extend(cursor.status())
    cursor.take(_pc(method, 8))
    done = cursor.relative(b'\xeb', 1)
    _need(bad == start + cursor.pos, 'Invalid argument bypasses failure handling')
    cursor.take(bytes.fromhex('c70307000000 eb06 c70304000000'))
    _need(set(errors) == {start + cursor.pos}, 'Exception bypasses cleanup')
    cursor.take(bytes.fromhex('48c784244001000000000000'))
    _need(done == start + cursor.pos, 'Void return bypasses cleanup')
    cursor.take(bytes.fromhex('c78424e000000000000000'))
    return dict(verified=True, method=method, argument=arg, type_id=bindings[name],
                cast_RVA=cast, ensure_RVA=ensure, call_RVA=call, target_RVA=dest,
                failure_branches=len(errors), execution_inferred=False)
