"""Check linked x64 Context32 bridges for static callbacks.

The factory, receiver tables and target are verified separately by
original-static-lambda-implementation-linked.
"""
import re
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
    return _narrowing_bridge(image, symbols, method, args[0], member, bindings, factory, result_type='V')


def verify_to_int(image, symbols, record, bindings, factory):
    """Verify a narrowing static ToIntFunction through its 32-bit return and exception exits."""
    p = record['contract']
    member, target = p['implementation_member'], p['implementation']
    bridge = record['methods'][2]
    args = p['instantiated_arguments']
    signature = ('applyAsInt', '(Ljava/lang/Object;)I')
    _need(not p['captures'] and p['interface']['name'] == 'java/util/function/ToIntFunction'
          and (p['sam_name'], p['sam_descriptor']) == (bridge['name'], bridge['descriptor']) == signature
          and bridge['class_id'] == record['type_id'] and bridge['code_length'] == 9
          and p['sam_arguments'] == ['Ljava/lang/Object;'] and len(args) == 1
          and p['instantiated_descriptor'] == '(' + args[0] + ')I'
          and p['implementation_arguments'] in (args, p['sam_arguments'])
          and all(p[k + '_result'] == 'I' for k in ('sam', 'instantiated', 'implementation'))
          and target['reference_kind'] == 6 and member['access'] & 0x508 == 8
          and member['owner'] == target['owner'] and member['name'] == target['name']
          and member['descriptor'] == target['descriptor'] == '(' + p['implementation_arguments'][0] + ')I',
          'Expected a narrowing static ToIntFunction bridge')
    return _narrowing_bridge(image, symbols, bridge['id'], args[0], member, bindings, factory, result_type='I')


def verify_captured_to_int(image, symbols, record, bindings, factory):
    """Check the int payload, the erased reference cast and the 32-bit result together."""
    plan = record['contract']
    ctor, create, sam = record['methods']
    iface = 'java/util/function/ToIntFunction'
    member, target = plan['implementation_member'], plan['implementation']
    args = plan['instantiated_arguments']
    _need(plan['interface']['name'] == iface and bindings.get(iface) == plan['interface']['class_id']
          and plan['captures'] == ['I'] and len(args) == 1
          and plan['sam_name'] == sam['name'] == 'applyAsInt'
          and plan['sam_descriptor'] == sam['descriptor'] == '(Ljava/lang/Object;)I'
          and plan['sam_arguments'] == ['Ljava/lang/Object;']
          and plan['instantiated_descriptor'] == '(' + args[0] + ')I'
          and plan['implementation_arguments'] == ['I', args[0]]
          and all(plan[k + '_result'] == 'I' for k in ('sam', 'instantiated', 'implementation'))
          and ctor['descriptor'] == '(I)V'
          and create['descriptor'] == plan['factory_descriptor'] == '(I)L' + iface + ';'
          and member['descriptor'] == target['descriptor'] == '(I' + args[0] + ')I'
          and member['access'] & 0x508 == 8 and target['reference_kind'] == 6
          and member['owner'] == target['owner'] and member['name'] == target['name']
          and all(m['class_id'] == record['type_id'] for m in record['methods'])
          and [m['code_length'] for m in record['methods']] == [11, 10, 13],
          'Expected a static ToIntFunction with one captured int')
    (_, load), = _capture_setup(image, symbols, record, factory)
    proof = _narrowing_bridge(image, symbols, sam['id'], args[0], member, bindings, factory,
                              result_type='I', capture_load=load)
    return dict(proof, capture_bits=32, capture_offset=record['layout']['fields'][0]['offset'],
                argument_slot=1, call_PC=9)


def _checked_reference(cursor, symbols, index, type_id):
    """Check the nullable heap reference before the runtime cast."""
    start = cursor.base
    cursor.take(_read_arg(index) + bytes.fromhex('4889842448010000 4885c0'))
    null = cursor.relative(b'\x74', 1)
    _need(cursor.relative(b'\x48\x8b\x0d') == symbols['boom_heap_ptr'], 'Wrong heap')
    cursor.take(b'\x48\x8b\xd0')
    _need(cursor.relative(b'\xe8') == symbols['boom_heap_contains'], 'Wrong ownership check')
    cursor.take(b'\x85\xc0')
    bad = cursor.relative(b'\x0f\x84')
    _need(null == start + cursor.pos, 'Null argument bypasses the cast')
    cursor.take(bytes.fromhex('488b8c2448010000'))
    _need(cursor.relative(b'\x48\x8d\x15') == symbols['boom_runtime_type_map'] and
          cursor.relative(b'\x4c\x8d\x05') == symbols[f'boom_t{type_id}'], 'Wrong checkcast type')
    cursor.take(b'\x4c\x8b\xcb')
    cast = start + cursor.pos
    _need(cursor.relative(b'\xe8') == symbols['boom_runtime_cast'], 'Wrong cast helper')
    errors = list(cursor.status())
    return cast, bad, errors


def verify_captured_function(image, symbols, record, bindings, factory):
    """Check a static Function with one captured reference and a narrowed argument."""
    return _verify_reference_capture(image, symbols, record, bindings, factory, predicate=False)


def verify_captured_predicate(image, symbols, record, bindings, factory):
    """Check Predicate.test from its factory through the boolean return slot."""
    return _verify_reference_capture(image, symbols, record, bindings, factory, predicate=True)


def _verify_reference_capture(image, symbols, record, bindings, factory, *, predicate):
    plan = record['contract']
    ctor, create, sam = record['methods']
    iface = 'java/util/function/Predicate' if predicate else 'java/util/function/Function'
    name = 'test' if predicate else 'apply'
    erased = 'Z' if predicate else 'Ljava/lang/Object;'
    member, target = plan['implementation_member'], plan['implementation']
    capture, = plan['captures']
    arg, = plan['instantiated_arguments']
    result = plan['instantiated_result']
    descriptor = '(' + capture + arg + ')' + result
    if predicate:
        _need(result == 'Z' and target.get('interface') is False, 'Expected a static boolean predicate')
    references = (capture, arg) if predicate else (capture, arg, result)
    _need(plan['interface']['name'] == iface and bindings.get(iface) == plan['interface']['class_id']
          and all(re.fullmatch(r'\[*(?:L[^;\[()]+;|\[[ZBCSIJFD])', d) for d in references)
          and plan['sam_name'] == sam['name'] == name
          and plan['sam_descriptor'] == sam['descriptor'] == '(Ljava/lang/Object;)' + erased
          and plan['sam_arguments'] == ['Ljava/lang/Object;'] and plan['sam_result'] == erased
          and plan['instantiated_descriptor'] == '(' + arg + ')' + result
          and plan['implementation_arguments'] == [capture, arg] and plan['implementation_result'] == result
          and ctor['descriptor'] == '(' + capture + ')V'
          and create['descriptor'] == plan['factory_descriptor'] == '(' + capture + ')L' + iface + ';'
          and member['descriptor'] == target['descriptor'] == descriptor
          and member['access'] & 0x508 == 8 and target['reference_kind'] == 6
          and member['owner'] == target['owner'] and member['name'] == target['name']
          and all(m['class_id'] == record['type_id'] for m in record['methods'])
          and [m['code_length'] for m in record['methods']] == [11, 10, 13],
          'Expected a static callback with one captured reference')
    capture_name = capture if capture.startswith('[') else capture[1:-1]
    _need(capture_name in bindings, 'Missing capture class binding')
    (_, load), = _capture_setup(image, symbols, record, factory, capture_type=bindings[capture_name])
    proof = _narrowing_bridge(image, symbols, sam['id'], arg, member, bindings, factory,
                              result_type=result, capture_load=load)
    return dict(proof, capture_type=bindings[capture_name], capture_bits=64, argument_slot=1, call_PC=9,
                capture_offset=record['layout']['fields'][0]['offset'])


def _narrowing_bridge(image, symbols, method, arg, member, bindings, factory, *, result_type, capture_load=None):
    _need(arg.startswith('[') or arg.startswith('L') and arg.endswith(';') and arg != 'Ljava/lang/Object;',
          'Expected a narrower reference type')
    name = arg if arg.startswith('[') else arg[1:-1]
    _need(name in bindings and bindings.get(member['owner']) == member['class_id'],
          'Missing cast or declaring class binding')
    slot = int(capture_load is not None)
    cast_pc = 2 + 4 * slot
    pcs = (cast_pc, cast_pc + 3, cast_pc + 6)
    cursor = _frame(image, symbols, method, (1, *pcs) if slot else pcs)
    if slot:
        cursor.take(_pc(method, 1))
        cursor.take(capture_load + _write_arg(0))
    cursor.take(_pc(method, cast_pc))
    cast, bad, errors = _checked_reference(cursor, symbols, 1, bindings[name])
    cursor.take(_write_arg(slot))
    cursor.take(_pc(method, cast_pc + 3))
    ensure, call, dest = _static_call(cursor, symbols, method, member, factory, errors)
    if result_type == 'I':
        # mov eax,eax clears the upper 32 bits before saving the Java int in the return slot.
        cursor.take(bytes.fromhex('8bc0 4889842440010000'))
    elif result_type == 'Z':
        # The Java boolean occupies the low bit of the 64-bit return slot.
        cursor.take(bytes.fromhex('83e001 4889842440010000'))
    elif result_type != 'V':
        cursor.take(bytes.fromhex('4889842440010000'))
    cursor.take(_pc(method, cast_pc + 6))
    _cleanup(cursor, errors, bad)
    # A Consumer has no Java result, but still leaves the trace frame and
    # restores the first pending exception before returning to its caller.
    leave = _callback_exit(cursor, symbols, method)
    result = dict(verified=True, method=method, argument=arg, type_id=bindings[name],
                  cast_RVA=cast, ensure_RVA=ensure, call_RVA=call, target_RVA=dest,
                  leave_RVA=leave, failure_branches=len(errors), execution_inferred=False)
    if result_type != 'V':
        result.update(value_bits={'Z': 1, 'I': 32}.get(result_type, 64), result=result_type)
    return result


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


def verify_initializer_predicate(image, symbols, spec, edges):
    """Follow exact I/Z arguments and a boolean return across one static interface call."""
    method, target, args = spec['method'], spec['target'], spec['arguments']
    _need(1 <= len(args) <= 15 and all(arg in ('I', 'Z') for arg in args),
          'Expected exact int or boolean arguments')
    # Each generated iload has a one-byte local index. invokestatic occupies three bytes.
    invoke_pc = 2 * len(args)
    pcs = [*range(0, invoke_pc, 2), invoke_pc, invoke_pc + 3]
    cursor = _frame(image, symbols, method, pcs)
    for index, arg in enumerate(args):
        cursor.take(_pc(method, pcs[index]))
        # Value slot zero holds the receiver. The static implementation takes no receiver.
        cursor.take(bytes.fromhex('418b4424') + bytes([8 * (index + 1)]))
        cursor.take(bytes.fromhex('83e001' if arg == 'Z' else '8bc0'))
        cursor.take(_write_arg(index))
    cursor.take(_pc(method, invoke_pc))
    matching = [edge for edge in edges if edge['caller'] == method]
    _need(len(matching) == 1 and matching[0]['callee'] == f'boom_m{target}',
          'Expected one predicate call to the selected implementation')
    member = dict(method=target, class_id=spec['owner'])
    factory = dict(edges=[dict(matching[0], callee=target)])
    errors = []
    ensure, call, dest = _static_call(cursor, symbols, method, member, factory, errors)
    cursor.take(bytes.fromhex('83e001 4889842440010000'))
    cursor.take(_pc(method, invoke_pc + 3))
    _cleanup(cursor, errors)
    leave = _callback_exit(cursor, symbols, method)
    return dict(verified=True, method=method, target=target, arguments=args, result='Z',
                call_PC=invoke_pc, return_PC=invoke_pc + 3, ensure_RVA=ensure,
                call_RVA=call, target_RVA=dest, leave_RVA=leave,
                failure_branches=len(errors), execution_inferred=False)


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


def _read_arg(index):
    """mov rax,[r12+8*index] from the generated method's value array."""
    return bytes.fromhex('498b0424') if not index else bytes.fromhex('498b4424') + bytes([index * 8])


def _write_arg(index):
    offset = 64 + 8 * index
    if offset < 128:
        return bytes.fromhex('48894424') + bytes([offset])
    return bytes.fromhex('48898424') + pack('<I', offset)


def _capture_moves(field):
    """Return the exact constructor store and SAM load for one payload slot."""
    offset = field['offset']
    ref = field['reference']
    width = 8 if ref else 4 if field['descriptor'] == 'I' else 1
    _need(type(offset) is int and 0 <= offset <= 0x7f and field['storage_bytes'] == width,
          'Invalid capture offset or width')
    address = bytes([0x46, offset]) if offset else b'\x06'
    if ref:
        return b'\x49\x89' + address, b'\x49\x8b' + address
    if field['descriptor'] == 'I':
        return bytes.fromhex('8bc0 4189') + address, bytes.fromhex('418b') + address
    _need(field['descriptor'] == 'Z', 'Only boolean and int scalar captures expected')
    # JVM putfield truncates a boolean to its low bit. getfield zero extends.
    return bytes.fromhex('83e001 4188') + address, bytes.fromhex('410fb6') + address


def _capture_fields(image, symbols, record):
    cid = record['type_id']
    layout, descriptors = record['layout'], record['contract']['captures']
    fields = layout['fields']
    widths = {'Z': 1, 'I': 4}
    refs = sum(t not in widths for t in descriptors)
    size = sum(widths.get(t, 8) for t in descriptors)
    # The reference-only emitter uses declaration order and omits the permutation.
    order = layout.get('physical_field_order')
    if 'physical_field_order' not in layout and record['contract'].get('rule') == 'normal-lambda-static-reference-v1':
        _need(refs == len(fields), 'Expected only reference captures')
        order = list(range(len(fields)))
    _need(len(fields) == len(descriptors) <= 15
          and layout['abi'] == 2 and layout['reference_prefix'] == refs and layout['payload_bytes'] == size
          and order == sorted(range(len(fields)), key=lambda i: descriptors[i] in widths),
          'Wrong reference prefix, field order or capture size')
    expected = pack('<IIQII', 0x4f424a43, 2, size, refs, len(fields))
    _need(image.at(symbols[f'boom_layout{cid}'], len(expected)) == expected, 'Wrong linked capture layout')
    positions = [8 * refs, 0]
    moves = []
    for index, (field, desc) in enumerate(zip(fields, descriptors)):
        ref = desc not in widths
        width = widths.get(desc, 8)
        offset = positions[ref]
        positions[ref] += width
        _need((not ref or desc.startswith(('L', '['))) and field['index'] == index
              and field['id'] == fields[0]['id'] + index and field['descriptor'] == desc
              and field['reference'] is ref and field['offset'] == offset, 'Wrong capture field')
        addr = symbols[f"boom_batch_field_record{field['id']}"]
        data = image.at(addr, 32)
        _need(data[:24] == pack('<6I', 0x464d4150, 1, 1, width, int(ref), 0),
              'Different field map or GC kind')
        row = unpack_from('<Q', data, 24)[0] - image.base
        _need(row > 0 and image.at(row, 8) == pack('<II', cid, offset), 'Wrong field owner or offset')
        moves.append(_capture_moves(field))
    return moves


def _factory_edge(cursor, symbols, edges, caller, callee):
    cursor.take(bytes.fromhex('488bcb 488d542440'))
    call = cursor.base + cursor.pos
    dest = cursor.relative(b'\xe8')
    _need(dest == symbols[f'boom_m{callee}'] and
          [edge for edge in edges if edge['caller'] == caller] ==
          [dict(caller=caller, callee=callee, call_RVA=call, target_RVA=dest)],
          'Different constructor call')
    return list(cursor.status())


def verify_thread_factory(image, symbols, record, bindings, factory):
    """Check the linked factory, constructor and newThread after static target admission."""
    p = record['contract']
    member = p['implementation_member']
    ctor, create, sam = record['methods']
    iface = 'java/util/concurrent/ThreadFactory'
    args = '(Ljava/lang/Runnable;)Ljava/lang/Thread;'
    prefix = '(' + ''.join(p['captures'])
    count = len(p['captures'])
    _need(p['interface']['name'] == iface and bindings.get(iface) == p['interface']['class_id']
          and p['sam_name'] == sam['name'] == 'newThread'
          and p['sam_descriptor'] == p['instantiated_descriptor'] == sam['descriptor'] == args
          and ctor['descriptor'] == prefix + ')V'
          and create['descriptor'] == p['factory_descriptor'] == prefix + ')L' + iface + ';'
          and member['descriptor'] == p['implementation']['descriptor'] == prefix + args[1:]
          and member['access'] & 0x508 == 8 and p['implementation']['reference_kind'] == 6
          and bindings.get(member['owner']) == member['class_id']
          and all(m['class_id'] == record['type_id'] for m in record['methods'])
          and [m['code_length'] for m in record['methods']] == [5 + 6 * count, 8 + 2 * count, 6 + 4 * count],
          'Expected an exact static ThreadFactory implementation')
    _need('Z' in p['captures'] and 'I' not in p['captures'], 'Expected a ThreadFactory with boolean captures')
    proof = _captured_call(image, symbols, record, factory, integer=False)
    return dict(proof, runnable_slot=count, result='Ljava/lang/Thread;')


def verify_array_int_function(image, symbols, record, bindings, factory):
    """Verify the erased apply bridge for either array creation or array indexing."""
    return _verify_int_function(image, symbols, record, bindings, factory, array=True)


def verify_reference_int_function(image, symbols, record, bindings, factory):
    """Verify an exact int argument and a non-array object result through erased apply."""
    return _verify_int_function(image, symbols, record, bindings, factory, array=False)


def _verify_int_function(image, symbols, record, bindings, factory, *, array):
    p = record['contract']
    member, target = p['implementation_member'], p['implementation']
    ctor, create, sam = record['methods']
    iface, signature = 'java/util/function/IntFunction', ('apply', '(I)Ljava/lang/Object;')
    result, captures = p['implementation_result'], p['captures']
    count = len(captures)
    if not array:
        _need(isinstance(captures, list) and count <= 15
              and all(isinstance(t, str) and re.fullmatch(r'L[^.;\[/]+(?:/[^.;\[/]+)*;', t)
                      for t in captures), 'Expected only object captures in an object mapper')
        element = result
    elif captures:
        element = result
        descriptor = '[' + element
        _need(captures in ([descriptor], [descriptor, 'I'], ['I', descriptor, element]),
              'Expected an array, an array and bound, or a bound, array and matching fallback')
    else:
        _need(captures == [] and result.startswith('['), 'Expected a noncapturing array factory')
        element = result[1:]
    prefix = '(' + ''.join(captures)
    _need(re.fullmatch(r'L[^.;\[/]+(?:/[^.;\[/]+)*;', element)
          and p['interface']['name'] == iface
          and bindings.get(iface) == p['interface']['class_id']
          and (sam['name'], sam['descriptor']) == (p['sam_name'], p['sam_descriptor']) == signature
          and p['sam_arguments'] == p['instantiated_arguments'] == ['I']
          and p['sam_result'] == 'Ljava/lang/Object;' and p['instantiated_result'] == result
          and p['instantiated_descriptor'] == '(I)' + result
          and p['implementation_arguments'] == [*captures, 'I']
          and ctor['descriptor'] == prefix + ')V'
          and create['descriptor'] == p['factory_descriptor'] == prefix + ')L' + iface + ';'
          and member['descriptor'] == target['descriptor'] == prefix + 'I)' + result
          and member['access'] & 0x508 == 8 and target['reference_kind'] == 6
          and member['owner'] == target['owner'] and member['name'] == target['name']
          and bindings.get(member['owner']) == member['class_id']
          and all(m['class_id'] == record['type_id'] for m in record['methods'])
          and [m['code_length'] for m in record['methods']] == [5 + 6 * count, 8 + 2 * count, 6 + 4 * count],
          'Expected a static IntFunction with an exact int argument and reference result')
    proof = _captured_call(image, symbols, record, factory, integer=True)
    if not array:
        return dict(proof, argument_slot=count, argument_bits=32, result=result, result_bits=64)
    if not captures:
        return dict(proof, length_slot=0, length_bits=32, result=result, result_bits=64)
    return dict(proof, index_slot=count, index_bits=32, result=result, result_bits=64)


def _capture_setup(image, symbols, record, factory, *, capture_type=None):
    """Verify the payload layout and the copy from factory arguments into the new object."""
    ctor_id, create_id, _ = (m['id'] for m in record['methods'])
    moves = _capture_fields(image, symbols, record)
    count = len(moves)

    # The receiver occupies constructor cell zero. Copy captures in declaration order.
    call_pc = 4 + 2 * count
    cursor = _frame(image, symbols, create_id, (call_pc, call_pc + 3))
    copy = bytes.fromhex('4c8bf0 4889442440') + b''.join(
        _read_arg(i) + _write_arg(i + 1) for i in range(count))
    _need(cursor.pos >= len(copy), 'Missing factory arguments')
    cursor.pos -= len(copy)
    errors, bad = [], None
    if capture_type is not None:
        # The last pc 0 before the constructor arguments checks the captured value.
        check = _pc(create_id, 0)
        start = cursor.code.rfind(check, 0, cursor.pos)
        _need(start >= 0, 'Missing capture check')
        cursor.pos = start + len(check)
        _, bad, errors = _checked_reference(cursor, symbols, 0, capture_type)
        _need(cursor.relative(b'\x48\x8b\x0d') == symbols['boom_heap_ptr'], 'Wrong allocation heap')
        _need(cursor.relative(b'\x48\x8d\x15') == symbols[f"boom_layout{record['type_id']}"],
              'Wrong allocation layout')
        cursor.take(b'\x4c\x8b\xc3')
        _need(cursor.relative(b'\xe8') == symbols['boom_object_new'], 'Wrong allocator')
        for test in ('833b00', '48837b1000', '4885c0'):
            cursor.take(bytes.fromhex(test))
            op = 0x74 if test == '4885c0' else 0x75
            if cursor.code[cursor.pos:cursor.pos + 1] == bytes([op]):
                errors.append(cursor.relative(bytes([op]), 1))
            else:
                errors.append(cursor.relative(bytes([0x0f, op + 0x10])))
    cursor.take(copy)
    cursor.take(_pc(create_id, call_pc))
    errors.extend(_factory_edge(cursor, symbols, factory['edges'], create_id, ctor_id))
    cursor.take(bytes.fromhex('4c89b42440010000'))
    cursor.take(_pc(create_id, call_pc + 3))
    _cleanup(cursor, errors, bad)
    _callback_exit(cursor, symbols, create_id)

    cursor = _frame(image, symbols, ctor_id, (1, 4 + 6 * count))
    cursor.take(_pc(ctor_id, 1))
    cursor.take(bytes.fromhex('4c89742440'))
    errors = _factory_edge(cursor, symbols, factory['edges'], ctor_id, record['object_constructor']['method'])
    for index, (store, _) in enumerate(moves):
        cursor.take(_read_arg(index + 1))
        cursor.take(_pc(ctor_id, 7 + 6 * index))
        cursor.take(store)
    cursor.take(_pc(ctor_id, 4 + 6 * count))
    _cleanup(cursor, errors)
    _callback_exit(cursor, symbols, ctor_id)
    return moves


def _captured_call(image, symbols, record, factory, *, integer):
    mid = record['methods'][2]['id']
    member = record['contract']['implementation_member']
    moves = _capture_setup(image, symbols, record, factory)
    count = len(moves)

    # The static method receives all captures followed by the single SAM argument.
    call_pc = 4 * count + 2
    pcs = [1 + 4 * i for i in range(count)]
    if integer:
        pcs.append(4 * count)
    cursor = _frame(image, symbols, mid, (*pcs, call_pc, call_pc + 3))
    for index, (_, load) in enumerate(moves):
        cursor.take(_pc(mid, 1 + 4 * index))
        cursor.take(load + _write_arg(index))
    if integer:
        cursor.take(_pc(mid, 4 * count))
        # argv[0] holds the receiver. iload 1 reads just the low 32 bits of argv[1].
        cursor.take(bytes.fromhex('418b442408 8bc0') + _write_arg(count))
    else:
        cursor.take(_read_arg(1) + _write_arg(count))
    cursor.take(_pc(mid, call_pc))
    errors = []
    ensure, call, dest = _static_call(cursor, symbols, mid, member, factory, errors)
    cursor.take(bytes.fromhex('4889842440010000'))
    cursor.take(_pc(mid, call_pc + 3))
    _cleanup(cursor, errors)
    leave = _callback_exit(cursor, symbols, mid)
    return dict(verified=True, method=mid, capture_offsets=[f['offset'] for f in record['layout']['fields']],
                call_PC=call_pc, ensure_RVA=ensure,
                call_RVA=call, target_RVA=dest, leave_RVA=leave, failure_branches=len(errors),
                execution_inferred=False)
