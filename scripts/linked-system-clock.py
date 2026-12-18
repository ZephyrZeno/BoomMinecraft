"""Check a linked LongSupplier bridge through the registered x64 System clock."""
import importlib.util
from pathlib import Path
from struct import pack


def _load(name):
    spec = importlib.util.spec_from_file_location('clock_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


B = _load('linked-consumer-bridge')
CLOCK = _load('normal-lambda-system-clock')
require = B._need


def _registration(image, symbols, member):
    """Follow both normal entry calls and the indexed dispatch through the PE import slots."""
    operation = CLOCK.OPERATIONS[member['name']]
    entry = 'boom_m' + str(member['method'])
    start, native = symbols[entry], symbols[entry + '_native']
    system = symbols['boom_class' + str(member['class_id'])]
    pool = symbols['boom_batch_system_native_pool']
    table = symbols['boom_batch_system_native_table']
    clock = ('boom_vm_current_time_millis', 'boom_vm_nano_time')[operation]
    dispatch = symbols['boom_system_dispatch']
    require(native - start == 72, 'Unexpected native entry boundary')
    code = B._Reader(image.at(start, 72), start, 0)
    code.take(bytes.fromhex('4883ec48 48894c2430 4889542438 4885c9 742e 833900 7529'))
    require(code.relative(b'\x48\x8d\x0d') == system, 'Native System owner differs')
    code.take(bytes.fromhex('488b542430'))
    require(code.relative(b'\xe8') == symbols['boom_class_ensure32'], 'Wrong System initialization')
    code.take(bytes.fromhex('85c0 7514 488b4c2430 488b542438'))
    require(code.relative(b'\xe8') == native, 'Wrong System native entry')
    code.take(bytes.fromhex('4883c448 c3 33c0 4883c448 c3'))
    code = B._Reader(image.at(native, 31), native, 0)
    code.take(bytes.fromhex('4885c9 7417 833900 7512'))
    require(code.relative(b'\x4c\x8d\x05') == pool, 'Different registration pool')
    code.take(b'\x41\xb9' + pack('<I', operation))
    require(code.relative(b'\xe9') == dispatch, 'Wrong native dispatcher')
    code.take(bytes.fromhex('33c0c3'))
    require(image.at(pool, 32) == pack('<IIQQQ', 0x53595350, 1, 0, image.base + table,
                                        image.base + symbols['boom_runtime_type_map']),
            'System registration must start empty with the original table and type map')
    require(image.at(table, 16) == pack('<4I', 0x5359534d, 1, 3, 0)
            and image.at(table + 16 + operation * 8, 8) == pack('<Q', image.base + symbols[clock]),
            'Clock registration slot differs')
    for name in ('boom_system_dispatch', clock):
        target = symbols[name]
        thunk = B._Reader(image.at(target, 6), target, 0)
        require(thunk.relative(b'\xff\x25') == image.iats[name], 'Wrong clock runtime import')
    return dict(method=member['method'], entry_RVA=start, native_RVA=native,
                table_RVA=table, operation=operation, runtime_symbol=clock, dispatch_RVA=dispatch)


def verify(image, symbols, record, bindings, factory, selection):
    plan = record['contract']
    require(CLOCK.domain(plan), 'Expected an exact LongSupplier clock')
    member = plan['implementation_member']
    CLOCK.selected(member, selection, require)
    interface = plan['interface']
    bridge = record['methods'][2]
    method = bridge['id']
    require(bindings.get(member['owner']) == member['class_id']
            and bindings.get(interface['name']) == interface['class_id']
            and bridge['class_id'] == record['type_id'] and bridge['code_length'] == 4
            and (bridge['name'], bridge['descriptor']) == ('getAsLong', '()J')
            and not record['layout']['fields'] and record['layout']['payload_bytes'] == 0,
            'Different native clock bridge or receiver')
    cursor = B._frame(image, symbols, method, (0, 3))
    cursor.take(B._pc(method, 0))
    errors = []
    ensure, call, dest = B._static_call(cursor, symbols, method, member, factory, errors)
    cursor.take(bytes.fromhex('4889842440010000'))
    cursor.take(B._pc(method, 3))
    B._cleanup(cursor, errors)
    leave = B._callback_exit(cursor, symbols, method)
    registration = _registration(image, symbols, member)
    require(registration['entry_RVA'] == dest, 'Bridge bypasses the native method entry')
    return dict(verified=True, method=method, result='J', value_bits=64, call_PC=0, return_PC=3,
                ensure_RVA=ensure, call_RVA=call, target_RVA=dest, leave_RVA=leave,
                failure_branches=len(errors), registration=registration, execution_inferred=False)
