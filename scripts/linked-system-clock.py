"""Check a linked LongSupplier bridge through the registered x64 System clock."""
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location('clock_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


NATIVE = _load('linked-system-native')
B = NATIVE.B
CLOCK = _load('normal-lambda-system-clock')
require = B._need


def _registration(image, symbols, member):
    return NATIVE.registration(image, symbols, member, CLOCK.OPERATIONS[member['name']])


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
