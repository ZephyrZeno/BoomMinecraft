"""Validate linked System entry wrappers, registered dispatch and imported runtime thunks."""
import importlib.util
from pathlib import Path
from struct import pack


def _load(name):
    spec = importlib.util.spec_from_file_location('system_native_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


B = _load('linked-consumer-bridge')
SYSTEM = _load('verify-batch-system')
require = B._need
RUNTIME = ('boom_vm_current_time_millis', 'boom_vm_nano_time', 'boom_system_arraycopy')


def registration(image, symbols, member, operation):
    """Follow the normal static entry and the indexed native call to the runtime DLL."""
    require(type(operation) is int and 0 <= operation < len(RUNTIME)
            and (member['name'], member['descriptor'], member['access'], operation) in SYSTEM.SPECS,
            'Expected a registered public System method')
    runtime = RUNTIME[operation]
    entry = 'boom_m' + str(member['method'])
    start, native = symbols[entry], symbols[entry + '_native']
    system = symbols['boom_class' + str(member['class_id'])]
    pool = symbols['boom_batch_system_native_pool']
    table = symbols['boom_batch_system_native_table']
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
    # arraycopy also rejects a null argument vector with Context32 status 7.
    if operation == 2:
        code = B._Reader(image.at(native, 44), native, 0)
        code.take(bytes.fromhex('4885c9 7424 833900 751f 4885d2 7508 c70107000000 eb12'))
    else:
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
            and image.at(table + 16 + operation * 8, 8) == pack('<Q', image.base + symbols[runtime]),
            'System registration slot differs')
    for name in ('boom_system_dispatch', runtime):
        target = symbols[name]
        thunk = B._Reader(image.at(target, 6), target, 0)
        require(thunk.relative(b'\xff\x25') == image.iats.get(name), 'Wrong System runtime import')
    return dict(method=member['method'], entry_RVA=start, native_RVA=native,
                table_RVA=table, operation=operation, runtime_symbol=runtime, dispatch_RVA=dispatch)


def verify_call(image, symbols, selection, call):
    """Connect a source and COFF qualified invokestatic to the same linked registration."""
    uid = call['target']
    key, label = str(uid), 'boom_m' + str(uid)
    native = selection['selected_native_methods'].get(key)
    require(native and native['method'] == uid and native['assembly_unit'] == 0
            and key not in selection['selected_methods']
            and label not in selection['unprovided_diagnostic_symbols'],
            'Missing or ambiguous System registration')
    owners = [c for c in selection['selected_classes'] if c['class_id'] == native['class_id']]
    require(len(owners) == 1 and owners[0]['name'] == 'java/lang/System' and owners[0]['diagnostic'] is None
            and owners[0]['source_sha256'] == native['class_sha256'], 'System class differs')
    require(call['kind'] == 'native' and call['opcode'] == 184 and call['label'] == label
            and call['defining_class'] == native['class_id'] and call['end_PC'] == call['PC'] + 3
            and call['member'] == dict(owner='java/lang/System', name=native['name'],
                                       descriptor=native['descriptor'], interface=False),
            'System call does not match the native declaration')
    caller = symbols.get(f"boom_m{call['caller']}_body")
    site = call['call_RVA']
    require(caller is not None and str(call['caller']) in selection['selected_methods']
            and site == caller + call['body_offset'] and site >= caller
            and B._Reader(image.at(site, 5), site, 0).relative(b'\xe8') == symbols[label] == call['adapter_RVA'],
            'System call bypasses its qualified entry')
    route = registration(image, symbols, native, native['operation'])
    return dict(verified=True, caller=call['caller'], PC=call['PC'], call_RVA=site,
                registration=route, execution_inferred=False)
