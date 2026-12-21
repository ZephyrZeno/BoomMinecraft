"""Verify a synthetic interface bridge that widens a no-argument reference return."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


def _load(name):
    spec = spec_from_file_location('bridge_' + name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


STEPS = _load('original-method-steps-linked')
TYPES = _load('original-field-getter-source')
require = STEPS.require


def project(sources, method, call, site, table):
    """Tie the bridge and narrower method to the same original interface and loader."""
    uid, cid = method['UID'], method['Class']
    owner = sources.classes[cid]
    raw = sources.raw(owner)
    index = method['declared_slot']
    require(owner['id'] == cid and raw.name == owner['name'] and owner['origin']['sha256'] == method['Class_SHA256']
            and 0 <= index < len(owner['method_ids']) and owner['method_ids'][index] == uid,
            'Wrong bridge owner or slot')
    decl = raw.methods[index]
    code = raw.code(decl)
    require(method['access'] == 0x1041 and all(decl[k] == method[k] for k in ('access', 'descriptor', 'name'))
            and code and not code['handlers'] and not method['original_handlers']
            and code['max_stack'] == method['max_stack'] == code['max_locals'] == method['max_locals'] == 1
            and sha256(code['bytes']).hexdigest() == method['Code_SHA256']
            and code['bytes'].hex() == method['Code_hex'] and method['emitted_PCs'] == [0, 1, 6],
            'Expected a public synthetic one-local bridge')
    cp = call['constant']
    require(type(cp) is int and 0 < cp <= 65535
            and code['bytes'] == b'\x2a\xb9' + struct.pack('>H', cp) + b'\x01\x00\xb0'
            and call['caller'] == uid and call['kind'] == 'interface-dispatch'
            and call['PC'] == 1 and call['end_PC'] == 6 and call['opcode'] == 185,
            'Expected aload_0, invokeinterface and areturn')
    member, dispatch = raw.member(cp), site['dispatch']
    slot = dispatch['resolved_index']
    require(member == call['member'] and member['interface'] and member['owner'] == raw.name
            and member['name'] == method['name'] and 0 <= slot < len(owner['method_ids']) and slot != index
            and owner['method_ids'][slot] == site['resolved_method'] == table['resolved_method']
            and all(raw.methods[slot][f] == member[f] for f in ('name', 'descriptor'))
            and not raw.methods[slot]['access'] & 8, 'Different interface declaration')
    require(site['caller_class'] == cid == dispatch['symbolic_owner'] == dispatch['receiver_constraint']
            == dispatch['resolved_owner'] and site['class_sha256'] == method['Class_SHA256']
            and site['constant'] == cp and call['label'] == site['label'] == f'boom_batch_call_{cid}_{cp}_185'
            and uid in site['caller_methods'] and site['opcode'] == 185 and site['table'] == table['id']
            and table['interface'] and dispatch['interface'] and not site['diagnostic'] and not table['diagnostic'],
            'Different interface dispatch site')
    narrow, wide = member['descriptor'], method['descriptor']
    require(site['descriptor'] == narrow and narrow != wide and narrow.startswith('()L') and wide.startswith('()L')
            and TYPES.valid_return(narrow[2:], wide[2:], sources=sources, loader=owner['origin']['loader']),
            'Return types are not covariant in this loader')
    return dict(UID=uid, call=call, table=table['id'], return_type=wide[2:], declared_return=narrow[2:],
                resolved_method=site['resolved_method'], execution_inferred=False)


def verify(image, symbols, materialized, method, assembly, plan):
    """Verify the Win64 receiver, exception branches and reference result in the linked body."""
    uid = method['UID']
    require(uid == plan['UID'] and method['emitted_PCs'] == [0, 1, 6], 'Wrong bridge method')
    edge, = STEPS.verify(image, symbols, materialized, method, assembly, [plan['call']])
    start = symbols[f'boom_m{uid}_body']
    end, = [b for a, b, _ in materialized['runtime_functions'] if a == start]
    body = image.at(start, end - start)
    spans = STEPS._trace(body, uid, method['emitted_PCs'], assembly)
    _, lo, hi = spans[0]
    _, invoke, finish = spans[1]
    load = bytes.fromhex('488b8424 c8000000')
    store = bytes.fromhex('48898424 c8000000')
    require(body[lo:hi] == bytes.fromhex('488b8424 c0000000') + store, 'Changed bridge receiver')
    call = edge['call_RVA'] - start
    position = bytes.fromhex('41c74204 01000000 41c74208') + struct.pack('<I', uid)
    context = bytes.fromhex('4c8b542430')
    check = context + position + bytes.fromhex('4883bc24 c8000000 00')
    prepare = load + bytes.fromhex('4889442440 488b4c2430 488d542440')
    null = context + bytes.fromhex('41c702 04000000') + position
    result = finish + (invoke - hi)
    fail = result + len(load) + 2
    require(body[invoke:call] == check + b'\x75' + bytes([len(null) + 2]) + null
            + b'\xeb' + bytes([fail - call + len(prepare)]) + prepare, 'Different bridge argument or null guard')
    require(body[call + 5:finish] == context + bytes.fromhex('41833a00 75')
            + bytes([fail - finish + len(store)]) + store, 'Changed exception check or result slot')
    require(body[result:fail] == load + bytes.fromhex('eb0c'), 'Different reference return')
    require(body[fail:fail + 6] == bytes.fromhex('488b4c2430 e8')
            and start + fail + 10 + struct.unpack_from('<i', body, fail + 6)[0] == symbols['boom_exception_materialize']
            and body[fail + 10:fail + 20] == bytes.fromhex('33c0 48898424 00010000'), 'Wrong shared exit')
    return dict(verified=True, UID=uid, edge=edge, return_RVA=start + result, failure_RVA=start + fail,
                execution_inferred=False)
