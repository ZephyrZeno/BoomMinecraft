"""Follow a static reference getter through the linked x64 Unsafe dispatcher."""
import struct


TABLE = 'boom_ordinary_field_reference_dispatch_table'
INVOKE = 'boom_batch_virtual_invoke'
INITIALIZE = 'boom_class_ensure32'
POOL = 'boom_java_unsafe_field_pool'
HANDLER = 'boom_unsafe_static_memory_external'
MEMBER = dict(owner='jdk/internal/misc/Unsafe', name='getReference',
              descriptor='(Ljava/lang/Object;J)Ljava/lang/Object;', interface=False)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def binding(proof):
    """Use the resolved original native declaration, independent of slot numbering."""
    loads = [r for r in proof['method_bindings'] if r['opcode'] == 182]
    require(proof['verified'] and len(loads) == 1, 'Expected one original virtual load')
    load = loads[0]
    require(load['member'] == MEMBER and len(load['PCs']) == 1
            and load['native_provider_required'] and not load['Java_body_required']
            and load['complete_receiver_domain_is_final_holder'] and load['access'] & 0x50f == 0x101
            and load['Code_bytes'] is None and load['code_sha256'] is None,
            'Expected a public native Unsafe.getReference on a final holder')
    holder, uid = load['holder'], load['method_uid']
    return holder, uid, load['PCs'][0], f'boom_derived_virtual_{holder}_{uid}'


def symbols(proof):
    holder, uid, _, label = binding(proof)
    return {label, TABLE, INVOKE, f'boom_t{holder}', f'boom_class{holder}', INITIALIZE,
            f'boom_m{uid}', f'boom_m{uid}_native', POOL, HANDLER}


def _bytes(image, rva, size, executable):
    mask = image.virtual_section(rva, size)['flags'] & 0xa0000000
    require(rva > 0 and mask == (0x20000000 if executable else 0), 'Unexpected section permissions')
    raw = image.at(rva, size)
    require(len(raw) == size, 'Truncated linked field provider')
    return raw


def _target(raw, start, offset):
    return start + offset + 4 + struct.unpack_from('<i', raw, offset)[0]


def verify(image, addresses, proof, linked, slots):
    """Check every incoming caller, then the table, class-init gate and native tail call."""
    holder, uid, pc, label = binding(proof)
    require(symbols(proof) <= addresses.keys(), 'Missing field provider symbol')
    thunk, table = addresses[label], addresses[TABLE]
    callers = [s['methods'][0]['id'] for s in slots]
    loads = [r for r in linked if r['label'] == label]
    require(callers and len(set(callers)) == len(callers)
            and [(r['caller'], r['PC']) for r in loads] == [(m, pc) for m in callers],
            'Every getter must use its original virtual load')
    for row in loads:
        at = row['call_RVA']
        code = _bytes(image, at, 5, True)
        require(code[0] == 0xe8 and _target(code, at, 1) == thunk, 'Getter bypasses receiver dispatch')
    code = _bytes(image, thunk, 19, True)
    require(code[:3] == b'\x4c\x8d\x05' and code[7:10] == b'\x4c\x8d\x0d' and code[14] == 0xe9
            and _target(code, thunk, 3) == table and _target(code, thunk, 15) == addresses[INVOKE],
            'Wrong virtual dispatch thunk')
    constraints = _target(code, thunk, 10)
    receiver = image.base + addresses[f'boom_t{holder}']
    require(_bytes(image, constraints, 16, False) == struct.pack('<QQ', receiver, receiver),
            'Wrong symbolic owner or receiver constraint')
    header = struct.unpack('<4I2Q2I', _bytes(image, table, 40, False))
    require(header[:4] == (0x56445350, 1, 1, 0) and header[5:] == (0, 13, 0),
            'Expected one complete reference getter table')
    entry = addresses[f'boom_m{uid}']
    row = _bytes(image, header[4] - image.base, 16, False)
    require(row == struct.pack('<IIQ', holder, 0, image.base + entry), 'Wrong native receiver or target')

    # The regular entry preserves RCX/RDX and returns zero on a pending exception
    # or failed initialization. Validate both branches before following the call.
    body = _bytes(image, entry, 72, True)
    native = addresses[f'boom_m{uid}_native']
    require(body[:27] == bytes.fromhex('4883ec38 48894c2420 4889542428 4885c9 742e 833900 7529 488d0d')
            and _target(body, entry, 27) == addresses[f'boom_class{holder}']
            and body[31:37] == bytes.fromhex('488b542420 e8')
            and _target(body, entry, 37) == addresses[INITIALIZE]
            and body[41:56] == bytes.fromhex('85c0 7514 488b4c2420 488b542428 e8')
            and _target(body, entry, 56) == native
            and body[60:] == bytes.fromhex('4883c438 c3 33c0 4883c438 c3'),
            'Wrong class initialization or native call path')
    tail = _bytes(image, native, 18, True)
    require(tail[:3] == b'\x4c\x8d\x05' and _target(tail, native, 3) == addresses[POOL]
            and tail[7:14] == bytes.fromhex('41b9 09000000 e9')
            and _target(tail, native, 14) == addresses[HANDLER], 'Wrong Unsafe pool, operation or handler')
    return dict(verified=True, holder=holder, declaration=uid, caller_count=len(callers), load_PC=pc,
                dispatcher=thunk, table=table, entry=entry, native=native, operation=9,
                handler=addresses[HANDLER], execution_inferred=False)
