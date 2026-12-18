"""Bind the two Windows FileDispatcherImpl properties used during class initialization."""
import hashlib
import importlib.util
from pathlib import Path
import struct


_spec = importlib.util.spec_from_file_location('dispatcher_nio', Path(__file__).with_name('nio-io-util.py'))
N = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(N)
require = N.require
OWNER = 'sun/nio/ch/FileDispatcherImpl'
SERVICE = 'boom_nio_dispatcher_property'
PROPERTIES = (('allocationGranularity0', 'J', 'ALLOCATION_GRANULARITY'),
              ('maxDirectTransferSize0', 'I', 'MAX_DIRECT_TRANSFER_SIZE'))


def initializer(raw, code):
    ops = list(N.I.stream(code))
    require(len(ops) >= 5 and ops[-1]['opcode'] == 177, 'Incomplete FileDispatcherImpl initializer')
    results = []
    for op, (name, desc, field) in enumerate(PROPERTIES):
        call, store = ops[-5 + op * 2:-3 + op * 2]
        require(call['opcode'] == 184 and store['opcode'] == 179, 'Expected property call and static store')
        cp = call['operand']['Constant']
        require(raw.member(cp) == dict(owner=OWNER, name=name, descriptor='()' + desc, interface=False)
                and raw.member(store['operand']['Constant']) == dict(owner=OWNER, name=field, descriptor=desc),
                'Wrong file dispatcher member')
        fields = [i for i, f in enumerate(raw.fields) if f['name'] == field and f['descriptor'] == desc
                  and f['access'] == 0x1a and f['constant_value'] is None]
        require(len(fields) == 1, 'Expected one nonconstant private static final field')
        results.append((call['pc'], cp, fields[0]))
    return results


def qualify(cls, blob, selection, trace, diagnostics):
    raw = N.original(cls, blob, OWNER)
    cid, digest = cls['id'], cls['origin']['sha256']
    decl = {(m['name'], m['descriptor']): (uid, m) for uid, m in zip(cls['method_ids'], raw.methods, strict=True)}
    require(len(decl) == len(raw.methods), 'Duplicate dispatcher method')
    caller, start = decl['<clinit>', '()V']
    code = raw.code(start)['bytes']
    require(start['access'] == 8 and selection['selected_methods'].get(str(caller)) ==
            dict(class_id=cid, name='<clinit>', descriptor='()V', code_sha256=hashlib.sha256(code).hexdigest(),
                 source_sha256=digest), 'Missing original dispatcher initializer')
    stops = {s[1]: int(s[2]) for s in N.Z.STUB.finditer(diagnostics)}
    methods = []
    for op, (pc, cp, index) in enumerate(initializer(raw, code)):
        name, desc, field = PROPERTIES[op]
        uid, native = decl[name, '()' + desc]
        label = f'boom_m{uid}'
        row = stops.get(label)
        require(native['access'] == 0x108 and raw.code(native) is None and row
                and str(uid) not in selection['selected_methods']
                and str(uid) not in selection['selected_runtime_provider_natives']
                and selection['unprovided_diagnostic_symbols'].count(label) == 1,
                'Expected a pending dispatcher native')
        require(diagnostics.count(f'boom_diagnostic_row{row} DWORD {row},2,{cid},{uid},{cp},184\n') == 1
                and trace.count(f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{cid}\n'
                                f' DWORD 0,{cid}\n QWORD 0\n') == 1, 'Wrong dispatcher diagnostic or trace')
        methods.append(dict(method=uid, class_id=cid, class_sha256=digest, owner=OWNER, loader='bootstrap',
                            source_id='jdk:java.base', name=name, descriptor='()' + desc, access=native['access'],
                            caller=caller, PC=pc, constant=cp, diagnostic_row=row, field=field, field_index=index,
                            service=SERVICE, operation=op))
    proof = dict(verified=True, methods=methods, full_game_ready=False)
    checked(proof)
    return proof


def checked(proof):
    rows = proof['methods']
    require(proof['verified'] and len(rows) == len(PROPERTIES), 'Incomplete dispatcher property set')
    first = rows[0]
    for i, (name, desc, field) in enumerate(PROPERTIES):
        row = rows[i]
        require(row['name'] == name and row['descriptor'] == '()' + desc and row['field'] == field
                and row['operation'] == i and row['service'] == SERVICE and row['PC'] == first['PC'] + 6 * i
                and row['owner'] == OWNER and row['loader'] == 'bootstrap' and row['source_id'] == 'jdk:java.base'
                and row['access'] == 0x108 and all(row[k] == first[k] for k in ('class_id', 'class_sha256', 'caller')),
                'Wrong dispatcher method or field')
    for key in ('method', 'constant', 'diagnostic_row', 'field_index', 'PC'):
        ids = [r[key] for r in rows]
        lo = 0 if key in ('PC', 'field_index') else 1
        require(len(set(ids)) == len(ids) and all(type(x) is int and lo <= x < 2**32 for x in ids),
                'Aliased or invalid dispatcher metadata')
    require(all(type(x) is int and 0 < x < 2**32 for x in (first['class_id'], first['caller']))
            and first['caller'] not in {r['method'] for r in rows}, 'Invalid dispatcher initializer')
    return rows


def install(selection, diagnostics, proof, source_ref):
    rows = checked(proof)
    removed = {f"boom_m{m['method']}": m['diagnostic_row'] for m in rows}
    pending = selection['unprovided_diagnostic_symbols']
    require(all(pending.count(s) == 1 for s in removed), 'Missing dispatcher diagnostics')
    after, inverse = N.Z.retire(diagnostics, sorted(removed), factories=set(), allowed_missing=set())
    require(N.Z.restore(after, inverse) == diagnostics
            and {r['symbol']: r['row'] for r in inverse['retired']} == removed, 'Wrong dispatcher retirement')
    providers = dict(selection['selected_runtime_provider_natives'])
    for row in rows:
        uid = str(row['method'])
        require(uid not in providers and uid not in selection['selected_methods']
                and str(row['caller']) in selection['selected_methods'], 'Dispatcher selection changed')
        providers[uid] = dict(row, family='NIO_FileDispatcher', qualified_Source=source_ref)
    current = dict(selection, selected_runtime_provider_natives=providers,
                   unprovided_diagnostic_symbols=[s for s in pending if s not in removed])
    delta = N.A.source_difference(selection, current)
    require(delta['source_map_added_counts']['selected_runtime_provider_natives'] == len(rows)
            and not delta['new_method_ids'] and not delta['new_Class_states']
            and set(delta['removed_diagnostic_symbols']) == removed.keys(), 'Wrong dispatcher native delta')
    return current, after, inverse, delta


# SYSTEM_INFO occupies 48 bytes on Win64. The granularity DWORD is at byte 40.
# The direct transfer bound follows the Windows libnio MAX_TRANSMIT_SIZE.
CODE = f""".code
PUBLIC {SERVICE}
{SERVICE} PROC FRAME
 sub rsp,88
 .allocstack 88
 .endprolog
 xor eax,eax
 test rcx,rcx
 jz nio_prop_done
 cmp DWORD PTR [rcx],0
 jne nio_prop_done
 test r9d,r9d
 jz nio_prop_granularity
 cmp r9d,1
 jne nio_prop_bad
 mov eax,07FFFFFFEh
 jmp nio_prop_done
nio_prop_granularity:
 lea rcx,[rsp+32]
 call GetSystemInfo
 movsxd rax,DWORD PTR [rsp+72]
 jmp nio_prop_done
nio_prop_bad:
 mov DWORD PTR [rcx],7
nio_prop_done:
 add rsp,88
 ret
{SERVICE} ENDP
"""


def adapter_unit(proof):
    rows = checked(proof)
    cid = rows[0]['class_id']
    data = [f'boom_class{cid}', N.POOL, 'boom_trace_pool']
    procs = ['boom_class_ensure32', 'boom_trace_enter', 'boom_trace_leave', 'GetSystemInfo']
    bodies = [CODE]
    for row in rows:
        uid = row['method']
        data.append(f'boom_trace_method{uid}')
        bodies.append(f'PUBLIC boom_m{uid}\nPUBLIC boom_m{uid}_native\n')
        bodies.append(N.R.native_adapter(uid, cid, N.POOL, SERVICE, row['operation']))
    return ('option casemap:none\n' + ''.join(f'EXTERN {k}:BYTE\n' for k in data)
            + ''.join(f'EXTERN {k}:PROC\n' for k in procs) + ''.join(bodies) + 'END\n')


def symbols(proof):
    rows = checked(proof)
    names = {N.POOL, SERVICE, f"boom_m{rows[0]['caller']}_body"}
    for r in rows:
        names.update((f"boom_m{r['method']}", f"boom_m{r['method']}_native",
                      f"boom_s{r['class_id']}_{r['field_index']}"))
    return names


def verify(image, addresses, proof):
    require(symbols(proof) | {'GetSystemInfo'} <= addresses.keys(), 'Missing dispatcher symbols')
    frames = {start: end for start, end, _ in image.frames}

    def target(at):
        return at + 4 + struct.unpack('<i', image.at(at, 4))[0]

    def match(at, goal, opcode=b'\xe8'):
        require(at in frames and image.virtual_section(at, frames[at] - at)['flags'] & 0xa0000000 == 0x20000000,
                'Expected dispatcher frame')
        data = image.at(at, frames[at] - at)
        sites = [at + i for i in range(len(data) - len(opcode) - 3)
                 if data.startswith(opcode, i) and target(at + i + len(opcode)) == goal]
        require(len(sites) == 1, 'Missing or ambiguous dispatcher target')
        return sites[0]

    query = match(addresses[SERVICE], addresses['GetSystemInfo'])
    require(image.at(query - 5, 5) == b'\x48\x8d\x4c\x24\x20'
            and image.at(query + 5, 5) == b'\x48\x63\x44\x24\x48', 'Wrong SYSTEM_INFO field')
    order, calls = [], []
    cells = set()
    for row in checked(proof):
        caller = addresses[f"boom_m{row['caller']}_body"]
        label = f"boom_m{row['method']}"
        entry, native = addresses[label], addresses[label + '_native']
        code = image.at(native, 18)
        require(code[:3] == b'\x4c\x8d\x05' and target(native + 3) == addresses[N.POOL]
                and code[7:14] == b'\x41\xb9' + struct.pack('<I', row['operation']) + b'\xe9'
                and target(native + 14) == addresses[SERVICE], 'Wrong dispatcher adapter')
        cell = addresses[f"boom_s{row['class_id']}_{row['field_index']}"]
        require(cell not in cells and cell % 8 == 0 and image.initial_zero(cell, 8)
                and image.virtual_section(cell, 8)['flags'] & 0xa0000000 == 0x80000000,
                'Wrong dispatcher property field')
        cells.add(cell)
        call, store = match(caller, entry), match(caller, cell, b'\x48\x89\x05')
        order.extend((call, store))
        calls.append(dict(uid=row['method'], PC=row['PC'], caller_RVA=call, adapter_RVA=match(entry, native),
                          static_store_RVA=store))
    require(order == sorted(set(order)), 'Dispatcher calls and stores out of order')
    return dict(verified=True, entries=calls, system_call_RVA=query, execution_inferred=False)
