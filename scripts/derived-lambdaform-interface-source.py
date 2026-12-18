"""Qualify Java 21's generated DirectMethodHandle interface entry.

Replay the real class bytes, including checkReceiver and classData. The
receiver check is ordinary invokevirtual dispatch. The final invokestatic
uses a full kind-4 key and never calls the erased native declaration.
"""
import hashlib
import importlib.util
from pathlib import Path
import struct


def _load(name):
    path = Path(__file__).with_name(name + '.py')
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


L = _load('derived-lambdaform-leaf-source')
mixed_occupancy = _load('derived-lambdaform-reference-projection-source').mixed_occupancy
C, F, N, require = L.C, L.F, L.N, L.require
PROFILE = 'lambdaform-dmh-interface'
SCHEMA = 'source_bound_LambdaForm_interface_entry_v1'
OBJECT = 'Ljava/lang/Object;'
MEMBER = 'Ljava/lang/invoke/MemberName;'
DMH = 'java/lang/invoke/DirectMethodHandle'
HANDLE = 'java/lang/invoke/MethodHandle'
HELPER = f'({OBJECT}){OBJECT}'
HANDLER = 'boom_mhn_intrinsic_signature_invoke'
TYPES = {OBJECT: 'Object', 'I': 'I', 'J': 'J', 'F': 'F', 'D': 'D'}
LOADS = {OBJECT: 25, 'I': 21, 'J': 22, 'F': 23, 'D': 24}
RETURNS = {OBJECT: 176, 'I': 172, 'J': 173, 'F': 174, 'D': 175, 'V': 177}


def local(op, opcode, index):
    """Accept compact, normal and wide encodings of the exact local."""
    compact = 75 if opcode == 58 else 26 + (opcode - 21) * 4
    code = op['wide_opcode'] or op['opcode']
    return (code == opcode or index < 4 and code == compact + index) and op['operand'] == {'Local': index}


def entry_shape(descriptor, ops):
    params, result = C.P.signature(descriptor)
    require(2 <= len(params) <= 32 and params[:2] == [OBJECT, OBJECT]
            and all(t in TYPES for t in params) and result in RETURNS,
            'Expected explicit MethodHandle, receiver and basic arguments')
    require(len(ops) == 13 + len(params) and ops[0]['pc'] == 0
            and all(a['next'] == b['pc'] for a, b in zip(ops, ops[1:])),
            'Incomplete interface entry')
    slots, cursor = [], 0
    for t in params:
        slots.append(cursor)
        cursor += 2 if t in ('J', 'D') else 1
    require(local(ops[0], 25, 0) and ops[1]['opcode'] == 184 and local(ops[2], 58, cursor)
            and local(ops[3], 25, 0) and [i['opcode'] for i in ops[4:6]] == [192, 89]
            and local(ops[6], 58, 0) and local(ops[7], 25, 1) and ops[8]['opcode'] == 182
            and local(ops[9], 58, cursor + 1) and local(ops[10], 25, cursor + 1),
            'Original lookup, cast and checked receiver flow required')
    require(all(local(i, LOADS[t], slot) for i, t, slot in
                zip(ops[11:-4], params[2:], slots[2:], strict=True))
            and local(ops[-4], 25, cursor)
            and [op['opcode'] for op in ops[-3:]] == [192, 184, RETURNS[result]],
            'Ordered arguments, saved MemberName and exact return required')
    return dict(argument_count=len(params), entry_slots=cursor, result=result,
                input_reference_locals=[slot for slot, t in zip(slots, params) if t == OBJECT],
                check_PC=ops[8]['pc'], interface_PC=ops[-2]['pc'], return_PC=ops[-1]['pc'],
                target_descriptor='(' + ''.join(params[1:]) + MEMBER + ')' + result)


def qualify(sources, parent, capture):
    req = N.read(capture)
    require(req['available'] and req['complete_original_arguments_observed']
            and req['parent_build'] == parent, 'Actual parent capture required')
    data = N.checked(req['classfile']).read_bytes()
    raw = C.I.Source(data)
    name, methods = F.original_methods(data)
    require(data[:8] == bytes.fromhex('cafebabe00000041')
            and name == raw.name == req['name']['text'] == 'java/lang/invoke/LambdaForm$DMH'
            and raw.access == 0x30 and raw.parent == 'java/lang/Object' and not raw.interfaces
            and all(k not in ('InnerClasses', 'EnclosingMethod', 'NestHost', 'NestMembers') for k, _ in raw.attrs)
            and raw.fields == [dict(name='_D_0', descriptor='Ljava/lang/invoke/LambdaForm;',
                                    access=24, constant_value=None)], 'Unexpected DMH class layout')
    lookup, datum = req['lookup_class'], req['class_data']
    require(req['offset'] == 0 and req['length'] == len(data) <= 1048576
            and req['definition_flags'] == 10 and req['initialize'] == 1
            and lookup['represented_type_id'] == datum['type_id'] == 4925
            and lookup['loader_index'] == lookup['module_index'] == 0 and datum['oop']
            and req['loader_argument']['oop'] == req['protection_domain']['oop'] == 0,
            'Expected initialized bootstrap LambdaForm and original class data')
    entry = N.static_entry_pair(methods)
    require(entry['name'] == 'invokeInterface', 'Expected the DMH interface entry')
    code, init = [raw.code(m) for m in raw.methods]
    require(not code['handlers'] and not init['handlers'], 'Unqualified exception region')
    ops, clinit = [list(C.I.stream(b['bytes'])) for b in (code, init)]
    shape = entry_shape(entry['descriptor'], ops)
    require([i['opcode'] for i in clinit] in ([18, 184, 192, 179, 177], [19, 184, 192, 179, 177]),
            'Expected classData initializer')

    def cp(i):
        return i['operand']['Constant']

    require(raw.class_name(cp(ops[4])) == DMH
            and raw.class_name(cp(ops[-3])) == 'java/lang/invoke/MemberName'
            and raw.class_name(cp(clinit[0])) == raw.name
            and raw.class_name(cp(clinit[2])) == 'java/lang/invoke/LambdaForm'
            and raw.member(cp(clinit[3])) == dict(owner=raw.name, name='_D_0',
                                                  descriptor='Ljava/lang/invoke/LambdaForm;'),
            'Missing exact cast, self-class or static field')
    proof = {}
    for key, inst, owner, method, descriptor, access in (
            ('internal', ops[1], DMH, 'internalMemberName', HELPER, 8),
            ('receiver', ops[8], DMH, 'checkReceiver', HELPER, 0),
            ('classdata', clinit[1], 'java/lang/invoke/MethodHandles', 'classData',
             '(Ljava/lang/Class;)Ljava/lang/Object;', 8)):
        declaration = sources.lookup('bootstrap', owner)
        require(raw.member(cp(inst)) == dict(owner=owner, name=method, descriptor=descriptor,
                                             interface=False)
                and declaration['origin']['source_id'] == 'jdk:java.base'
                and not declaration['origin'].get('generated'), 'Original helper declaration required')
        actual = C.source_member(sources, declaration, method, descriptor)
        require(actual['access'] == access and actual['code_sha256'], 'Unexpected helper access or Code')
        proof[key + '_member'] = dict(actual, declared_slot=declaration['method_ids'].index(actual['method']))
        proof[key + '_constant'] = cp(inst)
    require(raw.member(cp(ops[-2])) == dict(owner=HANDLE, name='linkToInterface',
                                           descriptor=shape['target_descriptor'], interface=False),
            'Expected source signature-polymorphic interface call')
    return dict(schema=SCHEMA, profile=PROFILE, verified=True, parent_build=parent, capture=capture,
                class_file=req['classfile'], raw_class_name=name, shape=shape, signature_kind=4,
                definition_flags=10, initialize=1, lookup_type=4925, class_data_type=4925,
                original_entry_program=ops, original_initializer_program=clinit,
                interface_constant=cp(ops[-2]), self_class_constant=cp(clinit[0]),
                static_field_constant=cp(clinit[3]), entry_Code_SHA256=hashlib.sha256(code['bytes']).hexdigest(),
                initializer_Code_SHA256=hashlib.sha256(init['bytes']).hexdigest(), **proof)


def receiver_dispatch(selection, proof, label):
    """Keep all implementations of checkReceiver, including overrides."""
    m = proof['receiver_member']
    rows = [t for t in selection['selected_dispatch_tables'].values()
            if t['resolved_method'] == m['method'] and t['interface'] is False]
    require(selection['dispatch_rows_pruned'] is False and len(rows) == 1
            and rows[0]['diagnostic'] is None and rows[0]['rows'], 'Missing complete receiver dispatcher')
    table = rows[0]
    symbol = 'boom_batch_vtable' + str(table['id'])
    require(symbol in selection['selected_dispatch_data_sha256'] and table['array_target'] is None
            and table['array_error'] == 13, 'Expected the ordinary source table')
    targets, last = set(), -1
    for row in table['rows']:
        require(last < row['receiver'] and ((row['target'] is None) == bool(row['error'])),
                'Invalid receiver order or error row')
        last = row['receiver']
        if row['target'] is not None:
            targets.add(row['target'])
    require(targets and all(str(i) in selection['selected_methods'] and
                            all(f'boom_m{i}{end}' in selection['selected_function_sha256']
                                for end in ('', '_body')) for i in targets),
            'Missing checkReceiver implementation')
    require(m['owner'] == DMH and m['name'] == 'checkReceiver' and m['descriptor'] == HELPER
            and proof['raw_class_name'] == 'java/lang/invoke/LambdaForm$DMH'
            and m['loader'] == 'bootstrap' and m['source_id'] == 'jdk:java.base',
            'Different helper or runtime package')
    return dict(declaration_uid=m['method'], symbolic_owner=m['class_id'],
                receiver_constraint=m['class_id'], invocation_descriptor=HELPER,
                source_opcode=182, label=label, table_symbol=symbol, table=table,
                complete_ordinary_virtual_dispatch=True, abstract_declaration_called_directly=False,
                all_concrete_target_entry_and_body_sources_provided=True, same_runtime_package_access=True)


def bind_key(site, bspc, shape, linked):
    """Validate the full source key against the actual MIDP4 declaration."""
    params, result = C.P.signature(shape['target_descriptor'])
    ids = bspc['canonical_type_ids']
    require(2 <= len(params) == shape['argument_count'] <= 32 and params[0] == OBJECT
            and params[-1] == MEMBER and all(p in TYPES for p in params[:-1])
            and result in RETURNS, 'Invalid interface key descriptor')
    args = [ids[TYPES[p]] for p in params[:-1]] + [ids['MemberName']]
    ret = ids['V' if result == 'V' else TYPES[result]]
    slots = sum(2 if p in ('J', 'D') else 1 for p in params)
    decl = site['original_native_declaration']
    require(linked['verified'] and linked['kind'] == 4 and linked['handler'] > 0
            and decl['Code'] is None and decl['UID'] == linked['actual_declaration']
            and decl['access'] & 0x188 == 0x188
            and site['domain'] == 'intrinsic_signature_query' and site['intrinsic_kind'] == 4
            and site['name'] == 'linkToInterface' and site['opcode'] == 184 and site['handler'] == HANDLER
            and site['descriptor'] == shape['target_descriptor'], 'Interface handler or call site differs')
    raw = struct.pack('<8I2Q2IQ', 0x4e475342, 1, 64, 64 + 4 * len(args), 4, len(args), slots, ret,
                      bspc['source_epoch'], bspc['namespace_token'], bspc['type_capacity'], 1, 0)
    raw += struct.pack(f'<{len(args)}I', *args)
    require(site['full_parameter_type_IDs'] == site['canonical_parameter_type_IDs'] == args
            and site['full_return_type_ID'] == site['canonical_return_type_ID'] == ret
            and site['parameter_slots'] == slots and site['canonical_BSGN_hex'] == raw.hex()
            and site['canonical_BSGN_SHA256'] == hashlib.sha256(raw).hexdigest(),
            'Unverified kind-4 key payload')
    return dict(site, runtime_intrinsic_kind_implemented=True, signature_kind=4, source_opcode=184,
                key_symbol=site['signature_symbol'], raw_argument_count=len(args),
                user_parameter_type_IDs=args[:-1], user_argument_count=len(args) - 1,
                first_user_is_existing_receiver=True, implicit_MethodHandle_receiver=False,
                original_trailing_MemberName_is_control=True)


def reserve(sources, parent, previous, capture, definition_source, context, *, capacity=8):
    """Reserve independent hidden identities in a copy of the full mixed namespace."""
    project = _load('normal-lambda-initializer-source').project
    limits = _load('hidden-class-template-capacity-source')
    old, build, view = map(N.read, (previous, parent, context))
    metadata = N.read(view['metadata_candidate'])
    kernel, = [u for u in metadata['units'] if u['role'] == 'hidden-class-definition-kernel']
    require(kernel['complete_COFF_equal'] and build['objects'].count(kernel['object']) == 1,
            'Current HDCP6 kernel required')
    N.checked(kernel['object'])
    assembly = N.checked(kernel['assembly']).read_text(encoding='utf8')
    proc = assembly.split('hcd6_pool_valid PROC', 1)[1].split('hcd6_pool_valid ENDP', 1)[0]
    require(proc.count(' mov eax,DWORD PTR [rcx+200]\n dec eax\n cmp eax,511\n ja hcd6_pv_no\n') == 1
            and proc.count(' cmp eax,4095\n') == 1, 'Unknown HDCP6 template or slot limit')
    # The leaf reservation provides the common hidden DMH field and method
    # layout. Keep the newer named-class ledger in the occupancy check.
    reserve_slot, inverse = project(L.reserve, [
        ("len(old['templates'])<64", "len(old['templates'])<template_limit"),
        ('M.occupancy(old)', 'mixed_occupancy(old)'),
        ('M.occupancy(result)', 'mixed_occupancy(result)'),
        ('One actual LF integer getter', 'One original DMH interface entry')],
        dict(qualify=qualify, PROFILE=PROFILE, mixed_occupancy=mixed_occupancy,
             template_limit=limits.validate_limit(512)))
    result = reserve_slot(sources, parent, previous, capture, definition_source, context, capacity=capacity)
    for row in [*result['slots'], result['templates'][-1]]:
        row['interface_entry_source'] = row.pop('leaf_integer_getter_source')
    result.update(named_additions=[], new_named_classes=0, new_named_methods=0, new_named_fields=0,
                  reservation_Source_inverse=inverse)
    require(result['all_named_additions'] == old['all_named_additions'], 'Named identities changed')
    mixed_occupancy(result)
    return result
