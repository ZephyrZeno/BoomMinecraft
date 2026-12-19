"""Build the original serializable Comparator factory as a four-method Java 21 Class.

Only the verified two-site altMetafactory contract is accepted. A lookup-host
nestmate is required for the private implementation. The private writeReplace
method constructs a real SerializedLambda using the original bootstrap arguments.
"""
import hashlib
import importlib.util
from pathlib import Path
import struct


def _load(name):
    spec = importlib.util.spec_from_file_location('serial_factory_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


K = _load('original-comparator-factory-source')
C = _load('normal-lambda-source')
require = K.require
RULE = 'serializable-comparator-static-function-v1'
SERIAL = 'java/io/Serializable'
PAYLOAD = 'java/lang/invoke/SerializedLambda'
STRING = 'Ljava/lang/String;'
PAYLOAD_CTOR = '(Ljava/lang/Class;' + STRING * 3 + 'I' + STRING * 4 + '[Ljava/lang/Object;)V'
REPLACE = '()Ljava/lang/Object;'


def declarations(descriptor):
    _, capture, _ = K.overload(descriptor)
    return [(0x1002, '<init>', f'({capture})V'), (0x1009, '$capture', descriptor),
            (0x1011, 'compare', K.SAM), (0x1012, 'writeReplace', REPLACE)]


METHODS = declarations(K.FACTORY)
CTOR = METHODS[0][2]


def qualify(sources, selection, stop):
    """Replay the original CP and every host occurrence, including the unexecuted use."""
    require(stop['verified'] and stop['next_source_kind'] == 'original-serializable-comparator-factory'
            and not stop['factory_installed'] and not stop['next_is_original_Java_Code_gap'],
            'Expected a verified pending comparator factory')
    ctx = K.L.factory_site(stop['original_Context'], stop.get('failures', ()))
    require(stop.get('site', ctx) == ctx, 'Conflicting comparator call site')
    site = K.project(sources, selection, ctx['UID'], ctx['PC'])
    require(all(stop[k] == v for k, v in site.items()), 'Original comparator site changed')
    spec = site['contract']
    descriptor = spec['bootstrap']['descriptor']
    _, capture, signature = K.overload(descriptor)
    host = sources.classes[site['caller']['original']['ClassID']]
    marker = sources.lookup('bootstrap', SERIAL)
    raw = sources.raw(host)
    require(raw.access & 0x200 and not raw.interfaces and marker['access'] & 0x200
            and not sources.raw(marker).methods and not sources.raw(marker).interfaces
            and all(cls['origin']['source_id'] == 'jdk:java.base' and not cls['origin'].get('generated')
                    for cls in (host, marker)), 'Original bootstrap interfaces required')
    abstract = {(m['name'], m['descriptor']) for m in raw.methods if m['access'] & 0x400}
    require(abstract == {('compare', K.SAM), ('equals', f'({K.OBJECT})Z')}, 'Unexpected abstract method')
    parent = sources.lookup('bootstrap', 'java/lang/Object')
    equals = C.source_member(sources, parent, 'equals', f'({K.OBJECT})Z')
    require(equals['access'] == 1 and equals['code_sha256'], 'Original public Object.equals required')
    bsm = C.source_member(sources, sources.lookup('bootstrap', K.ALT['owner']), K.ALT['name'], K.ALT['descriptor'])
    impl = C.source_member(sources, host, spec['implementation']['name'], signature)
    ctor = C.source_member(sources, sources.lookup('bootstrap', PAYLOAD), '<init>', PAYLOAD_CTOR)
    require(bsm['access'] & 0x509 == 9 and bsm['code_sha256'] and ctor['access'] == 1 and ctor['code_sha256']
            and impl['method'] == site['implementation']['UID'] and impl['access'] == 0x100a
            and impl['code_sha256'] == site['implementation']['Code_SHA256'], 'Unexpected original member')
    instructions = [dict(method=r['caller'], name=r['method']['name'], descriptor=r['method']['descriptor'],
                         pc=r['PC'], code_sha256=r['method']['Code_SHA256']) for r in site['shared_sites']]
    first, = [record for record in instructions if record['method'] == ctx['UID']]
    name = K.OWNER + C.MARKER + format(spec['constant'], '04x')
    require(('bootstrap', name) not in sources.names, 'Generated Class name already reserved')

    def identity(cls):
        return dict(name=cls['name'], class_id=cls['id'], source_sha256=cls['origin']['sha256'])

    return dict(schema=1, rule=RULE, host=dict(name=host['name'], class_id=host['id'], origin=host['origin']),
                binding_label=site['binding_label'], source_instruction=first, source_instructions=instructions,
                generated_name=name, constant=spec['constant'], bootstrap=spec['bootstrap']['bootstrap'],
                bootstrap_member=bsm, bootstrap_flags=spec['flags'], bridges=spec['bridges'],
                interface=identity(host), marker_interface=identity(marker), sam_name='compare',
                factory_descriptor=descriptor, captures=[capture], sam_descriptor=K.SAM,
                sam_arguments=[K.OBJECT, K.OBJECT], sam_result='I', instantiated_descriptor=K.SAM,
                instantiated_arguments=[K.OBJECT, K.OBJECT], instantiated_result='I',
                implementation=spec['implementation'], implementation_member=impl, implementation_result='I',
                implementation_arguments=[capture, K.OBJECT, K.OBJECT], serialization_constructor=ctor,
                object_equals=equals, access_proof='same_original_lookup_host',
                module_identity='inherited_from_original_host_not_generated_source_id',
                generated_is_original=False, original_Java_Code_modified=False)


def check_contract(plan):
    name, capture, signature = K.overload(plan['factory_descriptor'])
    impl = plan['implementation']
    require(plan['rule'] == RULE and plan['host']['name'] == plan['interface']['name'] == K.OWNER
            and plan['host']['class_id'] == plan['interface']['class_id']
            and plan['marker_interface']['name'] == SERIAL and plan['bootstrap'] == K.ALT
            and plan['bootstrap_flags'] == 5 and plan['bridges'] == [] and plan['captures'] == [capture]
            and plan['sam_name'] == 'compare'
            and plan['sam_descriptor'] == plan['instantiated_descriptor'] == K.SAM
            and plan['sam_result'] == plan['implementation_result'] == plan['instantiated_result'] == 'I'
            and plan['sam_arguments'] == plan['instantiated_arguments'] == [K.OBJECT, K.OBJECT]
            and plan['implementation_arguments'] == [capture, K.OBJECT, K.OBJECT]
            and impl['owner'] == K.OWNER and impl['descriptor'] == signature and impl['reference_kind'] == 6
            and impl['interface'] and impl['name'].startswith(f'lambda${name}$')
            and plan['generated_name'] == K.OWNER + C.MARKER + format(plan['constant'], '04x')
            and plan['binding_label'] == f"boom_batch_call_{plan['host']['class_id']}_{plan['constant']}_186",
            'Invalid serializable comparator shape')


def serialized_strings(plan):
    """Order of the seven String arguments, with slashes as required by SerializedLambda."""
    impl = plan['implementation']
    return (K.OWNER, 'compare', K.SAM, impl['owner'], impl['name'], impl['descriptor'], K.SAM)


def generated_class(plan):
    check_contract(plan)
    capture, = plan['captures']
    signatures = declarations(plan['factory_descriptor'])
    pool = C.Pool()
    name = plan['generated_name']
    self_id, parent = pool.cls(name), pool.cls('java/lang/Object')
    iface, marker, code_name = pool.cls(K.OWNER), pool.cls(SERIAL), pool.utf('Code')
    field = pool.member(9, name, 'c0', capture)
    strings = {}

    def cp(opcode, index):
        return struct.pack('>BH', opcode, index)

    def literal(value):
        if value not in strings:
            strings[value] = pool.push(cp(8, pool.utf(value)))
        return cp(0x13, strings[value])

    ctor = (b'\x2a' + cp(0xb7, pool.member(10, 'java/lang/Object', '<init>', '()V'))
            + b'\x2a\x19\x01' + cp(0xb5, field) + b'\xb1')
    factory = (cp(0xbb, self_id) + b'\x59\x19\x00' + cp(0xb7, pool.member(10, name, '<init>', signatures[0][2])) + b'\xb0')
    compare = (b'\x2a' + cp(0xb4, field) + b'\x19\x01\x19\x02'
               + cp(0xb8, pool.member(11, K.OWNER, plan['implementation']['name'], plan['implementation']['descriptor'])) + b'\xac')
    values = serialized_strings(plan)
    replace = (cp(0xbb, pool.cls(PAYLOAD)) + b'\x59' + cp(0x13, iface)
               + b''.join(map(literal, values[:3])) + b'\x10\x06' + b''.join(map(literal, values[3:]))
               + b'\x04' + cp(0xbd, parent) + b'\x59\x03\x2a' + cp(0xb4, field) + b'\x53'
               + cp(0xb7, pool.member(10, PAYLOAD, '<init>', PAYLOAD_CTOR)) + b'\xb0')
    fields = struct.pack('>4H', 0x1012, pool.utf('c0'), pool.utf(capture), 0)
    methods = bytearray()
    bodies = [(2, 2, ctor), (3, 1, factory), (3, 3, compare), (15, 1, replace)]
    for (flags, method, desc), (stack, locals_, code) in zip(signatures, bodies, strict=True):
        methods += struct.pack('>5HIHHI', flags, pool.utf(method), pool.utf(desc), 1,
                               code_name, len(code) + 12, stack, locals_, len(code))
        methods += code + bytes(4)
    header = struct.pack('>IHHH', 0xcafebabe, 0, 65, len(pool.entries) + 1)
    types = struct.pack('>7H', 0x1030, self_id, parent, 2, iface, marker, 1)
    return header + b''.join(pool.entries) + types + fields + struct.pack('>H', len(bodies)) + methods + bytes(2)


def verify(blob, plan):
    """Decode each field, instruction, CP operand and original method independently."""
    check_contract(plan)
    capture, = plan['captures']
    signatures = declarations(plan['factory_descriptor'])
    raw = C.I.Source(blob)
    name = plan['generated_name']
    require(blob[:8] == b'\xca\xfe\xba\xbe\0\0\0A' and raw.name == name and raw.access == 0x1030
            and raw.parent == 'java/lang/Object' and raw.interfaces == [K.OWNER, SERIAL]
            and raw.fields == [dict(access=0x1012, name='c0', descriptor=capture, constant_value=None)]
            and [(m['access'], m['name'], m['descriptor']) for m in raw.methods] == signatures,
            'Generated comparator identity, captured field or method declaration changed')
    expected = [
        [42, 183, 42, 25, 181, 177], [187, 89, 25, 183, 176], [42, 180, 25, 25, 184, 172],
        [187, 89, 19, 19, 19, 19, 16, 19, 19, 19, 19, 4, 189, 89, 3, 42, 180, 83, 183, 176]]
    code = [raw.code(m) for m in raw.methods]
    ops = [list(C.I.stream(body['bytes'])) for body in code]
    require([[op['opcode'] for op in stream] for stream in ops] == expected
            and all(not body['handlers'] for body in code)
            and [(b['max_stack'], b['max_locals']) for b in code] == [(2, 2), (3, 1), (3, 3), (15, 1)],
            'Unexpected comparator Code or frame shape')
    require([[op['operand']['Local'] for op in stream if op['opcode'] == 25] for stream in ops]
            == [[1], [0], [1, 2], []], 'Incorrect argument forwarding')

    def symbol(method, op):
        return raw.symbol(ops[method][op]['operand']['Constant'])

    field = dict(Field=dict(owner=name, name='c0', descriptor=capture))
    require(symbol(0, 4) == symbol(2, 1) == symbol(3, 16) == field and symbol(1, 0) == {'Class': name}
            and symbol(3, 0) == {'Class': PAYLOAD} and symbol(3, 2) == {'Class': K.OWNER}
            and symbol(3, 12) == {'Class': 'java/lang/Object'}, 'Incorrect captured field or owner')
    for i, j, owner, method, descriptor in [
            (0, 1, 'java/lang/Object', '<init>', '()V'), (1, 3, name, '<init>', signatures[0][2]),
            (2, 4, K.OWNER, plan['implementation']['name'], plan['implementation']['descriptor']), (3, 18, PAYLOAD, '<init>', PAYLOAD_CTOR)]:
        require(symbol(i, j) == dict(Method=dict(owner=owner, name=method, descriptor=descriptor, interface=i == 2)),
                'Changed constructor or comparator method reference')
    values = [symbol(3, index) for index in (3, 4, 5, 7, 8, 9, 10)]
    require(values == [dict(StringUtf16=list(map(ord, s))) for s in serialized_strings(plan)]
            and code[3]['bytes'][ops[3][6]['pc']+1] == 6, 'Incorrect SerializedLambda payload')
    require(blob == generated_class(plan), 'Noncanonical comparator Class')
    return ops


def record(sources, selection, stop, namespace, mirror, class_path):
    """Plan one append without changing the active namespace or any existing IDs."""
    p = qualify(sources, selection, stop)
    blob = generated_class(p)
    verify(blob, p)
    raw = C.I.Source(blob)
    host = p['host']
    require(mirror['type_id'] == host['class_id'], 'Lookup host mirror required')
    cid = namespace['type_capacity']
    base = namespace['method_capacity']
    first = p['source_instruction']
    require(all(g['contract']['generated_name'] != p['generated_name']
                and g['contract']['binding_label'] != p['binding_label'] for g in namespace['all_normal_additions'])
            and all(g['raw_class_name'] != p['generated_name'] for g in namespace['all_named_additions']),
            'Generated comparator class or constant already present')
    digest = hashlib.sha256(blob).hexdigest()
    origin = dict(loader='bootstrap', binary_name=raw.name.replace('/', '.'), source_id='boom:' + RULE,
                  jar_entry='<generated>/' + raw.name + '.class', java_class_major=65, sha256=digest,
                  generated=dict(generator=RULE, abi=1, host_loader='bootstrap', host_class=host['name'],
                                 host_source_id=host['origin']['source_id'], host_sha256=host['origin']['sha256'],
                                 host_method=first['method'], host_Code_sha256=first['code_sha256'],
                                 site=p['constant'], pc=first['pc']))
    field = dict(id=namespace['field_capacity'], index=0, name='c0', descriptor=p['captures'][0], offset=0,
                 reference=True, storage_bytes=8)
    methods = []
    for i, method in enumerate(raw.methods):
        code = raw.code(method)['bytes']
        methods.append(dict(id=base+i, class_id=cid, name=method['name'], descriptor=method['descriptor'],
                            access=method['access'], code_length=len(code), code_sha256=hashlib.sha256(code).hexdigest(),
                            frame_flags=20 | int(i == 0), original=False))
    obj = sources.lookup('bootstrap', 'java/lang/Object')
    ancestors = {obj['id']}
    for key in ('interface', 'marker_interface'):
        ident = p[key]['class_id']
        ancestors.update([ident, *sources.types[ident]['ancestors']])
    typ = dict(id=cid, kind=1, marker_flags=0, parent_component=obj['id'], ancestors=sorted(ancestors),
               defining_loader='bootstrap', name=raw.name, source_sha256=digest)
    cls = dict(mirror, type_id=cid, superclass=obj['id'], component=None, flags=(mirror['flags'] & 1) | 2,
               raw_access=raw.access, major=65)
    ref = dict(path=str(Path(class_path).resolve()), digest=dict(size=len(blob), sha256=digest))
    return dict(contract=p, class_file=ref, origin=origin, type_id=cid, class_id=cid,
                runtime_class_name=C.runtime_class_name(p, cid),
                layout=dict(abi=2, payload_bytes=8, reference_prefix=1, fields=[field]), type=typ,
                class_mirror=cls, methods=methods, new_arrays=[], array_of_generated_class_supported=False,
                class_initialization_state_initial=0, class_failure_root_initial=0, additional_instance_roots=False,
                object_constructor=C.source_member(sources, obj, '<init>', '()V')), blob
