"""Resolve original invokespecial Object.clone calls against an installed MASM service.

The selector can report a native declaration using a representative caller
outside the current batch. Check that site separately from the actual callers.
The linked image stays unchanged, including the normal Java depth guard.
"""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct


def _load(name):
    spec = importlib.util.spec_from_file_location('clone_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SOURCE = _load('object-clone-source')
ENTRIES = _load('original-dispatch-entries-linked')
BYTECODE = _load('verify-translation-ir')
require = SOURCE.check
NATIVE, SERVICE = 'object-clone-native', 'object-clone-service'
DESC = '()Ljava/lang/Object;'


def _identity(metadata):
    clone = metadata['roles']['clone']
    uid, cid = clone['method'], clone['class_id']
    native = metadata['original_native_declaration']
    require(clone['symbol'] == f'boom_m{uid}' and clone['owner'] == SOURCE.OWNER
            and clone['name'] == 'clone' and clone['descriptor'] == DESC
            and clone['access'] == 0x104 and clone['code_sha256'] is None
            and native['id'] == uid and native['class_id'] == cid and native['flags'] == 32
            and native['loader'] == 'bootstrap' and native['class_name'] == SOURCE.OWNER
            and native['class_sha256'] == clone['source_sha256']
            and all(native[k] == clone[k] for k in ('access', 'name', 'descriptor')),
            'Original protected Object.clone native declaration required')
    require(metadata['context_bytes'] == 32 and metadata['native_Frame_ABI'] == 3
            and metadata['pool_bytes'] == 96 and metadata['pool_abi'] == 1
            and metadata['pool_symbol'] == SOURCE.POOL and metadata['service_symbol'] == SOURCE.SERVICE,
            'Unexpected native clone ABI')
    return clone


def verify_linked(image, symbols, metadata, units, materialized):
    """Consume the checked units and their complete PE relocation and unwind proofs."""
    clone = _identity(metadata)
    uid, cid, entry = clone['method'], clone['class_id'], clone['symbol']
    frames = {start for start, end, _ in image.frames if 0 < start < end}
    for role, imports, exports, start in (
            (NATIVE, SOURCE.native_imports, {entry, entry + '_native'}, entry),
            (SERVICE, SOURCE.service_imports, {SOURCE.SERVICE, SOURCE.POOL}, SOURCE.SERVICE)):
        unit, proof = units[role], materialized[role]
        functions, data = imports(metadata)
        if role == NATIVE:
            functions.add('boom_java_check_deep_stack')
        require(unit['complete_non_debug_COFF_equal'] and set(unit['exports']) == exports
                and set(unit['imports']) == functions | data and proof['verified'] and proof['role'] == role
                and proof['all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized']
                and set(proof['external_symbols']) == functions | data
                and proof['runtime_function_count'] == len(proof['runtime_functions']) == 1
                and proof['runtime_functions'][0][0] == symbols[start] and symbols[start] in frames,
                'Clone service does not match the installed guarded code')
    for name in (entry, entry + '_native', SOURCE.SERVICE):
        ENTRIES._code(image, symbols[name], 1)
    # Frame32 forwards the original receiver and an operation index of zero.
    at = symbols[entry + '_native']
    code = ENTRIES._code(image, at, 18)
    require(code[:3] == b'\x4c\x8d\x05' and at + 7 + struct.unpack_from('<i', code, 3)[0] == symbols[SOURCE.POOL]
            and code[7:14] == b'\x41\xb9\x00\x00\x00\x00\xe9'
            and at + 18 + struct.unpack_from('<i', code, 14)[0] == symbols[SOURCE.SERVICE],
            'Native clone target, operation or pool differs')

    def value(name):
        rva = symbols[name]
        require(rva > 0, 'Unbound clone pointer')
        return image.base + rva

    def readonly(name, fmt):
        rva, size = symbols[name], struct.calcsize(fmt)
        require(rva > 0 and rva % 8 == 0 and not image.virtual_section(rva, size)['flags'] & 0xa0000000,
                'Expected aligned read-only clone metadata')
        return struct.unpack(fmt, image.at(rva, size))

    require(readonly(f'boom_trace_method{uid}', '<IIQIIQ') == (uid, 32, value(f'boom_t{cid}'), 0, cid, 0),
            'Different native clone frame row')
    roles = metadata['roles']
    cnse = metadata['exception_class']
    fields = ('boom_heap_ptr', 'boom_runtime_type_map', 'boom_t' + str(metadata['Cloneable_type']['id']),
              'boom_java_class_pool', f'boom_class{cnse}', f'boom_layout{cnse}',
              roles['CNSE_String_ctor']['symbol'], roles['getName']['symbol'],
              'boom_t' + str(metadata['Throwable_type']['id']))
    require(readonly(SOURCE.POOL, '<4I10Q') == (0x4e4c434f, 1, 96, 0, *map(value, fields), 0),
            'Clone pool or callback identity differs')
    for role in ('getName', 'CNSE_String_ctor'):
        method = roles[role]
        require(method['symbol'] == 'boom_m' + str(method['method'])
                and ENTRIES.instance_entry(image, symbols, method['method'], method['access'], frames) == 'jump',
                'Missing original clone callback body')
    return dict(verified=True, symbol=entry, declaration=clone, entry_rva=symbols[entry],
                service_rva=symbols[SOURCE.SERVICE], pool_rva=symbols[SOURCE.POOL], executed=False)


def _caller(sources, clone, binding, candidate=None):
    """Check the original Methodref and the superclass selected by invokespecial."""
    cid, uid, cp = (binding[k] for k in ('caller_class', 'caller_method', 'constant'))
    require(type(cid) is int and 0 <= cid < len(sources.classes) and type(uid) is int
            and type(cp) is int and cp > 0 and binding['opcode'] == 183
            and binding['label'] == clone['symbol'] and binding['resolved_method'] == clone['method']
            and binding['descriptor'] == DESC and binding['kind'] == 'native_declaration',
            'Expected a direct original Object.clone binding')
    host = sources.classes[cid]
    raw = sources.raw(host)
    require(host['id'] == cid and raw.name == host['name'] and not host['origin'].get('generated')
            and len(host['method_ids']) == len(raw.methods) and host['method_ids'].count(uid) == 1
            and cp < len(raw.cp) and raw.cp[cp] and raw.cp[cp][0] == 10,
            'Original clone caller or Methodref differs')
    member = raw.member(cp)
    require(member == dict(owner=SOURCE.OWNER, name='clone', descriptor=DESC, interface=False),
            'Object.clone cannot cover an array or another symbolic owner')
    owner = sources.lookup(host['origin']['loader'], member['owner'])
    require(owner and owner['id'] == clone['class_id'] and owner['origin']['loader'] == 'bootstrap'
            and owner['origin']['sha256'] == clone['source_sha256'], 'Different clone owner or loader')
    current, visited = host, {cid}
    while current['id'] != owner['id']:
        parent = sources.raw(current).parent
        current = sources.lookup(current['origin']['loader'], parent) if parent else None
        require(current and current['name'] == parent and current['id'] not in visited,
                'Missing or cyclic superclass for Object.clone')
        visited.add(current['id'])
        if current['id'] != owner['id']:
            require(not any(m['name'] == 'clone' and m['descriptor'] == DESC
                            for m in sources.raw(current).methods), 'Intervening clone declaration')
    slot = host['method_ids'].index(uid)
    method = raw.methods[slot]
    code = raw.code(method)
    require(code and not method['access'] & 0x500, 'Expected original clone caller Code')
    digest = sha256(code['bytes']).hexdigest()
    pcs = [op['pc'] for op in BYTECODE.stream(code['bytes'])
           if op['opcode'] == 183 and op['operand']['Constant'] == cp]
    require(pcs, 'Object.clone call absent from original bytecode')
    if candidate is not None:
        require(candidate['UID'] == uid and candidate['Class'] == cid and candidate['declared_slot'] == slot
                and candidate['Class_SHA256'] == host['origin']['sha256'] and candidate['Code_SHA256'] == digest
                and all(candidate[k] == method[k] for k in ('name', 'descriptor', 'access'))
                and set(pcs) <= set(candidate['emitted_PCs']), 'Different compiled clone caller')
    return dict(caller=uid, class_id=cid, constant=cp, PCs=pcs, code_sha256=digest)


def resolve(sources, frontiers, methods, units, linked):
    """Remove only the verified native gap, retaining all unrelated frontiers in order."""
    clone = linked['declaration']
    label = clone['symbol']
    require(linked['verified'] and linked['symbol'] == label and linked['entry_rva'] > 0
            and linked['service_rva'] > 0 and linked['pool_rva'] > 0, 'Verified clone provider required')
    rows = [r for r in frontiers if r['symbol'] == label]
    require(len(rows) == 1, 'Expected one original clone frontier')
    row, = rows
    require(row['kind'] == 'method' and row['class_id'] == clone['class_id']
            and row['source_sha256'] == clone['source_sha256'] and row['method'] == dict(
                id=clone['method'], name='clone', descriptor=DESC, code_sha256=None,
                stage='declaration', assembly_emitted=False, assembly_unit=None),
            'Native clone frontier differs from the declaration')
    sample = _caller(sources, clone, row['binding'])
    objects = {u['UID']: u for u in units}
    require(len(objects) == len(units) == len(methods) and objects.keys() == {m['UID'] for m in methods},
            'Incomplete clone caller object inventory')
    sites = []
    for method in methods:
        unit = objects[method['UID']]
        calls = [b for b in method['bindings'] if b['label'] == label]
        require(bool(calls) == (label in unit['imports']) and label not in unit['exports'],
                'Native clone binding and caller object differ')
        if calls:
            require(unit['complete_COFF_equal'] and unit['assembly']['digest']['sha256'] == method['assembly_SHA256'],
                    'Unverified clone caller object')
            for cp in sorted({call['constant'] for call in calls}):
                group = [call for call in calls if call['constant'] == cp]
                site = _caller(sources, clone, group[0], method)
                require(all(call == group[0] for call in group) and len(group) == len(site['PCs']),
                        'Missing or extra calls to Object.clone')
                sites.append(site)
    require(sites, 'No compiled caller of the installed native clone')
    return dict(verified=True, symbol=label, representative=sample, callers=sites,
                frontiers=[r for r in frontiers if r['symbol'] != label], linked_provider=linked,
                candidate_linked=False, candidate_executed=False)
