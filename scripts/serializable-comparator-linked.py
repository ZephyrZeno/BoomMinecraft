"""Check the linked comparator against the VM's actual type and method pools."""
import importlib.util
from pathlib import Path
import struct


def load(name):
    spec = importlib.util.spec_from_file_location('comparator_link_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


L = load('original-static-lambda-linked')
HISTORY = load('original-static-lambda-history')
M = load('serializable-comparator-members')
CP = load('normal-constant-pool-source')
require = M.require


def type_pools(image, symbols, capacity, slot_count):
    """Match the capacity checks made when opening the intrinsic and hidden class owners."""
    require(type(capacity) is int and 0 < capacity < 2**32, 'Invalid type capacity')
    cls = image.at(symbols['boom_java_class_pool'], 16)
    types = image.at(symbols['boom_runtime_type_map'], 16)
    basic = image.at(symbols['boom_mhn_basic_signature_pool'], 128)
    hidden = image.at(symbols['boom_hidden_class_pool'], 256)
    require(struct.unpack_from('<3I', cls) == (0x4a434c53, 1, 0)
            and struct.unpack_from('<2I', types) == (0x52545950, 2)
            and struct.unpack_from('<3I', basic) == (0x43505342, 1, 128)
            and struct.unpack_from('<4I', hidden) == (0x50434448, 6, 256, slot_count),
            'Unexpected linked pool layout')
    require(struct.unpack_from('<Q', hidden, 24)[0] == image.base + symbols['boom_runtime_type_map']
            and struct.unpack_from('<Q', hidden, 32)[0] == image.base + symbols['boom_java_class_pool'],
            'Hidden class pool does not reference the active type and class tables')
    sizes = {key: struct.unpack_from('<I', data, offset)[0] for key, data, offset in (
        ('classes', cls, 12), ('types', types, 12), ('basic_signatures', basic, 12),
        ('type_sorts', basic, 40), ('hidden_classes', hidden, 240))}
    require(set(sizes.values()) == {capacity}, f'Linked type capacities differ from {capacity}: {sizes}')
    start = struct.unpack_from('<Q', basic, 32)[0] - image.base
    require(start > 0 and image.at(start + capacity - 1, 1) == b'\x01',
            'Appended comparator must be a reference type in the signature table')
    return sizes


def class_loading(image, symbols, capacity, loader, *, type_id=None):
    """Check the registry used between System.initPhase3 and preparation of Main's arguments."""
    def address(name):
        return image.base + symbols[name]

    pool = image.at(symbols['boom_class_loading_pool'], 128)
    magic, abi, types, names, loaders, reserved, epoch, classes, rows = struct.unpack_from('<6I3Q', pool)
    require((magic, abi, reserved) == (0x4a434c4c, 1, 0) and epoch and 0 < names <= types
            and 0 <= loader < loaders <= 65536 and names * loaders <= 0x1000000,
            'Invalid class loading pool')
    require(types == capacity == struct.unpack_from('<I', image.at(symbols['boom_java_class_pool'], 16), 12)[0],
            'Class loading and Class mirror capacities differ')
    require(classes == address('boom_java_class_pool') and rows == address('boom_class_loading_type_rows')
            and struct.unpack_from('<Q', pool, 72)[0] == address('boom_class_loading_Source_book'),
            'Class loading pool points to a different registry')
    source = image.at(symbols['boom_class_loading_Source_book'], 32)
    require(struct.unpack('<2IQ4I', source) == (0x4a434c42, 1, epoch, types, names, loaders, 0),
            'Class loading Source book differs')
    book = image.at(symbols['boom_class_loading_name_book'], 64)
    require(struct.unpack_from('<3I', book) == (0x4a434e4d, 1, names)
            and struct.unpack_from('<2Q2I', book, 32) == (epoch, address('boom_class_loading_pool'), types, loaders),
            'Class loading name book differs')
    cid = types - 1 if type_id is None else type_id
    require(0 <= cid < types, 'Invalid comparator class ID')
    tail = image.at(symbols['boom_class_loading_type_rows'] + cid * 16, 16)
    require(struct.unpack('<4I', tail) == (0xffffffff, loader, 4, 0),
            'The generated comparator must not acquire a named class entry')
    return dict(types=types, names=names, loaders=loaders, source_epoch=epoch)


def constant_pool(image, symbols, record, *, type_capacity=None):
    """Match the comparator pool and account for every later generated class."""
    plan = record['contract']
    cid = record['type_id']
    capacity = cid + 1 if type_capacity is None else type_capacity
    p = image.at(symbols['boom_normal_constant_pool_pool'], 152)
    magic, abi, types, entries, classes = struct.unpack_from('<4IQ', p)
    require((magic, abi) == (0x4e435050, 1) and classes == image.base + symbols['boom_java_class_pool']
            and 0 <= cid < types == capacity == struct.unpack_from('<I', image.at(symbols['boom_java_class_pool'], 16), 12)[0],
            'Constant pool and Class mirror capacities differ')
    directory, index = struct.unpack_from('<2Q', p, 32)
    raw, size = struct.unpack_from('<2Q', p, 136)
    require((directory, index, raw) == tuple(image.base + symbols['boom_constant_pool_' + k]
                                             for k in ('directory', 'entries', 'bytes')),
            'Constant pool refers to a foreign directory')
    row = image.at(directory - image.base + record['type_id'] * 24, 24)
    first, count, present, start, length, reserved = struct.unpack('<6I', row)
    parsed = CP.parse_class_pool(M.S.generated_class(plan))
    require((present, reserved) == (1, 0) and first + count <= entries and start + length <= size
            and count == len(parsed['entries']) and length == len(parsed['raw'])
            and image.at(raw - image.base + start, length) == parsed['raw'],
            'The generated comparator constant pool differs')
    next_entry, next_byte = first + count, start + length
    for ident in range(cid + 1, types):
        row = image.at(directory - image.base + ident * 24, 24)
        pos, n, present, offset, length, reserved = struct.unpack('<6I', row)
        require((pos, offset, present, reserved) == (next_entry, next_byte, 1, 0)
                and n and length, 'Discontinuous generated constant pool directory')
        next_entry += n
        next_byte += length
    require((next_entry, next_byte) == (entries, size), 'Incomplete constant pool directory')
    expected = {plan['generated_name']: record['type_id'], 'java/lang/Object': record['object_constructor']['class_id'],
                M.S.K.OWNER: plan['interface']['class_id'], M.S.SERIAL: plan['marker_interface']['class_id'],
                M.S.PAYLOAD: plan['serialization_constructor']['class_id']}
    require(len(set(expected.values())) == 5 and all(0 <= cid < types for cid in expected.values()),
            'Expected five distinct class constants')
    seen = set()
    for i, (tag, offset, name_index, _) in enumerate(parsed['entries']):
        target = 0xffffffff
        if tag == 7:
            name = parsed['entries'][name_index][2]
            require(name in expected and name not in seen, 'Unexpected comparator class constant')
            seen.add(name)
            target = expected[name]
        item = image.at(index - image.base + 8 * (first + i), 8)
        require(struct.unpack('<2I', item) == (start + offset if offset >= 0 else 0xffffffff, target),
                'Constant pool offset or resolved class differs')
    require(seen == set(expected), 'Incomplete comparator class bindings')
    return dict(entries=count, raw_bytes=length, classes=expected)


def stack_walk(image, symbols, record, *, following=()):
    """Check the four generated StackWalker frames against the MethodHandle member ranges."""
    methods = record['methods']
    cid = record['type_id']
    first = methods[0]['id']
    M.T.verify_methods(record, first)
    pool = image.at(symbols['boom_provider_stack_walk_general_pool'], 224)
    meta = image.at(symbols['boom_stack_walk_frame_metadata'], 64)
    member = image.at(symbols['boom_mhn_method_pool'], 216)
    require(struct.unpack_from('<4I', pool) == (0x53574750, 1, 1, 128)
            and struct.unpack_from('<Q', pool, 144)[0] == image.base + symbols['boom_stack_walk_frame_metadata']
            and struct.unpack_from('<Q', pool, 208)[0] == image.base + symbols['boom_mhn_method_pool'],
            'StackWalker points to different frame or method pools')
    end, capacity = first + len(methods), cid + 1
    for later in following:
        added = later['methods']
        require(later['type_id'] == capacity and added
                and [(m['class_id'], m['id']) for m in added]
                == [(capacity, end + i) for i in range(len(added))],
                'Discontinuous generated StackWalker suffix')
        capacity += 1
        end += len(added)
    require(struct.unpack_from('<4I', meta) == (0x4d465753, 1, 24, end)
            and struct.unpack_from('<I', meta, 36)[0] == capacity
            and struct.unpack_from('<3I', member) == (0x4d48524d, 1, 512)
            and struct.unpack_from('<2I', member, 208) == (capacity, end),
            'StackWalker type or method capacity differs')
    require(meta[40:48] == pool[192:200] and any(meta[40:48]) and not any(meta[48:]),
            'StackWalker frame epoch or reserved words differ')
    start = struct.unpack_from('<Q', member, 88)[0] - image.base
    require(start > 0 and struct.unpack('<2I', image.at(start + cid * 8, 8)) == (first, len(methods)),
            'Comparator method range differs')
    rows, book, limit = struct.unpack_from('<2QI', meta, 16)
    require(rows > image.base and book > image.base, 'Missing stack frames or UTF-16 data')
    for method in methods:
        row = struct.unpack('<4I4H', image.at(rows - image.base + method['id'] * 24, 24))
        require((row[0], row[6], row[7]) == (cid, method['code_length'], method['frame_flags']),
                'Stack frame owner, code length or flags differ')
        for key, offset, units in [('name', row[2], row[4]), ('descriptor', row[3], row[5])]:
            require(offset + units * 2 <= limit and image.at(book - image.base + offset, units * 2)
                    == method[key].encode('utf-16-le'), 'Stack frame method name or descriptor differs')
    return dict(first_method=first, count=len(methods), types=capacity, methods=end)


def verify(image, symbols, namespace, member_model, dispatch, materialized, *, current=None, following=()):
    """Check both original caller PCs, direct calls, interface rows and private targets."""
    record, = namespace['new_normal_additions']
    p = record['contract']
    M.S.check_contract(p)
    cid = record['type_id']
    require(cid + 1 == namespace['type_capacity'] and dispatch['receivers'] == [cid],
            'Expected the comparator at the new type frontier')
    current = namespace if current is None else current
    suffix = list(following)
    capacity = current['type_capacity']
    require([receiver for plan in suffix for receiver in plan['receivers']] == list(range(cid + 1, capacity))
            and cid < capacity, 'Expected continuous receiver classes after the comparator')
    sizes = type_pools(image, symbols, capacity, len(current['all_slots']))
    registry = class_loading(image, symbols, capacity, record['class_mirror']['loader'], type_id=cid)
    M.T.verify_methods(record, namespace['old_method_capacity'])
    ctor, capture, compare, replace = [m['id'] for m in record['methods']]
    sites = [dict(caller=i['method'], PC=i['pc'], end_PC=i['pc'] + 5,
                  label=p['binding_label'], factory=capture) for i in p['source_instructions']]
    require(len(sites) == 2 and len({r['caller'] for r in sites}) == 2,
            'Both original factory callers are required')
    edges = [(ctor, record['object_constructor']['method']), (capture, ctor),
             (compare, p['implementation_member']['method']), (replace, p['serialization_constructor']['method'])]
    result = L.verify(image, symbols, dict(dispatch, tables=[], sites=sites, edges=edges), materialized)
    result['receiver_rows'] = HISTORY.retained_rows(image, symbols, dispatch, suffix)
    header = image.at(symbols['boom_mhn_call_target_pool'], 128)
    start = struct.unpack_from('<Q', header, 48)[0] - image.base
    first = member_model['baseline']['MHCT_rows']
    rows = member_model['MHCT_rows']
    require(start > 0 and [r['UID'] for r in rows] == [capture, compare, replace],
            'Unexpected raw method handle slots')
    for i, method in enumerate(record['methods'][1:]):
        target = symbols['boom_m' + str(method['id'])]
        row = struct.unpack('<4I2Q', image.at(start + 32 * (first + i), 32))
        require(row == (method['id'], cid, method['access'], 1, image.base + target, 0),
                'Raw method target, access or pending state differs')
    return dict(result, linked_type_capacities=sizes, class_loading=registry,
                raw_method_slots=len(rows), full_game_ready=False)
