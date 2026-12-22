"""Check the existing AMD64 exception providers before preparing a missing-class pool.

All input symbols are RVAs from the same image. This checks the on-disk
bindings only. A loader profile, live heap and source epoch are still needed.
"""
from hashlib import sha256
import struct


CNFE = 'java/lang/ClassNotFoundException'
NCDFE = 'java/lang/NoClassDefFoundError'
THROWABLE = 'java/lang/Throwable'
STRING = 'java/lang/String'
HEAP = 'boom_heap_ptr'
PLATFORM = 'boom_java_platform_properties_pool'
STRINGS = 'boom_java_properties_string_pool'
RUNTIME = {'boom_class_ensure32', 'boom_object_new', 'boom_java_property_copy', 'boom_exception_set32',
           'boom_monitor_enter', 'boom_monitor_exit', 'boom_exception_materialize'}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def bindings(original):
    """Identify the exact named targets for offsets 24 through 112 of RLCM192."""
    owners = original['classes']
    callbacks = original['callbacks']
    for name in (CNFE, NCDFE, THROWABLE, STRING):
        origin = owners[name]['origin']
        require(origin['source_id'] == 'jdk:java.base' and origin['loader'] == 'bootstrap'
                and not origin.get('generated') and not origin.get('transformed'), 'Unexpected exception class')
    for role, owner, name, descriptor, access in (
        ('CNFE_String', CNFE, '<init>', '(Ljava/lang/String;)V', 1),
        ('NCDFE_String', NCDFE, '<init>', '(Ljava/lang/String;)V', 1),
        ('Throwable_initCause', THROWABLE, 'initCause', '(Ljava/lang/Throwable;)Ljava/lang/Throwable;', 33),
        ('Throwable_getCause', THROWABLE, 'getCause', '()Ljava/lang/Throwable;', 33),
    ):
        row = callbacks[role]
        require((row['owner'], row['name'], row['descriptor'], row['access']) == (owner, name, descriptor, access)
                and row['class_id'] == owners[owner]['class_id'] and row['original_Class_SHA256'] ==
                owners[owner]['origin']['sha256'] and row in original['original_java']
                and row['normal_entry'] == f"boom_m{row['method_id']}", 'Original exception callback differs')
    cnfe, ncdfe, string, throwable = (owners[key]['class_id'] for key in (CNFE, NCDFE, STRING, THROWABLE))
    names = [HEAP, PLATFORM, f'boom_class{string}', f'boom_class{cnfe}', f'boom_layout{cnfe}',
             callbacks['CNFE_String']['normal_entry'], f'boom_class{ncdfe}', f'boom_layout{ncdfe}',
             callbacks['NCDFE_String']['normal_entry'], callbacks['Throwable_initCause']['normal_entry'],
             'boom_runtime_type_map', f'boom_t{throwable}']
    require(len(set(names)) == len(names), 'Aliased exception provider')
    return dict(zip(range(24, 120, 8), names, strict=True))


def required_symbols(original):
    names = set(bindings(original).values()) | RUNTIME | {STRINGS, 'boom_java_string_literal'}
    for row in original['original_java']:
        names.update((row['normal_entry'], row['normal_entry'] + '_body'))
    return names


def _normal_entry(row, symbols):
    """Reconstruct the compiler's normal AMD64 entry, including monitor error handling."""
    name, uid = row['normal_entry'], row['method_id']
    body = name + '_body'
    start = symbols[name]
    code = bytearray()

    def relative(op, dest):
        code.extend(bytes.fromhex(op))
        code.extend(struct.pack('<i', symbols[dest] - start - len(code) - 4))

    if row['access'] == 1 and row['name'] == '<init>':
        relative('e9', body)
    else:
        require(row['access'] == 33 and row['owner'] == THROWABLE
                and row['name'] in ('initCause', 'getCause'), 'Unexpected synchronized callback')
        code.extend(bytes.fromhex('4883ec58 48894c2430 4889542438 488b02 4889442440'))
        relative('488b0d', HEAP)
        code.extend(bytes.fromhex('488bd0 4c8b442430'))
        relative('e8', 'boom_monitor_enter')
        code.extend(bytes.fromhex('85c0 7535 488b4c2430 488b542438'))
        relative('e8', body)
        code.extend(bytes.fromhex('4889442448'))
        relative('488b0d', HEAP)
        code.extend(bytes.fromhex('488b542440 4c8b442430'))
        relative('e8', 'boom_monitor_exit')
        code.extend(bytes.fromhex('85c0 7507 488b442448 eb1f 488b4c2430 833910 7413 c7410400000000 c74108'))
        code.extend(struct.pack('<I', uid))
        relative('e8', 'boom_exception_materialize')
        code.extend(bytes.fromhex('33c0 4883c458 c3'))
    return bytes(code)


def verify(image, symbols, original, selection):
    targets = bindings(original)
    required = required_symbols(original)
    require(required <= symbols.keys() and len({symbols[key] for key in required}) == len(required),
            'Missing or aliased image providers')

    def data(name, size, section):
        at = symbols[name]
        require(image.virtual_section(at, size)['name'] == section, 'Wrong provider section for ' + name)
        return image.at(at, size)

    for name in RUNTIME:
        stub = data(name, 6, '.text')
        require(stub[:2] == b'\xff\x25' and symbols[name] + 6 + struct.unpack_from('<i', stub, 2)[0] ==
                image.iats.get(name), 'Different runtime import for ' + name)
    seen = set()
    for row in original['original_java']:
        uid, name = row['method_id'], row['normal_entry']
        require(uid not in seen and name == f'boom_m{uid}' and
                sha256(bytes.fromhex(row['Code_hex'])).hexdigest() == row['Code_SHA256']
                and selection['selected_methods'].get(str(uid)) == dict(
                    class_id=row['class_id'], name=row['name'], descriptor=row['descriptor'],
                    code_sha256=row['Code_SHA256'], source_sha256=row['original_Class_SHA256']),
                'Different selected Java method')
        seen.add(uid)
        expected = _normal_entry(row, symbols)
        require(data(name, len(expected), '.text') == expected and
                symbols[name + '_body'] in image.frame_starts and
                (len(expected) == 5 or symbols[name] in image.frame_starts),
                'Changed exception entry or missing unwind record')
    for offset in (40, 48, 72):
        name = targets[offset]
        header = data(name, 32, '.data')
        require(header[:8] == b'SALC\x02\0\0\0' and
                name == 'boom_class' + str(struct.unpack_from('<I', header, 24)[0]), 'Wrong CLAS identity')
    for offset in (56, 80):
        require(data(targets[offset], 24, '.rdata')[:8] == b'CJBO\x02\0\0\0', 'Different object layout ABI')
    require(data(targets[104], 8, '.data') == b'PYTR\x02\0\0\0'
            and data(targets[112], 8, '.rdata') == b'EPYT\x01\0\0\0', 'Different runtime type ABI')
    platform = data(PLATFORM, 112, '.data')
    require(platform[:8] == b'PORP\x02\0\0\0' and data(STRINGS, 8, '.data') == b'PLSJ\x01\0\0\0'
            and data(HEAP, 8, '.data') == bytes(8), 'Different initial heap or platform template')
    for offset, name in ((16, HEAP), (24, STRINGS), (104, 'boom_java_string_literal')):
        require(struct.unpack_from('<Q', platform, offset)[0] == image.base + symbols[name],
                'String and exception allocation domains differ')
    return dict(verified=True, symbols=len(required), normal_entries=len(seen), runtime_imports=len(RUNTIME),
                target_symbols=targets, provider_RVAs={key: symbols[key] for key in sorted(required)},
                loader_bound=False, live_heap_checked=False, negative_proof_qualified=False,
                resolution_pool_installed=False, executed=False)
