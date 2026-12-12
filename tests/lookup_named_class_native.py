"""Exercise the named Lookup transaction with assembled production objects.

The owned fixture provides a minimal JCLS/Access environment and module root.
The registry, definition directory, matcher, Class mirrors, heap, original
parent transactions, locks and PD services are real ASM. No Java entry or
client code executes. Any unanticipated peer call fails the test.
"""
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
from threading import Barrier

ROOT = Path(__file__).resolve().parents[1]
TOOLS = Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
SDK = Path('C:/Program Files (x86)/Windows Kits/10/Lib/10.0.26100.0/um/x64')
P, Q, U = C.c_void_p, C.c_uint64, C.c_uint32


def load(name):
    spec = importlib.util.spec_from_file_location('lookup_test_'+name, ROOT/'scripts'/(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


IO = load('stage-jdk-runtime-resources')
A = load('class-loading-probe-source')
K = load('lookup-named-class-source')
need = IO.require
DATA = dict(boom_java_class_pool=144, boom_provider_access_pool=192, boom_layout4680=24,
            boom_class_lookup_loader_config=128, boom_java_class_lookup_pool=128, boom_heap_ptr=8,
            boom_runtime_module_class_pool=128, unexpected_calls=8, boom_hidden_class_pool=256,
            boom_hidden_class_bank=128, boom_hidden_class_slots=64, boom_hidden_class_records=128,
            boom_hidden_class_slot_type_ids=8, boom_mhn_method_owner_pool=128)
DATA_EXPORTS = ['boom_class_loading_pool', 'boom_class_definition_control', 'boom_class_definition_rows',
                'boom_class_loading_entries', 'boom_class_define_builtin_pool', 'boom_class_define_builtin_rows',
                'boom_class_loading_coverage', 'boom_class_bytes_match_rows', 'boom_class_bytes_match_bytes',
                'boom_mhn_method_owner', 'boom_mhn_method_records', 'boom_mhn_resolved_method_roots',
                'boom_class_protection_domain_pool']
UNUSED = ['boom_mirror_load', 'boom_mirror_typeid', 'boom_class_ensure32',
          'boom_m41549', 'boom_class_shared_archive_dependency']
FUNCTIONS = {
    'boom_heap_create': (P, Q), 'boom_heap_destroy': (U, P),
    'boom_object_new': (P, P, P, P), 'boom_array_new': (P, P, C.c_int32, U, P),
    'boom_java_class_load': (P, P, P, U), 'boom_java_class_typeid': (U, P, P, P),
    'boom_class_loading_attach': (U, P, P, P, Q), 'boom_class_loading_find': (P, P, P, U, U),
    'boom_hidden_class_define0': (P, P, P, P, U), 'boom_hidden_class_open': (U, P),
    'boom_mhn_method_owner_open': (U, P, P),
    'boom_class_define_builtin': (P, P, P, P, U), K.ENTRY: (P, P, P, P, U)
}


def build(output, objects):
    need(output.is_relative_to(ROOT/'.boom') and not output.exists(), 'Fresh ignored test directory required')
    output.mkdir(parents=True)
    source = ('option casemap:none\nEXTERN AcquireSRWLockExclusive:PROC\n'
              'EXTERN ReleaseSRWLockExclusive:PROC\n.data?\n')
    for name, size in DATA.items():
        source += f'ALIGN 8\nPUBLIC {name}\n{name} BYTE {size} DUP(?)\n'
    source += '.code\n'
    for name in UNUSED:
        source += f'PUBLIC {name}\n{name} PROC\n lock inc DWORD PTR [unexpected_calls]\n xor eax,eax\n ret\n{name} ENDP\n'
    owner = ROOT/'native/kernels/mhn_resolved_method_owner64.asm.inc'
    source += owner.read_text(encoding='utf8')+'\nEND\n'
    inputs = [IO.artifact(p) for p in (__file__, A.__file__, K.__file__, IO.__file__,
                                      owner, TOOLS/'ml64.exe', TOOLS/'link.exe', SDK/'kernel32.lib',
                                      SDK/'synchronization.lib')]
    runtime = ROOT/'native/runtime'
    files = [runtime/(name+'.asm') for name in ('heap', 'objects', 'arrays', 'types', 'runtime_types',
             'java_classes', 'class_loading', 'class_definition', 'runtime_type_index')]
    probe, _ = A.project((runtime/'class_loading.asm').read_text(encoding='utf8'))
    for name, text in (('probe', probe), ('fixture', source)):
        path = output/(name+'.asm')
        path.write_text(text, encoding='utf8', newline='\n')
        files.append(path)
    logs = []

    def run(tool, args, label):
        log = output/(label+'.log')
        with log.open('xb') as stream:
            result = subprocess.run([str(TOOLS/tool), *map(str, args)], stdout=stream, stderr=subprocess.STDOUT,
                                    cwd=output, creationflags=subprocess.CREATE_NO_WINDOW, timeout=120)
        need(result.returncode == 0, str(log))
        logs.append(IO.artifact(log))

    built = []
    for path in files:
        inputs.append(IO.artifact(path))
        obj = output/(path.stem+'.obj')
        run('ml64.exe', ['/nologo', '/c', '/Fo'+str(obj), path], path.stem)
        built.append(IO.artifact(obj))
    dll = output/'lookup.dll'
    exports = list(FUNCTIONS)+[s+',DATA' for s in list(DATA)+DATA_EXPORTS]
    run('link.exe', ['/NOLOGO', '/DLL', '/NOENTRY', '/MACHINE:X64', '/NODEFAULTLIB', '/OUT:'+str(dll),
        *[IO.checked(r) for r in objects+built], SDK/'kernel32.lib', SDK/'synchronization.lib',
        *['/EXPORT:'+s for s in exports]], 'link')
    return IO.artifact(dll), inputs+objects+built+logs


class Fixture:
    def __init__(self, dll, source, definition, book, raw):
        self.dll = C.WinDLL(str(dll))
        for name, (result, *args) in FUNCTIONS.items():
            fn = getattr(self.dll, name)
            fn.restype, fn.argtypes = result, args
            setattr(self, name.removeprefix('boom_'), fn)
        for name in list(DATA)+DATA_EXPORTS:
            setattr(self, name.removeprefix('boom_'), C.addressof(C.c_byte.in_dll(self.dll, name)))
        proof = source['registry_append_proof']
        facts = proof['qualification']
        self.cid = facts['class_id']
        self.host = facts['lookup_type_id']
        self.name = facts['name']
        self.order = proof['bootstrap_dependency_order']
        self.rows = {r['class_id']: r for r in definition['rows']}
        self.facts = facts
        self.names = definition['name_capacity']
        self.cap = cap = definition['type_capacity']
        need(self.cid == cap-1 and self.order[-1] == self.host and self.rows[self.cid]['policy'] == 8,
             'An admitted but unseeded Lookup directory is required')
        keys = ['class_id', 'name_id', 'defining_loader', 'module', 'policy', 'parent', 'dependency_first',
                'dependency_count', 'matcher_index', 'PD_alias_owner', 'runtime_package']
        expected = b''.join(struct.pack('<12I2Q', *(r[k] for k in keys), 0, 0, 0) for r in definition['rows'])
        need(C.string_at(self.class_define_builtin_rows, len(expected)) == expected, 'Linked definition rows differ')
        for address, key in ((self.class_bytes_match_rows, 'rows'), (self.class_bytes_match_bytes, 'blob')):
            data = IO.checked(book[key]).read_bytes()
            need(C.string_at(address, len(data)) == data, 'Linked matcher data differs')
        need(not any(C.string_at(self.class_definition_rows, self.names*3*32)) and
             not any(C.string_at(self.class_loading_entries, self.names*3*4)), 'Unexpected initial state')
        self.heap = self.heap_create(16*1024*1024)
        need(self.heap, 'Real ASM heap')
        Q.from_address(self.heap_ptr).value = self.heap
        self.owned = []

        def allocate(size):
            buf = C.create_string_buffer(size)
            self.owned.append(buf)
            return C.addressof(buf)

        def pack(addr, fmt, *values):
            data = struct.pack('<'+fmt, *values)
            C.memmove(addr, data, len(data))

        self.module_layout = allocate(24)
        self.mirror_layout = allocate(24)
        pack(self.module_layout, 'IIQII', 0x4f424a43, 2, 8, 0, 1)
        pack(self.mirror_layout, 'IIQII', 0x4f424a43, 2, 116, 14, 15)
        pack(self.layout4680, 'IIQII', 0x4f424a43, 2, 14, 1, 2)
        self.module = self.new(self.module_layout)
        self.mirrors = (Q*cap)()
        self.descriptors = allocate(48*cap)
        self.loaders = (Q*3)()
        self.modules = (Q*1)(self.module)
        self.types = {}
        for cid in self.order+[self.cid]:
            row = self.rows[cid]
            t = self.types[cid] = allocate(40)
            parent = definition['bootstrap_root_ClassID'] if row['original_interface'] else row['parent']
            pack(t, '4IQ', 0x54595045, 1, 2 if row['original_interface'] else 1, 0, self.types.get(parent, 0))
            pack(self.descriptors+cid*48, 'Q7I', t, 0xffffffff, row['parent'], 0, 0, 1, row['original_Class_access'], 65)
        mask = (1 << (cap*2-1).bit_length())-1
        self.index = allocate((mask+1)*16)
        self.rt = allocate(128)
        pack(self.java_class_pool, '4I8Q8I3Q', 0x4a434c53, 1, 0, cap,
             C.addressof(self.mirrors), self.descriptors, self.mirror_layout, self.rt, self.heap_ptr,
             C.addressof(self.loaders), C.addressof(self.modules), self.index, mask, 3, 1, 0,
             24, 16, 8, 4484, allocate(24), allocate(8), allocate(8))
        lookup = self.java_class_lookup_pool
        literals = allocate(80)
        pack(literals, 'II', 0x4a534c50, 1)
        pack(literals+40, 'Q', self.layout4680)
        pack(lookup, '4IQQ', 0x4a43464e, 1, cap, 0, self.java_class_pool, literals)
        pack(lookup+64, 'III', 0, 12, 4680)
        pack(self.class_lookup_loader_config, 'II5Q', 0x474c434a, 1, lookup, allocate(8), allocate(8),
             allocate(8), self.java_class_pool)
        pack(self.class_lookup_loader_config+84, 'I', cap)
        self.alias = (U*cap)()
        self.bound = (U*cap)()
        self.domains = (Q*cap)()
        for cid in self.order+[self.cid]:
            self.alias[cid] = cid
            self.bound[cid] = int(cid != self.cid)
        acc = self.provider_access_pool
        pack(acc, '4I10Q', 0x50434341, 3, 4, 0, self.heap_ptr, self.rt, self.java_class_pool,
             *(allocate(8) for _ in range(7)))
        pack(acc+116, 'I3QII3Q', cap, C.addressof(self.domains), C.addressof(self.bound),
             allocate(8), 1, 0, allocate(8), 0, C.addressof(self.alias))
        ctx = self.context()
        need(self.class_loading_attach(ctx, self.class_loading_pool, self.heap, 0xabcd00123456) == 0 and
             not ctx[0], 'Actual registry attach')
        self.lookup = self.java_class_load(ctx, self.java_class_pool, self.host)
        need(self.lookup and not ctx[0] and self.java_class_typeid(ctx, self.java_class_pool, self.lookup) == self.host,
             'Canonical host mirror must exist independently of definition')
        self.raw = raw
        self.name_oop = self.string(self.name)
        self.bytes_oop = self.array(raw)
        self.argv = (0, self.lookup, self.name_oop, self.bytes_oop, 0, len(raw), 0, 0, 4, 0)
        self.open_kernel(allocate, pack)

    def open_kernel(self, alloc, pack):
        """One unrelated hidden slot exercises production HCD6 admission and lifetime checks."""
        row, byte_type = alloc(40), alloc(40)
        pack(byte_type, 'III', 0x54595045, 1, 3)
        pack(row, 'QQIIQII', 264, byte_type, 53660, 1, 0, 0, 0)
        pack(self.rt, '4I3QII', 0x52545950, 2, 1, self.cap, row, 0, alloc(128), 15, 0)
        owner, methods = self.mhn_method_owner_pool, alloc(512)
        empty_layout = alloc(24)
        pack(empty_layout, 'II', 0x4f424a43, 2)
        pack(owner, '4I3QII7Q4IQ', 0x4d485250, 1, 128, 4096, self.heap_ptr, self.mhn_method_records,
             self.mhn_resolved_method_roots, 128, 8192, 1234, 0, alloc(8), empty_layout,
             self.java_class_pool, self.rt, alloc(8), 1, 0, 1, 0, alloc(8))
        need(self.mhn_method_owner_open(self.mhn_method_owner, owner) == 0, 'Owner admission')
        pack(methods, '4I3Q', 0x4d48524d, 1, 512, 0, self.heap_ptr, self.rt, self.java_class_pool)
        pack(methods+48, 'QQ', self.mhn_method_owner, owner)
        pack(methods+136, 'Q', self.layout4680)
        lf, slot = 4925, 111815
        for cid, flags in ((lf, 1), (slot, 3)):
            self.types[cid] = alloc(40)
            pack(self.types[cid], 'III', 0x54595045, 1, 1)
            pack(self.descriptors+cid*48, 'Q5I', self.types[cid], 0xffffffff, self.order[0], 0, 0, flags)
        state, template, name, span, policy, layout = (alloc(64) for _ in range(6))
        pack(state, 'II', 0x434c4153, 2)
        pack(state+16, 'QI', alloc(8), slot)
        pack(state+56, 'Q', alloc(8))
        pack(self.hidden_class_slot_type_ids, 'I', slot)
        pack(self.hidden_class_slots, 'II5QIIQ', slot, 0, state, self.types[slot],
             C.addressof(self.mirrors)+8*slot, alloc(8), 1, 0, 2, alloc(8))
        pack(span, 'QII', name, 1, 0)
        payload = alloc(8)
        pack(template, 'QQIIQ', payload, 8, 0, 1, span)
        pack(policy, '8IQ4I', 1, lf, 0, 0, 10, 1, 1, lf, layout, 3, 0, 1, 2)
        pack(self.hidden_class_pool, '4I14Q12IQIIQIIQIIQQIIQ', 0x50434448, 6, 256, 1,
             self.heap_ptr, self.rt, self.java_class_pool, self.types[lf], payload, 8,
             self.hidden_class_slots, self.hidden_class_bank, methods, layout, self.mirror_layout, self.layout4680,
             1234, 5678, 32, 24, 16, 8, 41577, 1, 10, lf, 53660, 1, slot, 64, name, 1, 128,
             template, 1, 32, policy, 1, 64, self.class_protection_domain_pool, self.hidden_class_slot_type_ids,
             self.cap, 1, 0)
        need(self.hidden_class_open(self.hidden_class_pool) == 0, 'Hidden bank admission')

    def released(self):
        need(not U.from_address(self.hidden_class_bank+32).value and
             not Q.from_address(self.hidden_class_bank+48).value and
             not Q.from_address(self.hidden_class_bank+80).value and
             not any(C.string_at(self.hidden_class_records, 128)) and
             not U.from_address(self.mhn_method_owner+72).value and
             not any(C.string_at(self.mhn_resolved_method_roots, 8192*8)),
             'Scratch roots, active leases and hidden slots must be clear')

    @staticmethod
    def context(kind=0, pending=0):
        return (Q*4)(kind, 0x000000350000b8d1, pending, 0x1234567812345678)

    def new(self, layout):
        ctx = self.context()
        value = self.object_new(self.heap, layout, ctx)
        need(value and not ctx[0], 'Object allocation')
        return value

    def array(self, data):
        ctx = self.context()
        value = self.array_new(self.heap, len(data), 8, ctx)
        need(value and not ctx[0], 'Byte array allocation')
        C.memmove(value, data, len(data))
        return value

    def string(self, text, wide=False):
        value = self.new(self.layout4680)
        Q.from_address(value).value = self.array(text.encode('utf-16-le' if wide else 'latin-1'))
        C.c_byte.from_address(value+12).value = int(wide)
        return value

    def entry(self, cid):
        name_id = self.rows[cid]['name_id']
        value = U.from_address(self.class_loading_entries+name_id*4).value
        state = struct.unpack('<QQIIQ', C.string_at(self.class_definition_rows+name_id*32, 32))
        return value, state

    def published(self, cid):
        value, (token, owner, identity, phase, mirror) = self.entry(cid)
        ctx = self.context()
        actual = self.class_loading_find(ctx, self.class_loading_pool, 0, self.rows[cid]['name_id'])
        need(value == cid+1 and token and owner and identity == cid and phase == 2 and not ctx[0] and
             actual == mirror == self.mirrors[cid] and mirror and self.bound[cid] == 1 and not self.domains[cid],
             'Committed canonical definition and NULL domain required for '+str(cid))

    def invoke(self, changes=None, kind=0, pending=0, host=None, kernel=False):
        args = (Q*10)(*self.argv)
        for index, value in (changes or {}).items():
            args[index] = value
        ctx = self.context(kind, pending)
        ctx[0] |= 57 << 32
        prior = bytes(args), bytes(ctx)[4:]
        if kernel:
            result = self.hidden_class_define0(ctx, args, self.hidden_class_pool, 0)
        else:
            result = self.class_define_lookup_named(ctx, args, self.class_define_builtin_pool,
                                                    self.host if host is None else host)
        need((bytes(args), bytes(ctx)[4:]) == prior, 'Borrowed arguments and diagnostic context must survive')
        return result or 0, ctx[0] & 0xffffffff

    def close(self):
        Q.from_address(self.heap_ptr).value = 0
        need(self.heap_destroy(self.heap) == 1, 'Heap release')


def exercise(f):
    cid = f.cid
    passed = []
    empty = (0, (0, 0, 0, 0, 0))

    def reject(label, expected=20, **options):
        result = f.invoke(**options)
        need(result == (0, expected), f'{label} returned {result}')
        need(f.entry(cid) == empty and not f.bound[cid], label+' published a definition or a domain')
        passed.append(label)

    reject('existing error', 12, kind=12)
    reject('pending exception', 0, pending=1 << 45)
    reject('wrong host', host=f.order[0])
    reject('unregistered host mirror', changes={1: f.module})
    for index, bad, name in [(0, f.module, 'loader'), (2, 0, 'missing name'), (4, 1, 'offset'),
                            (5, len(f.raw)-1, 'length'), (6, f.module, 'domain'), (7, 1, 'initialize'),
                            (8, 2, 'hidden'), (8, 4+(1 << 32), 'flag width'), (9, f.module, 'class data')]:
        reject('wrong '+name, changes={index: bad})
    reject('different last byte', changes={3: f.array(f.raw[:-1]+bytes([f.raw[-1]^1]))})
    reject('extra trailing byte', changes={3: f.array(f.raw+b'x')})
    reject('wrong internal name', changes={2: f.string(f.name[:-1]+'Z')})
    reject('binary name in slash-only route', changes={2: f.string(f.name.replace('/', '.'))})
    reject('different UTF16 name', changes={2: f.string(f.name[:-1]+'X', True)})
    f.modules[0] = f.lookup
    reject('different host module')
    f.modules[0] = f.module
    f.loaders[0] = f.module
    reject('bootstrap loader corruption', 7)
    f.loaders[0] = 0
    ctx = f.context()
    argv = (Q*7)(0, f.name_oop, f.bytes_oop, 0, len(f.raw), 0, 0)
    need(not f.class_define_builtin(ctx, argv, f.class_define_builtin_pool, 0) and ctx[0] in (7, 20),
         'defineClass1 cannot grant Lookup policy')
    need(all(f.entry(i) == empty for i in f.order+[cid]), 'Argument failures must precede publication')
    passed.append('separate defineClass1 admission')
    reject('kernel exception preservation', 0, kernel=True, pending=1 << 44)
    reject('kernel byte array bounds', 5, kernel=True, changes={5: len(f.raw)+1})
    reject('hidden template miss', kernel=True, changes={8: 10})
    reject('kernel wrong name after acquiring scratch roots', kernel=True, changes={2: f.string('x')})
    reject('kernel class data', kernel=True, changes={9: f.module})
    f.released()
    # An invalid alias fails after reserve. The freshly created Class mirror
    # cannot by itself count as a completed definition or suppress a retry.
    f.alias[cid] = f.host
    reject('domain alias mismatch abort', 7, kernel=True, changes={2: f.string(f.name, True)})
    f.released()
    f.alias[cid] = cid
    need(f.mirrors[cid] and not f.domains[cid], 'Reservation must have reached the target mirror')
    for item in f.order:
        f.published(item)
    passed.append('actual bootstrap chain')
    f.domains[cid] = f.module
    reject('occupied protection domain abort', 7)
    f.domains[cid] = 0
    mirror = f.mirrors[cid]
    Q.from_address(mirror+16).value = 0
    reject('cached mirror module mismatch')
    Q.from_address(mirror+16).value = f.module
    barrier = Barrier(8)

    def define(_):
        barrier.wait(timeout=30)
        return f.invoke(kernel=True)

    with ThreadPoolExecutor(max_workers=8) as workers:
        results = list(workers.map(define, range(8)))
    need(results.count((mirror, 0)) == 1 and results.count((0, 20)) == 7,
         'One committed winner, unsupported duplicates or busy expected: '+str(results))
    f.published(cid)
    f.released()
    passed.append('eight concurrent definitions after abort')
    before = f.entry(cid)
    need(f.invoke() == (0, 20) and f.entry(cid) == before, 'Duplicate must preserve the only publication')
    f.published(cid)
    passed.append('strict duplicate')
    need(not Q.from_address(f.unexpected_calls).value and not any(C.string_at(f.class_loading_coverage, 12)),
         'No unexpected peer call or fabricated coverage')
    return passed


def verify(output, service_ref, data_ref, matcher, domain):
    service, data = IO.load(service_ref), IO.load(data_ref)
    source = IO.load(data['Source'])
    inputs = [service_ref, data_ref, service['Source'], data['Source']]
    need(service['verified'] and data['verified'] and source['verified'] and
         service['actual_parent'] == data['actual_parent'] == source['actual_parent'],
         'Same image for candidate directory and service')
    units = {u['role']: u for u in service['units']+data['units']}
    objects = [matcher, domain]
    for role in (K.KERNEL, K.SERVICE, 'definition-data', 'registry-data'):
        unit = units[role]
        need(unit['complete_COFF_equal'], 'Two independent assemblies required')
        objects.append(unit['object'])
    out = source['outputs']
    definition = IO.load(out['definition_model'])
    book = IO.load(out['matcher_book'])
    inputs += [out['definition_model'], out['matcher_book'], book['rows'], book['blob']]
    row = book['classes'][source['registry_append_proof']['matcher_index']]
    inputs.append(row['Classfile'])
    raw = IO.checked(row['Classfile']).read_bytes()
    dll, built = build(output, objects)
    inputs.extend(built)
    fixture = Fixture(IO.checked(dll), source, definition, book, raw)
    try:
        passed = exercise(fixture)
    finally:
        fixture.close()
    for ref in inputs:
        IO.checked(ref)
    result = dict(verified=True, inputs=inputs, dll=dll, passed=passed, actual_parent=source['actual_parent'],
                  fixture_only=True, original_class_bytes=len(raw), concurrent_requests=8,
                  actual_game_graph_installed=False, full_game_ready=False)
    path = output/'verification.json'
    path.write_text(json.dumps(result, indent=2)+'\n', encoding='utf8', newline='\n')
    return IO.artifact(path)
