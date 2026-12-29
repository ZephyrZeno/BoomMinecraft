"""Validate a BoomAOT candidate against all physical x64 LINK inputs before execution."""
from collections import Counter
from importlib.util import module_from_spec, spec_from_file_location
import mmap
from pathlib import Path
import struct


spec = spec_from_file_location('pe_batch', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
read, write, checked, artifact, require = B.read, B.write, B.checked, B.artifact, B.require
ARGV = B._load('original-server-launch-source')
HEAP = B._load('entry-heap-budget-source')
STACK = B._load('java-stack-budget-source')
CLASSES = B._load('class-failure-report')
DEPTH = B._load('java-stack-budget-linked')
LINK = B._load('native-link-symbols')
MAP = B._load('native-entry-map')


class Image:
    def __init__(self, data):
        self.data = data
        pe, = struct.unpack_from('<I', data, 60)
        opt = pe + 24
        machine, count = struct.unpack_from('<HH', data, pe + 4)
        size, = struct.unpack_from('<H', data, pe + 20)
        require(data[:2] == b'MZ' and data[pe:pe+4] == b'PE\0\0' and machine == 0x8664
                and 1 <= count <= 96 and size >= 240 and struct.unpack_from('<H', data, opt)[0] == 0x20b
                and struct.unpack_from('<I', data, opt + 108)[0] >= 16, 'Expected an AMD64 executable')
        self.base, = struct.unpack_from('<Q', data, opt + 24)
        self.entry, = struct.unpack_from('<I', data, opt + 16)
        self.stack, = struct.unpack_from('<Q', data, opt + 72)
        self.directories = [struct.unpack_from('<II', data, opt + 112 + i * 8) for i in range(16)]
        self.sections = []
        for i in range(count):
            start = opt + size + i * 40
            vs, rva, raw, pos, flags = struct.unpack_from('<4I12xI', data, start + 8)
            require(pos + raw <= len(data), 'Truncated PE section')
            self.sections.append(dict(rva=rva, virtual_size=vs, size=raw, offset=pos, flags=flags))
        table, length = self.directories[3]
        require(table and length and length % 12 == 0, 'Missing native unwind directory')
        self.frames = list(struct.iter_unpack('<3I', self.at(table, length)))
        self.unwind = {}
        last = 0
        for start, end, info in self.frames:
            require(last <= start < end and info, 'Invalid runtime function ranges')
            self.unwind[start] = (end, info)
            last = end

    def virtual_section(self, rva, size):
        for section in self.sections:
            if section['rva'] <= rva and rva + size <= section['rva'] + section['virtual_size']:
                return section
        raise ValueError(f'No virtual PE range at {rva:#x} + {size}')

    def offset(self, rva, size=1):
        section = self.virtual_section(rva, size)
        delta = rva - section['rva']
        require(delta + size <= section['size'], 'Read outside file-backed PE data')
        return section['offset'] + delta

    def at(self, rva, size):
        start = self.offset(rva, size)
        return self.data[start:start + size]

    def string(self, rva):
        pos = self.offset(rva)
        end = self.data.find(b'\0', pos, pos + 4096)
        require(end >= pos and self.offset(rva, end + 1 - pos) == pos, 'Unterminated PE name')
        return self.data[pos:end].decode('ascii')

    def imports(self):
        root, size = self.directories[1]
        require(root and size >= 40 and not size % 20, 'Invalid imports directory')
        slots = {}
        for pos in range(root, root + size, 20):
            lookup, stamp, chain, module, first = struct.unpack('<5I', self.at(pos, 20))
            if not any((lookup, stamp, chain, module, first)):
                return slots
            dll = self.string(module).lower()
            require(first and lookup and not stamp and not chain, 'Expected unbound x64 import table')
            for index in range(65536):
                entry = self.at(lookup + index * 8, 8)
                slot = first + index * 8
                require(self.at(slot, 8) == entry, 'Mismatched initial import slot')
                value, = struct.unpack('<Q', entry)
                if not value:
                    break
                require(value <= 0xffffffff or 0x8000000000000000 <= value <= 0x800000000000ffff,
                        'Invalid import name RVA or ordinal')
                name = value & 0xffff if value >> 63 else self.string(value + 2)
                require((dll, name) not in slots, 'Repeated DLL import')
                slots[dll, name] = slot
            else:
                raise ValueError('Unterminated import table')
        raise ValueError('Unterminated import directory')


def public_symbols(index, projection, base):
    symbols = {}
    require(projection['verified'] and index['digest']['sha256'] == projection['index_sha256']
            and index['digest']['size'] == projection['index_bytes'], 'Unmatched address index')
    with checked(index).open('rb') as stream:
        for _ in range(projection['counts']['public']):
            _, raw, va, _ = stream.readline().split()
            name, address = raw.decode('ascii'), int(va, 16) - base
            require(name not in symbols or symbols[name] == address, 'Ambiguous MAP symbol ' + name)
            symbols[name] = address
    return symbols


def check_imports(image, symbols, imports, runtime_exports):
    slots = image.imports()
    used = set()
    for label, source in imports.items():
        dll = source['dll'].lower()
        name = source['symbol']
        key = (dll, source['ordinal'] or name)
        if key not in slots and dll == 'api-ms-win-core-synch-l1-2-0.dll':
            key = ('kernel32.dll', key[1])
        require(key in slots, 'Missing import from linked library ' + label)
        if dll == 'boom-runtime.dll':
            require(name in runtime_exports, 'Absent assembly runtime export ' + name)
        used.add(key)
        if source['iat']:
            require(label == '__imp_' + name and symbols.get(label, slots[key]) == slots[key], 'Wrong IAT address')
            symbols[label] = slots[key]
        else:
            thunk = symbols[label]
            code = image.at(thunk, 6)
            require(code[:2] == b'\xff\x25' and thunk + 6 + struct.unpack_from('<i', code, 2)[0] == slots[key],
                    'Wrong import thunk ' + label)
    require(used == slots.keys(), 'Unaccounted DLL imports')
    return len(used)


def parse_object(raw, symbols):
    machine, count, _, table, nsyms, size, _ = struct.unpack_from('<HHIIIHH', raw)
    strings = table + 18 * nsyms
    require(machine == 0x8664 and not size and 20 + 40 * count <= table and strings + 4 <= len(raw)
            and strings + struct.unpack_from('<I', raw, strings)[0] == len(raw), 'Invalid COFF layout')
    sections = {}
    for i in range(1, count + 1):
        name, _, _, length, start, rel, _, num, _, flags = struct.unpack_from('<8s6I2HI', raw, 20 + 40 * (i-1))
        name = name.rstrip(b'\0').decode('ascii')
        if not length or name == '.debug$S':
            continue
        require(name in ('.text', '.text$mn', '.data', '.rdata', '.bss', '.pdata', '.xdata'),
                'Unexpected COFF section ' + name)
        if flags & 0x01000000:
            total, symbol, kind = struct.unpack_from('<IIH', raw, rel)
            require(num == 65535 and total > 65535 and not symbol and not kind, 'Invalid relocation sentinel')
            num, rel = total - 1, rel + 10
        require(rel + 10 * num <= table and (name == '.bss' and not start or 0 < start <= table - length),
                'Invalid COFF section extents')
        sections[i] = dict(name=name, size=length, start=start, flags=flags, rel=rel, count=num)
    records = [None] * nsyms
    bases = {}
    index = 0
    while index < nsyms:
        label, value, sid, _, storage, aux = struct.unpack_from('<8sIhHBB', raw, table + 18 * index)
        if storage == 2 and sid >= 0:
            if label[:4] == bytes(4):
                offset = strings + struct.unpack_from('<I', label, 4)[0]
                end = raw.find(b'\0', offset)
                require(strings + 4 <= offset < end, 'Invalid COFF symbol string')
                label = raw[offset:end]
            name = label.rstrip(b'\0').decode('ascii')
            require(name in symbols, 'Missing named PE symbol ' + name)
            if sid in sections:
                base = symbols[name] - value
                require(bases.setdefault(sid, base) == base, 'Inconsistent section placement ' + name)
            elif sid == 0:
                require(not value, 'Unexpected common symbol')
                value = symbols[name]
        records[index] = sid, value
        index += 1 + aux
    require(index == nsyms, 'Invalid COFF auxiliary symbol count')
    return sections, records, bases


def relocations(raw, section):
    left = section['rel']
    return struct.iter_unpack('<IIH', memoryview(raw)[left:left + 10 * section['count']])


def address(data, pos, kind, site, image_base):
    if kind == 1:
        return struct.unpack_from('<Q', data, pos)[0] - image_base
    if kind == 3:
        return struct.unpack_from('<I', data, pos)[0]
    require(4 <= kind <= 9, 'Unsupported AMD64 link relocation')
    return site + kind + struct.unpack_from('<i', data, pos)[0]


def infer_private(image, raw, sections, records, bases):
    """Discover private sections from anchored internal references, then verify them in full."""
    needed = {i for i, row in sections.items() if row['name'] not in ('.pdata', '.xdata')}
    while needed - bases.keys():
        before = len(bases)
        for sid, base in list(bases.items()):
            section = sections[sid]
            if not section['count']:
                continue
            start = image.offset(base, section['size'])
            for at, key, kind in relocations(raw, section):
                dest, value = records[key]
                if dest in needed and dest not in bases:
                    target = address(image.data, start + at, kind, base + at, image.base)
                    addend = address(raw, section['start'] + at, kind, -kind, 0)
                    bases[dest] = target - value - addend
        require(len(bases) > before, 'Missing private section anchors ' +
                str([sections[i]['name'] for i in needed - bases.keys()]))


def materialize(image, raw, symbols, frame_owners=None):
    sections, records, bases = parse_object(raw, symbols)
    infer_private(image, raw, sections, records, bases)
    frames, references, named = 0, 0, 0
    for section in sections.values():
        if section['name'] != '.pdata':
            continue
        require(section['size'] % 12 == 0 and section['count'] * 4 == section['size'], 'Invalid x64 .pdata')
        reloc = iter(relocations(raw, section))
        for row in range(0, section['size'], 12):
            values = []
            for pos in (row, row + 4, row + 8):
                off, key, kind = next(reloc)
                sid, value = records[key]
                require(kind == 3 and off == pos, 'Unexpected runtime function reference')
                value += struct.unpack_from('<I', raw, section['start'] + off)[0]
                if off == row + 8:
                    require(sections[sid]['name'] == '.xdata', 'Wrong unwind section')
                    end, info = image.unwind[values[0]]
                    if frame_owners is not None:
                        require(values[0] not in frame_owners, 'Duplicate runtime function owner')
                        frame_owners.add(values[0])
                    require(end == values[1] and bases.setdefault(sid, info - value) == info - value,
                            'Function or unwind placement changed')
                else:
                    values.append(bases[sid] + value)
            frames += 1
        references += section['count']
    for sid, section in sections.items():
        if section['name'] == '.pdata':
            continue
        length, base = section['size'], bases[sid]
        area = image.virtual_section(base, length)
        require(area['flags'] & 0xa0000000 == section['flags'] & 0xa0000000, 'Changed section access')
        if section['name'] == '.bss':
            backed = max(0, min(length, area['rva'] + area['size'] - base))
            require(not section['count'] and (not backed or not any(image.at(base, backed))), 'Nonzero BSS')
            continue
        start = section['start']
        data = bytearray(raw[start:start + length])
        end = 0
        for at, key, kind in relocations(raw, section):
            width = 8 if kind == 1 else 4
            require(end <= at and at + width <= length, 'Overlapping COFF relocations')
            dest, value = records[key]
            if dest:
                value += bases[dest]
            else:
                named += 1
            if kind == 1:
                value += image.base + struct.unpack_from('<Q', data, at)[0]
                struct.pack_into('<Q', data, at, value & 0xffffffffffffffff)
            elif kind == 3:
                struct.pack_into('<I', data, at, value + struct.unpack_from('<I', data, at)[0])
            else:
                require(4 <= kind <= 9, 'Unsupported reference type')
                disp = value - base - at - kind + struct.unpack_from('<i', data, at)[0]
                struct.pack_into('<i', data, at, disp)
            end = at + width
        require(data == image.at(base, length), 'Different linked bytes in ' + section['name'])
        references += section['count']
    return dict(sections=len(sections), frames=frames, relocations=references, external=named)


def class_directory(image, symbols, count):
    """Identify failed initializers using the actual relocated Class descriptors."""
    require(type(count) is int and 0 < count <= CLASSES.LIMIT, 'Invalid prior descriptor count')
    candidates = {}
    table = image.at(symbols[CLASSES.SLOTS], count * 8)
    for address, in struct.iter_unpack('<Q', table):
        rva = address - image.base
        cid, = struct.unpack('<I', image.at(rva + 24, 4))
        require(str(cid) not in candidates, 'Duplicate linked Class slot')
        candidates[str(cid)] = rva
    CLASSES.verify_linked(image, symbols, candidates, image.base)
    return candidates


def guard_inputs(result, parent, guards, closure):
    """An incremental image retains the original entry contract and has a newer physical parent."""
    if 'record_audit' in result:
        return B._load('boom-aot-record-image').guard_inputs(result, parent, guards, closure, guard_inputs)
    if 'ordinary_audit' in result:
        return B._load('boom-aot-ordinary-image').guard_inputs(result, parent, guards, closure, guard_inputs)
    if 'demand_audit' in result:
        return B._load('boom-aot-demand-image').guard_inputs(result, parent, guards, closure, guard_inputs)
    if 'callback_audit' not in result:
        require(guards['previous_plan'] == parent['guard_plan'], 'Different native guard parent')
        return []
    audit = read(result['callback_audit'])
    previous = read(result['previous_build'])
    require(audit['verified'] and not audit['runtime_metadata_installed'] and not any(audit[k] for k in B.FLAGS)
            and audit['parent'] == result['previous_build'] and audit['guards'] == result['guard_plan']
            and audit['coff'] == closure and audit['guard_sites'] == guards['sites']
            and previous['linked'] and previous['verified'] and previous['inputs_before_after_equal']
            and previous['development_only'] and not previous.get('callback_audit')
            and read(previous['guard_plan'])['previous_plan'] == parent['guard_plan']
            and all(previous[k] == result[k] for k in ('parent', 'parent_PE', 'runtime', 'main_owner',
                                                        'server_argument', 'heap_budget', 'translation', 'linker'))
            and result['objects'][-1] == previous['objects'][-1],
            'Different callback image or physical predecessor')
    return [result['callback_audit'], result['previous_build'], previous['guard_plan'], audit['namespace'],
            audit['metadata'], audit['members'], audit['storage'], audit['extension']]


def verify(candidate, folder):
    """Independently replay the candidate's closure and stack budget before admitting a run."""
    result = read(candidate)
    require(result['verified'] and result['tool'] == 'BoomAOT' and result['linked']
            and result['inputs_before_after_equal'] and result['development_only'] and result['main_owner']
            and not result['full_game_ready'] and not result['actual_graph_installed'],
            'Expected a linked development candidate with its VM home')
    parent = read(result['parent'])
    earlier = read(result['parent_PE'])
    origin, heap_inputs = result, []
    if 'heap_transition' in result:
        origin, heap_inputs = B._load('boom-aot-heap').validate(result)
    generations = result.keys() & {'demand_audit', 'ordinary_audit', 'record_audit'}
    if generations:
        require('heap_transition' not in result and 'callback_audit' not in result and len(generations) == 1,
                'Ambiguous development image generation')
        # The demand audit validates the full heap transition against the original runtime below.
        expected_runtime = read(result['previous_build'])['runtime']
        if 'demand_audit' in generations:
            audit = read(result['demand_audit'])
            profiles = audit.keys() & {'heap_retry', 'heap_continuation'}
            require(len(profiles) <= 1, 'Ambiguous heap provenance')
            if profiles:
                # guard_inputs validates the assembly pairs and exact predecessor.
                expected_runtime = read(audit[profiles.pop()])['runtime']
    else:
        require(result['heap_budget'] == parent['heap_budget'], 'Unexpected initial heap size')
        expected_runtime = parent['runtime']
    require(earlier['verified'] and earlier['actual_build'] == result['parent']
            and earlier['complete_named_relocation_closure'] and earlier['EXE'] == parent['EXE']
            and result['server_argument'] == parent['server_argument'] == 'nogui'
            and parent['Original_Game_Main_call_preserved'] and origin['runtime'] == expected_runtime
            and result['runtime_copy']['digest'] == result['runtime']['digest'], 'Wrong original entry parent')
    home = read(result['main_owner'])
    guards = read(result['guard_plan'])
    objects = result['objects']
    closure = read(result['closure'])
    extra = guard_inputs(origin, parent, guards, closure) + heap_inputs
    require(guards['verified'] and guards['objects'] == objects and closure['verified']
            and guards['sites'] == result['guard_sites']
            and len(objects) == len({r['path'].casefold() for r in objects}) == closure['objects']
            and objects.count(home['object']) == objects.count(home['properties']) == 1,
            'Incomplete launch object list')
    projection = read(parent['entry_projection'])
    contract_ref = B.local(projection['contract'], B.PAIR.ROOT)
    contract = read(contract_ref)
    inputs = [candidate, result['parent'], result['parent_PE'], result['runtime_copy'], result['runtime'],
              result['main_owner'], result['guard_plan'], result['closure'], result['EXE'],
              result['current_link_map'], parent['entry_projection'], contract_ref,
              home['runtime_modules'], home['model'], home['source_record'], *home['class_path'],
              artifact(Path(__file__)), *extra]
    for ref in inputs:
        checked(ref)
    records = []
    totals = Counter()
    with checked(result['EXE']).open('rb') as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
        image = Image(data)
        symbols = public_symbols(result['current_link_map'], result['map_projection'], image.base)
        require(image.entry == symbols['boom_process_entry'] and image.stack == 8 << 20,
                'Different native process entry or stack')
        imports = check_imports(image, symbols, closure['imports'], B.DLL.pe_exports(checked(result['runtime_copy'])))
        resource, size = image.directories[2]
        LINK.LINK.verify_native_manifest(image.at(resource, size), resource)
        server = ARGV.verify_linked(image, symbols, contract['model'])
        heap = HEAP.verify_linked(image, symbols, result['heap_budget'])
        classes = class_directory(image, symbols, earlier['class_failures']['count'])
        caller_frames = None
        if generations:
            caller_frames = B._load('boom-aot-caller-frames').verify_linked(result, image, symbols)
        module_key = read(home['model'])['exact_modules_key']
        path = (module_key + '\0').encode('utf-16-le', 'surrogatepass')
        require(module_key == home['runtime_modules']['path']
                and image.at(symbols['boom_main_jimage_modules_key'], len(path)) == path,
                'Linked modules path differs from staged resources')
        regs = Counter()
        for change in guards['changes']:
            regs.update(change['policy'].get('registers', {}))
        policy = dict(fast_depth=STACK.FAST_DEPTH, max_depth=STACK.MAX_DEPTH, min_remaining=STACK.MIN_REMAINING,
                      sites=guards['sites'], registers=dict(regs))
        code, = [s for s in image.sections if s['flags'] & 0x20000000]
        depth = DEPTH.verify(image.at(code['rva'], code['virtual_size']), code['rva'], image.frames,
                             symbols[LINK.STACK_HELPER], policy)
        print('entry verified', server['argument'], imports, 'import slots', depth['sites'], 'guards', flush=True)
        frame_owners = set()
        for i, ref in enumerate(objects):
            try:
                record = materialize(image, checked(ref).read_bytes(), symbols, frame_owners)
            except Exception as error:
                raise ValueError(f"PE materialization failed for input {i} {ref['path']}") from error
            records.append(record)
            totals.update(record)
        require(totals['frames'] == len(image.frames) and frame_owners == image.unwind.keys()
                and totals['external'] > 0,
                'Incomplete native frame coverage')
    for ref in inputs + objects:
        checked(ref)
    print('PE materialized', len(objects), dict(totals), flush=True)
    return write(folder / 'pe.json', dict(verified=True, actual_build=candidate, EXE=result['EXE'],
                 complete_named_relocation_closure=True, linked_object_count=len(objects),
                 objects_in_link_order=records, totals=dict(totals), imports=imports, server_argv=server, heap=heap,
                 classes=write(folder / 'classes.json', classes), caller_frames=caller_frames,
                 depth_guards=depth, main_owner=result['main_owner'], inputs=inputs, Native_executed=False,
                 actual_graph_installed=False, full_game_ready=False))
