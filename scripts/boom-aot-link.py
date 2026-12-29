"""Build an isolated BoomAOT Windows x64 candidate and verify linked Java frames."""
from bisect import bisect_right
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import mmap
from pathlib import Path
import shutil
import struct
import subprocess


spec = spec_from_file_location('boom_batch', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
require, read, write, artifact, checked = B.require, B.read, B.write, B.artifact, B.checked
LINK = B._load('native-link-symbols')
ENTRY = B._load('native-entry-map')
VM = B._load('vm-entry-source')
PREFIX = B._load('native-coff-prefix')


def owners_for(plan, patch):
    owners = {}
    for unit in plan['protected_units']:
        if 'raw_object' not in unit:
            continue
        require(owners.keys().isdisjoint(unit['exports']), 'Overlapping Java owners')
        owners.update(dict.fromkeys(unit['exports'], unit['object']))
    ids = patch['additions']['selected_methods']
    require(ids and owners.keys() == {f'boom_m{uid}{suffix}' for uid in ids for suffix in ('', '_body')},
            'Selection missing a physical guarded entry or body')
    return owners


def map_addresses(lines, public, required):
    """The static MAP block is allowed to reuse names. Only inspect the public block."""
    wanted = {name.encode('ascii') for name in required}
    found = {}
    count = 0
    for line in lines:
        if count == public:
            break
        count += 1
        match = B.ADDRESS.match(line)
        if match and match[1] in wanted:
            name = match[1].decode('ascii')
            require(name not in found, 'Repeated public MAP name ' + name)
            found[name] = int(match[2], 16)
    require(count == public and found.keys() == set(required), 'Missing public method or adapter')
    return found


def relocated_code(raw, relocations, start, addresses, public):
    """Apply the exact AMD64 REL32 references admitted for our Java packs."""
    code = bytearray(raw)
    calls = []
    end = 0
    for site, kind, _, (name, value, section, _, storage) in relocations:
        require(kind == 4 and storage == 2 and end <= site <= len(code) - 4
                and name in addresses, 'Unexpected guarded method relocation')
        if section:
            require(section == '.text$mn' and name in public and addresses[name] == start + value,
                    'Local Java relocation changed')
        else:
            require(value == 0, 'Nonzero external displacement')
        addend, = struct.unpack_from('<i', raw, site)
        displacement = addresses[name] + addend - (start + site + 4)
        require(-(1 << 31) <= displacement < (1 << 31), 'REL32 outside x64 range')
        struct.pack_into('<i', code, site, displacement)
        if name.startswith('boom_batch_call_') or name == LINK.STACK_HELPER:
            require(site > 0 and raw[site - 1] == 0xe8 and addend == 0, 'Expected an exact direct call')
            calls.append((start + site - 1, name))
        end = site + 4
    return code, calls


def materialized_code(plan, runtime, addresses, mapped):
    """Compare guarded bytes after relocation and bind each adapter call to its actual caller."""
    records = []
    expected = {(int(uid), item['call']['label']) for uid, items in runtime['dispatch'].items() for item in items}
    seen = set()
    guards = set()
    for unit in plan['protected_units']:
        if 'raw_object' not in unit:
            continue
        coff = PREFIX.read_coff(checked(unit['object']))
        code = coff['sections']['.text$mn']
        public = {name: value for (name, value, section, _, storage), _ in coff['symbols']
                  if storage == 2 and section == '.text$mn'}
        require(public.keys() == set(unit['exports']) and min(public.values()) == 0, 'Incomplete Java code range')
        bases = {addresses[name] - value for name, value in public.items()}
        require(len(bases) == 1, 'Split Java method pack')
        start, = bases
        data, calls = relocated_code(code['raw'], code['relocations'], start, addresses, public)
        require(data == mapped(start, len(data), True), 'Guarded Java machine code differs from linked image')
        bodies = sorted((addresses[name], int(name[6:-5])) for name in public if name.endswith('_body'))
        sites = []
        for pc, name in calls:
            i = bisect_right(bodies, (pc, 1 << 32)) - 1
            require(i >= 0, 'Call outside Java body')
            uid = bodies[i][1]
            if name == LINK.STACK_HELPER:
                require(uid not in guards, 'Duplicate stack guard')
                guards.add(uid)
            else:
                seen.add((uid, name))
                sites.append(dict(uid=uid, pc=pc, target=name))
        records.append(dict(role=unit['role'], bytes=len(data), relocations=len(code['relocations']),
                            sha256=sha256(data).hexdigest(), dispatch_sites=sites))
    require(seen == expected and len(guards) == runtime['counts']['new_stack_guards'],
            'Actual guarded calls differ from runtime adapter plan')
    return records


def materialized_tables(runtime, methods, addresses, mapped):
    """Verify promoted Row32 pointers and original STE Row64 identities in mapped data."""
    promoted = set(runtime['directory']['promoted'])
    if promoted:
        model = read(runtime['directory']['model'])
        pool = addresses['boom_mhn_call_target_pool']
        begin = addresses['boom_mhn_call_target_rows']
        header = mapped(pool, 128)
        require(struct.unpack_from('<4I', header) == (0x5443484d, 1, 128, len(model['rows']))
                and struct.unpack_from('<Q', header, 48)[0] == begin == pool + 128, 'Wrong directory header')
        remaining = set(promoted)
        for i, row in enumerate(model['rows']):
            uid, cid, flags, state, label, pending = row
            if uid in promoted:
                require(cid == methods[str(uid)]['class_id'] and state == 1 and label == f'boom_m{uid}'
                        and pending is None and mapped(begin + i * 32, 32) ==
                        struct.pack('<4I2Q', uid, cid, flags, state, addresses[label], 0),
                        'Incorrect linked method handle target')
                remaining.remove(uid)
        require(not remaining, 'Missing promoted method handle target')
    pool = addresses['boom_stack_trace_elements_pool']
    header = mapped(pool, 96)
    count = runtime['frames']['detail']['new_rows']
    require(struct.unpack_from('<4I', header) == (0x50455453, 1, count, 128), 'Wrong frame ROM header')
    begin, = struct.unpack_from('<Q', header, 56)
    rows = mapped(begin, count * 64)
    last, matched = -1, set()
    for i in range(count):
        uid, cid, flags, length, trace, name = struct.unpack_from('<4I2Q', rows, i * 64)
        require(uid > last, 'Unordered frame ROM')
        last = uid
        method = methods.get(str(uid))
        if method is not None:
            size, = struct.unpack_from('<I', rows, i * 64 + 48)
            require(cid == method['class_id'] and 0 < length <= 65535 and not flags & (32 | 128)
                    and trace == addresses[f'boom_trace_method{uid}'] and size > 0
                    and mapped(name, size * 2) == method['name'].encode('utf-16-le', errors='surrogatepass'),
                    'Linked original frame identity differs')
            matched.add(uid)
    require(len(matched) == len(methods), 'Missing linked original frame')
    return dict(method_targets=len(promoted), stack_trace_rows=len(matched))


def check_frames(data, addresses, ids, retained=()):
    """Check the entry point, executable bodies and x64 RUNTIME_FUNCTION ranges in the PE."""
    h, = struct.unpack_from('<I', data, 60)
    machine, count = struct.unpack_from('<HH', data, h + 4)
    size, = struct.unpack_from('<H', data, h + 20)
    opt = h + 24
    require(data[:2] == b'MZ' and data[h:h+4] == b'PE\0\0' and machine == 0x8664 and 1 <= count <= 96
            and size >= 144 and struct.unpack_from('<H', data, opt)[0] == 0x20b
            and struct.unpack_from('<I', data, opt + 108)[0] >= 4, 'Invalid AMD64 image')
    base, = struct.unpack_from('<Q', data, opt + 24)
    start, = struct.unpack_from('<I', data, opt + 16)
    require(base + start == addresses['boom_process_entry'], 'Wrong native entry')
    sections = [struct.unpack_from('<IIII12xI', data, opt + size + 40 * i + 8) for i in range(count)]

    def offset(rva, length, executable=False):
        for virtual, begin, raw_size, raw, flags in sections:
            if begin <= rva and rva + length <= begin + min(virtual, raw_size):
                at = raw + rva - begin
                require(at + length <= len(data) and (not executable or flags & 0x20000000),
                        'Invalid section permissions or bounds')
                return at
        raise ValueError('Unmapped image range')

    offset(start, 1, True)
    offset(addresses[LINK.STACK_HELPER] - base, 1, True)
    bodies = {}
    for uid in ids:
        entry = addresses[f'boom_m{uid}'] - base
        body = addresses[f'boom_m{uid}_body'] - base
        require(entry != body and body not in bodies, 'Duplicate Java body RVA')
        offset(entry, 1, True)
        bodies[body] = int(uid)
    for uid in retained:
        body = addresses[f'boom_m{uid}_body'] - base
        require(body not in bodies, 'Retained body was replaced by an alias')
        bodies[body] = int(uid)
    rva, length = struct.unpack_from('<II', data, opt + 136)
    require(rva and length and length % 12 == 0, 'Missing x64 exception directory')
    index = offset(rva, length)
    last, checked_frames = 0, {}
    for cursor in range(index, index + length, 12):
        first, end, unwind = struct.unpack_from('<III', data, cursor)
        require(first >= last and first < end, 'Unsorted or overlapping x64 unwind ranges')
        last = end
        if first in bodies:
            at = offset(first, end - first, True)
            info = offset(unwind, 4)
            require(unwind % 4 == 0 and data[info] == 1, 'Unsupported x64 Java unwind info')
            offset(unwind, 4 + 4 * ((data[info + 2] + 1) // 2))
            checked_frames[str(bodies[first])] = dict(body=first, end=end, unwind=unwind,
                                                      sha256=sha256(data[at:at + end - first]).hexdigest())
    require(len(checked_frames) == len(bodies) > 0, 'Missing executable Java unwind frame')
    def mapped(va, size, executable=False):
        at = offset(va - base, size, executable)
        return data[at:at + size]

    return checked_frames, mapped


def verify_image(exe, index, projection, runtime, retained):
    plan, patch = read(runtime['guard_plan']), read(runtime['selection'])
    owners = owners_for(plan, patch)
    methods = patch['additions']['selected_methods']
    wanted = owners.keys() | {'boom_process_entry', LINK.STACK_HELPER, 'boom_stack_trace_elements_pool'}
    if runtime['directory']['promoted']:
        wanted.update(('boom_mhn_call_target_pool', 'boom_mhn_call_target_rows'))
    wanted.update(f'boom_m{uid}_body' for uid in retained)
    wanted.update(f'boom_trace_method{uid}' for uid in methods)
    wanted.update(s for u in plan['protected_units'] if 'raw_object' in u for s in u['imports'])
    wanted.update(s for calls in runtime['dispatch'].values() for call in calls for s in call['symbols'])
    with index.open('rb') as stream:
        addresses = map_addresses(stream, projection['counts']['public'], wanted)
    with exe.open('rb') as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
        frames, mapped = check_frames(data, addresses, methods, retained)
        packs = materialized_code(plan, runtime, addresses, mapped)
        tables = materialized_tables(runtime, methods, addresses, mapped)
    require(len(frames) == runtime['counts']['methods'] + len(retained), 'Unaccounted Java bodies')
    return dict(addresses=addresses, frames=frames, packs=packs, tables=tables,
                counts=dict(retained=len(retained), linked=len(frames), new=len(methods),
                            code_bytes=sum(p['bytes'] for p in packs),
                            dispatch_calls=sum(len(p['dispatch_sites']) for p in packs),
                            relocations=sum(p['relocations'] for p in packs)))


def emit_image(exe, response, tool, env):
    out = exe.parent
    index = exe.with_suffix('.map')
    with LINK.buffered_addresses(index, max_bytes=512 << 20) as (scratch, projection):
        head, sep, tail = response.rpartition('/MAP:')
        require(sep and tail == f'"{index}"\n' and not exe.exists(), 'Unexpected LINK response')
        rsp = out / 'link.rsp'
        with rsp.open('xb') as stream:
            stream.write((head + f'/MAP:"{scratch}"\n').encode('utf8'))
        recipe = artifact(rsp)
        with (out / 'link.log').open('xb') as log:
            result = subprocess.run([str(checked(tool)), '@' + str(checked(recipe))], cwd=B.PAIR.ROOT.parent,
                                    stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, env=env,
                                    creationflags=subprocess.CREATE_NO_WINDOW, timeout=1800)
        require(result.returncode == 0, 'LINK failed, see ' + str(out / 'link.log'))
    require(projection['verified'], 'Incomplete public symbol index')
    manifest = ENTRY.verify_resource_tail(exe, index)
    return index, projection, recipe, manifest


def link(receipt, args, retained):
    runtime = read(receipt)
    parent, plan, patch = (read(runtime[k]) for k in ('parent', 'guard_plan', 'selection'))
    require(runtime['verified'] and not any(runtime[k] for k in B.FLAGS)
            and parent['full_candidate_link'] and parent['Original_Game_Main_call_preserved'],
            'Unverified runtime or changed original game entry')
    owners = owners_for(plan, patch)
    tool = artifact(args.linker)
    require(checked(tool).name.lower() == 'link.exe'
            and checked(tool).parent == checked(runtime['assembler']).parent, 'Mismatched x64 tools')
    out = args.output / 'image'
    out.mkdir()
    exe = out / 'boom-vm-entry.exe'
    lines = checked(parent['link_response']).read_text('utf8').splitlines()
    libraries = [artifact(Path(line[1:-1])) for line in lines if line.lower().endswith('.lib"')]
    kernel, = [lib for lib in libraries if Path(lib['path']).name.lower() == 'kernel32.lib']
    env = VM.native_link_environment(checked(kernel))
    env['TMP'] = env['TEMP'] = str(out)
    refs = [tool, receipt, runtime['guard_plan'], runtime['selection'], runtime['parent'], parent['runtime'],
            parent['link_response'], artifact(LINK.LINK.ENTRY_MANIFEST), *libraries, *plan['objects']]
    if runtime.get('home'):
        home = read(runtime['home'])
        require(home['verified'] and plan['objects'].count(home['object']) == 1
                and plan['objects'].count(home['properties']) == 1, 'Missing relocated VM inputs')
        resources = [runtime['home'], home['model'], home['source_record'], home['runtime_modules'], *home['class_path']]
        for ref in resources:
            checked(ref)
        refs.extend(resources)
    growth = sum(u['object']['digest']['size'] for u in plan['protected_units'] if not u['previous'])
    needed = ENTRY.required_space(parent, args.reserve_mib << 20) + 3 * growth
    require(shutil.disk_usage(out).free >= needed, 'Insufficient space for LINK and its private MAP')
    response, report = LINK.prepare(parent, plan, libraries, exe, checked=checked, required_owners=owners)
    require(report['verified'] and len(report['required_owners']) == len(owners), 'Incomplete COFF ownership')
    closure = write(out / 'coff.json', report)
    print('validated LINK inputs', report['objects'], report['definitions'], flush=True)
    index, projection, recipe, manifest = emit_image(exe, response, tool, env)
    checks = verify_image(exe, index, projection, runtime, retained)
    evidence = write(out / 'frames.json', checks)
    print('PE', checks['counts'], flush=True)
    for ref in [*refs, recipe, closure]:
        checked(ref)
    runtime_copy = out / 'boom-runtime.dll'
    shutil.copyfile(checked(parent['runtime']), runtime_copy)
    copy = artifact(runtime_copy)
    require(copy['digest'] == parent['runtime']['digest'], 'Different runtime DLL')
    return dict(verified=True, tool='BoomAOT', linked=True, executed=False, full_game_ready=False,
                objects=plan['objects'], main_owner=runtime.get('home'), guard_sites=plan['sites'],
                server_argument=parent['server_argument'], heap_budget=parent['heap_budget'], parent_PE=runtime['pe'],
                actual_graph_installed=False, development_only=True, translation=runtime['translation'],
                counts=runtime['counts'], runtime_adaptation=receipt, linker=tool, guard_plan=runtime['guard_plan'],
                runtime=parent['runtime'], runtime_copy=copy, parent=runtime['parent'], link_response=recipe,
                EXE=artifact(exe), current_link_map=artifact(index), map_projection=projection,
                link_log=artifact(out / 'link.log'), libraries=libraries, closure=closure, manifest=manifest,
                frames=evidence, image_checks=checks['counts'], inputs_before_after_equal=True)
