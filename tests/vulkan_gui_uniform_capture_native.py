"""Root-only CPU composition fixture: real ASM heap/FLS/readers and667 writer."""
import argparse
import ctypes as C
import importlib.util
import json
import os
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
P, U, Q = C.c_void_p, C.c_uint32, C.c_uint64


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    result = importlib.util.module_from_spec(spec)
    sys.modules[name] = result
    spec.loader.exec_module(result)
    return result


M = module('gui_capture_matrix_Source', 'scripts/vulkan_java_matrix_source.py')
COLOR = module('gui_capture_color_Source', 'scripts/vulkan_java_color_source.py')
PRESENCE = module('gui_capture_presence_Source', 'scripts/vulkan_java_uniform_presence_source.py')
THREAD = module('gui_capture_thread_Source', 'scripts/vulkan_java_render_thread_source.py')
WRITER = module('gui_capture_writer_Source', 'scripts/vulkan-ui-uniform-source.py')
READERS = dict(matrix=M, color=COLOR, presence=PRESENCE, thread=THREAD)
CAPTURE = 'boom_vulkan_gui_uniform_capture_v1'
COLOR_BINDING = 'boom_vulkan_gui_uniform_color_static_cell_address_v1'
WRITER_EXPORTS = ('boom_ui_uniform_input_size_v1', 'boom_ui_uniform_snapshot_size_v1',
                  'boom_ui_uniform_snapshot_write_v1', 'boom_ui_uniform_snapshot_acquire_v1')


class Block:
    def __init__(self, size, *, empty=False):
        self.size = size
        self.storage = C.create_string_buffer(size + 96)
        self.start = C.addressof(self.storage)
        self.p = (self.start + 47) & -16
        C.memset(self.start, 0xA5, C.sizeof(self.storage))
        if empty:
            U.from_address(self.p).value = 0

    def all(self):
        return bytes(self.storage)

    def bytes(self):
        return C.string_at(self.p, self.size)

    def put(self, raw):
        raw = bytes(raw)
        M.need(len(raw) <= self.size, 'Bounded fixture native memory write')
        C.memmove(self.p, raw, len(raw))

    def guards(self, before):
        at = self.p - self.start
        after = self.all()
        M.need(before[:at] == after[:at] and before[at + self.size:] == after[at + self.size:],
               'Every native output guard byte is unchanged')


class Context:
    def __init__(self, kind=0, pending=0):
        self.block = Block(32)
        self.p = self.block.p
        self.words = (Q * 4).from_address(self.p)
        self.words[:] = ((0x11223344 << 32) | kind, (2 << 32) | 555522,
                         pending, 0x1234567801020304)

    def value(self):
        return tuple(self.words)


def request(gfn=0, matrix2=0, matrix3=0):
    block = Block(48)
    block.put(struct.pack('<4I4Q', 0x31434756, 1, 48, 1, gfn, matrix2, matrix3, 0))
    return block


def closed_machine(machine_file):
    machine_ref = M.artifact(machine_file)
    machine = json.loads(M.checked(machine_ref).read_bytes())
    M.need(machine['schema'] == 'vulkan_gui_uniform_capture_machine_v1' and machine['verified'] and
           machine['complete_actual_canonical_COFF'] and machine['all_six_actual_objects_materialized'] and
           machine['inputs_before_after_equal'], 'Completed immutable capture machine receipt')
    expected_exports = {CAPTURE, COLOR_BINDING, *WRITER_EXPORTS}
    for source in READERS.values():
        expected_exports.update(source.EXPORTS)
    expected_imports = {name for source in READERS.values() for name in source.IMPORTS}
    M.need(set(machine['exports']) == expected_exports and len(machine['exports']) == len(expected_exports),
           'Exact four reader/writer public exports plus two capture exports')
    M.need(set(machine['imports']) == expected_imports and len(machine['imports']) == len(expected_imports),
           'Only the seven real ASM runtime validation imports')
    roles = {'capture', 'matrix', 'color', 'presence', 'thread', 'writer'}
    M.need(len(machine['units']) == 6 and {r['role'] for r in machine['units']} == roles and
           len({r['object']['path'].casefold() for r in machine['units']}) == 6,
           'Six distinct actual ASM component objects, no facade or fixture object')
    source_ref = machine['source_verification']
    source = json.loads(M.checked(source_ref).read_bytes())
    M.need(source['schema'] == 'vulkan_gui_uniform_capture_Source_v1' and source['verified'] and
           source['Source_only'] and source['inputs_before_after_equal'], 'Source-bound composition receipt')
    components = source['components']
    M.need(set(components) == {'matrix', 'color', 'presence', 'thread', 'writer'},
           'Exact original Source contracts for four readers and667 writer')
    contracts = {}
    inputs = [machine_ref, M.artifact(__file__), machine['DLL'], machine['runtime_DLL'],
              source_ref, source['contract'], source['assembly'], source['canonical_assembly'],
              machine['physical_checkpoint'], machine['object_pair'], *machine['inputs'], *source['inputs']]
    for unit in machine['units']:
        inputs.extend([unit['object'], unit['assembly']])
        if 'machine' in unit:
            inputs.append(unit['machine'])
    for name, component in components.items():
        proof = json.loads(M.checked(component).read_bytes())
        M.need(proof['verified'] and proof['inputs_before_after_equal'], 'Frozen ' + name + ' Source receipt')
        inputs.extend([component, proof['contract'], *proof['inputs']])
        contracts[name] = json.loads(M.checked(proof['contract']).read_bytes())
    for source in (*READERS.values(), WRITER):
        inputs.append(M.artifact(source.__file__))
    physical = json.loads(M.checked(machine['physical_checkpoint']).read_bytes())
    pair = json.loads(M.checked(machine['object_pair']).read_bytes())
    capture_unit = next(row for row in machine['units'] if row['role'] == 'capture')
    M.need(pair['verified'] and pair['whole_nondebug_COFF_equal'] and pair['actual_object'] == capture_unit['object'],
           'Whole actual/canonical capture COFF pair is the linked capture object')
    inputs.extend([pair['actual_object'], pair['canonical_object']])
    M.need(physical['verified'] and physical['DLL'] == machine['DLL'], 'Same actual composed DLL physical checkpoint')
    M.need(physical['all_six_actual_objects_materialized'] and len(physical['units']) == 6 and
           {row['role'] for row in physical['units']} == roles and
           {row['role']: row['object'] for row in physical['units']} ==
           {row['role']: row['object'] for row in machine['units']} and
           all(row['materialization']['verified'] and
               row['materialization']['all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized']
               for row in physical['units']) and set(physical['exports']) == expected_exports and
           set(physical['imports']) == expected_imports and len(physical['frames']) == 6,
           'All six actual objects are materialized in this DLL')
    unique = {}
    for item in inputs:
        key = item['path'].casefold()
        M.need(key not in unique or unique[key] == item, 'One immutable digest per input path')
        unique[key] = item
        M.checked(item)
    return machine_ref, machine, contracts, list(unique.values())


def closed_composition(value, capture_ref, capture_machine):
    ref = value if isinstance(value, dict) else M.artifact(value)
    machine = json.loads(M.checked(ref).read_bytes())
    M.need(machine['schema'] == 'vulkan_gui_uniform_capture_gpu_machine_v1' and machine['verified'] and
           machine['capture_machine'] == capture_ref and machine['runtime_DLL'] == capture_machine['runtime_DLL'],
           'Optional composition is bound to the exact six-object capture machine and runtime')
    original_units = {row['role']: row for row in capture_machine['units']}
    units = {row['role']: row for row in machine['units']}
    roles = set(original_units) | {'gui', 'lower', 'window', 'upload'}
    M.need(len(machine['units']) == len(units) == 10 and set(units) == roles and
           len({row['object']['path'].casefold() for row in units.values()}) == 10 and
           all(units[role]['object'] == original['object'] for role, original in original_units.items()),
           'Ten distinct objects retain the six actual capture objects exactly')
    for role, original in original_units.items():
        if 'assembly' in units[role]:
            M.need(units[role]['assembly'] == original['assembly'], 'Original capture-unit assembly provenance')
    gui = json.loads(M.checked(machine['gui_machine']).read_bytes())
    M.need(gui['verified'], 'The four added GUI components retain a verified parent machine')
    M.need(len(machine['exports']) == len(set(machine['exports'])) == 49 and
           set(capture_machine['exports']).issubset(machine['exports']) and
           len(machine['imports']) == len(set(machine['imports'])) == 29 and
           set(capture_machine['imports']).issubset(machine['imports']),
           'Exact combined export/import cardinalities retain every capture symbol')
    physical = json.loads(M.checked(machine['physical_checkpoint']).read_bytes())
    M.need(physical['verified'] and physical['DLL'] == machine['DLL'] and
           physical['all_ten_actual_objects_materialized'] and len(physical['units']) == 10 and
           {row['role']: row['object'] for row in physical['units']} ==
           {role: row['object'] for role, row in units.items()} and
           all(row['materialization']['verified'] and
               row['materialization']['all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized']
               for row in physical['units']) and set(physical['exports']) == set(machine['exports']) and
           set(physical['imports']) == set(machine['imports']) and len(physical['frames']) == 87 and
           len(physical['imported_DLLs']) == 3,
           'The same ten-object DLL has complete actual bytes/relocations/BSS/unwind and imports')
    inputs = [ref, machine['capture_machine'], machine['gui_machine'], machine['DLL'], machine['runtime_DLL'],
              machine['physical_checkpoint'], *machine['inputs']]
    for unit in machine['units']:
        inputs.append(unit['object'])
        if 'assembly' in unit:
            inputs.append(unit['assembly'])
    for item in inputs:
        M.checked(item)
    return ref, machine, inputs


def run(machine_file, receipt, scene_consumer=None, composition_machine=None):
    machine_ref, machine, contracts, inputs = closed_machine(machine_file)
    composition_ref = None
    loaded_DLL = machine['DLL']
    if composition_machine is not None:
        composition_ref, composition, more_inputs = closed_composition(composition_machine, machine_ref, machine)
        inputs += more_inputs
        unique = {}
        for item in inputs:
            key = item['path'].casefold()
            M.need(key not in unique or unique[key] == item, 'Combined before/after closure has one digest per input')
            unique[key] = item
        inputs = list(unique.values())
        loaded_DLL = composition['DLL']
    M.need(os.name == 'nt', 'The delivered Win64 ASM component requires Windows')
    M.need(not receipt.resolve().exists() and receipt.resolve().is_relative_to(ROOT / '.boom'),
           'Fresh project-ignored Native receipt')
    search = os.add_dll_directory(str(Path(machine['runtime_DLL']['path']).parent))
    runtime = C.WinDLL(str(M.checked(machine['runtime_DLL'])))
    library = C.WinDLL(str(M.checked(loaded_DLL)))

    def api(owner, name, args, result=U):
        fn = getattr(owner, name)
        fn.argtypes = args
        fn.restype = result
        return fn

    create = api(runtime, 'boom_heap_create', [Q], P)
    destroy = api(runtime, 'boom_heap_destroy', [P])
    new = api(runtime, 'boom_object_new', [P, P, P], P)
    array_new = api(runtime, 'boom_array_new', [P, U, U, P], P)
    array_store = api(runtime, 'boom_array_store', [P, U, Q, U, P])
    contains = api(runtime, 'boom_heap_contains', [P, P])
    allocate = api(runtime, 'boom_heap_alloc', [P, Q, U, Q], P)
    collect = api(runtime, 'boom_heap_collect', [P, P, U], Q)
    registry_create = api(runtime, 'boom_threads_create', [P, U], P)
    registry_destroy = api(runtime, 'boom_threads_destroy', [P])
    attach = api(runtime, 'boom_threads_attach', [P, P, Q], P)
    detach = api(runtime, 'boom_threads_detach', [P])
    current = api(runtime, 'boom_threads_current', [P], P)
    next_id = api(runtime, 'boom_threads_next_id', [P], Q)
    roots_begin = api(runtime, 'boom_threads_roots', [P, P, U, P])
    roots_end = api(runtime, 'boom_threads_roots_end', [P])
    capture = api(library, CAPTURE, [P, P, P, Q])
    acquire = api(library, 'boom_ui_uniform_snapshot_acquire_v1', [P, Q, U], P)
    heap_cells = {name: Q.in_dll(library, source.PREFIX + 'heap_cell_v1') for name, source in READERS.items()}
    registry_cell = Q.in_dll(library, THREAD.PREFIX + 'registry_cell_v1')
    render_address = Q.in_dll(library, THREAD.PREFIX + 'static_cell_address_v1')
    color_address = Q.in_dll(library, COLOR_BINDING)
    M.need(all(not cell.value for cell in (*heap_cells.values(), registry_cell, render_address, color_address)),
           'All actual component bindings start zero; no fabricated production client root')
    pools = {name: C.addressof((C.c_ubyte * 128).in_dll(library, source.PREFIX + 'pool_v1'))
             for name, source in READERS.items()}
    matrix_functions = (Q * 16).from_address(Q.from_address(pools['matrix'] + 48).value)
    matrix_fmaps = [C.WINFUNCTYPE(P, P, P)(address) for address in matrix_functions]
    presence_functions = (Q * 3).from_address(Q.from_address(pools['presence'] + 48).value)
    presence_fmaps = [C.WINFUNCTYPE(P, P, P)(address) for address in presence_functions]
    layouts = {}
    for name, cids in dict(matrix=(57383, 57384), presence=(36567, 35094), thread=(4708, 4591)).items():
        for cid in cids:
            layouts[cid] = C.addressof((C.c_ubyte * 24).in_dll(library, READERS[name].label('layout', cid)))
    render_cell, color_cell = Q(0), Q(0)
    heap = foreign = registry = 0
    attached = leased = False
    tracked = {}
    calls = rejects = 0
    groups, successes = [], []
    gc = cleanup = None
    scene_captures = []
    consumer_active = False

    def object_new(cid, owner=None):
        owner = heap if owner is None else owner
        ctx = Context()
        prior = ctx.value()
        oop = int(new(owner, layouts[cid], ctx.p) or 0)
        name = 'matrix' if cid in (57383, 57384) else 'presence' if cid in (36567, 35094) else 'thread'
        size = contracts[name]['layouts'][str(cid)]['payload_bytes']
        M.need(oop and ctx.value() == prior and contains(owner, oop), 'Actual Source-layout ASM object_new')
        tracked[oop] = (owner, size)
        return oop

    def make_array(length=4, kind=6, owner=None):
        owner = heap if owner is None else owner
        ctx = Context()
        prior = ctx.value()
        oop = int(array_new(owner, length, kind, ctx.p) or 0)
        M.need(oop and ctx.value() == prior and contains(owner, oop), 'Actual ASM managed array_new')
        if length == 4 and kind == 6:
            tracked[oop] = (owner, 16)
        return oop

    def field(fmap, oop):
        ctx = Context()
        prior = ctx.value()
        at = int(fmap(oop, ctx.p) or 0)
        M.need(at and ctx.value() == prior, 'Original receiver-specific ASM FMAPPROC supplies the fixture address')
        return at

    def matrix_bits(oop, values):
        for fmap, bits in zip(matrix_fmaps, values):
            U.from_address(field(fmap, oop)).value = bits

    def uniform_refs(gfn, values):
        for fmap, oop in zip(presence_fmaps, values):
            Q.from_address(field(fmap, gfn)).value = oop

    def array_bits(oop, values):
        for index, bits in enumerate(values):
            ctx = Context()
            prior = ctx.value()
            M.need(array_store(oop, index, bits, 6, ctx.p) == 0 and ctx.value() == prior,
                   'Only actual ASM array_store initializes Java float[] lanes')

    def invoke(req, output, *, ctx=None, req_pointer=None, out_pointer=None, size=176,
               expected=0, kind=0, payload=None):
        nonlocal calls, rejects
        ctx = Context() if ctx is None else ctx
        prior = ctx.value()
        expected_context = list(prior)
        expected_context[0] = (expected_context[0] & 0xFFFFFFFF00000000) | kind
        before_output, before_request = output.all(), req.all()
        java = {oop: C.string_at(oop, size) for oop, (_, size) in tracked.items()}
        bindings = tuple(cell.value for cell in (*heap_cells.values(), registry_cell, render_address, color_address,
                                               render_cell, color_cell))
        calls += 1
        result = int(capture(ctx.p, req.p if req_pointer is None else req_pointer,
                             output.p if out_pointer is None else out_pointer, size))
        M.need(result == expected, 'Actual capture status ' + str((result, expected)))
        M.need(ctx.value() == tuple(expected_context), 'Every retained Context32 byte except a new low kind is unchanged')
        M.need(req.all() == before_request, 'Capture never mutates its Request48 or native guards')
        M.need(bindings == tuple(cell.value for cell in (*heap_cells.values(), registry_cell, render_address, color_address,
                                                       render_cell, color_cell)), 'Capture never mutates caller bindings/static cells')
        M.need(all(C.string_at(oop, len(old)) == old for oop, old in java.items()), 'Capture never mutates any Java payload')
        if expected:
            rejects += 1
            M.need(output.all() == before_output, 'Every rejected capture leaves the complete output and guards unchanged')
        else:
            envelope = struct.pack('<4I2Q', 2, 1, 1, 144, contracts['writer']['layout_tag'], 0)
            M.need(payload is not None and output.bytes() == envelope + payload,
                   'Complete176B Ready envelope and all36 logical raw lanes match original values')
            M.need(int(acquire(output.p, 176, 1) or 0) == output.p + 32, 'Actual667 acquire sees the completed payload')
            output.guards(before_output)
            successes.append(dict(snapshot_hex=output.bytes().hex(), program=1, complete_bytes=176))
        return output

    model = [0x3F000003 + i * 0x101 for i in range(16)]
    model[1:5] = [0x80000000, 1, 0x007FFFFF, 0x7F7FFFFF]
    projection = [0xBF400007 + i * 0x201 for i in range(16)]
    projection[8:11] = [0, 0x00800000, 0xFF7FFFFF]
    colors = [0x3F400001, 0x80000000, 1, 0x7F7FFFFF]
    payload = lambda: struct.pack('<36I', *model, *projection, *colors)
    try:
        invoke(request(), Block(176, empty=True), expected=1, kind=20)
        heap, foreign = int(create(65536) or 0), int(create(65536) or 0)
        M.need(heap and foreign, 'Two real isolated ASM heaps')
        for cell in heap_cells.values():
            cell.value = heap
        main, other, wrong = object_new(4708), object_new(4708), object_new(4591)
        gfn = object_new(36567)
        uniforms = [object_new(35094) for _ in range(3)]
        matrix2, matrix3 = object_new(57383), object_new(57384)
        color = make_array()
        foreign_gfn, foreign_matrix = object_new(36567, foreign), object_new(57383, foreign)
        foreign_color, foreign_thread = make_array(owner=foreign), object_new(4708, foreign)
        short_color, wrong_array = make_array(3), make_array(kind=10)
        matrix_bits(matrix2, model)
        matrix_bits(matrix3, projection)
        uniform_refs(gfn, uniforms)
        array_bits(color, colors)
        registry = int(registry_create(heap, 8) or 0)
        M.need(registry, 'Actual thread registry is bound to the same heap')
        registry_cell.value = registry
        render_address.value, color_address.value = C.addressof(render_cell), C.addressof(color_cell)
        render_cell.value, color_cell.value = main, color
        req = request(gfn, matrix2, matrix3)
        invoke(req, Block(176, empty=True), expected=1, kind=20)
        M.need(bool(attach(registry, main, 1)) and int(current(registry) or 0) == main,
               'Actual FLS attachment returns the managed platform Thread identity')
        attached = True
        ready = invoke(req, Block(176, empty=True), payload=payload())
        groups.append('same-DLL-real-ASM-heap-FLS-gfn-faz-Matrix4fStack-float4-complete-Ready176')

        if scene_consumer is not None:
            M.need(callable(scene_consumer), 'Optional external scene consumer is callable')

            def capture_scene(ModelView, Proj, ColorModulator):
                M.need(consumer_active, 'Scene capture is borrowed only while fixture bindings and FLS are live')
                M.need(len(ModelView) == 16 and len(Proj) == 16 and len(ColorModulator) == 4,
                       'A scene supplies every original matrix/color lane')
                raw = struct.pack('<36f', *ModelView, *Proj, *ColorModulator)
                bits = struct.unpack('<36I', raw)
                matrix_bits(matrix2, bits[:16])
                matrix_bits(matrix3, bits[16:32])
                array_bits(color, bits[32:])
                packet = invoke(req, Block(176, empty=True), payload=raw)
                # Decode the actual published payload, retaining binary32 values.
                observed = packet.bytes()[32:]
                facts = dict(ModelView=list(struct.unpack('<16f', observed[:64])),
                    Proj=list(struct.unpack('<16f', observed[64:128])),
                    ColorModulator=list(struct.unpack('<4f', observed[128:])),
                    payload_hex=observed.hex(), Ready176_hex=packet.bytes().hex(),
                    gfn_oop=gfn, ModelView_oop=matrix2, Proj_oop=matrix3, ColorModulator_oop=color,
                    actual_ASM_managed_input_capture=True, native_static_cells_controlled=True,
                    original_Java_getter_or_production_root_binding_executed=False)
                scene_captures.append((packet, packet.all(), facts))
                return packet, facts

            consumer_active = True
            try:
                scene_consumer(capture_scene, library)
                M.need(all(packet.all() == before for packet, before, _ in scene_captures),
                       'External scene consumption retains every actual Ready packet and its guards')
            finally:
                consumer_active = False
                matrix_bits(matrix2, model)
                matrix_bits(matrix3, projection)
                array_bits(color, colors)

        old_ready = ready.all()
        model[15] ^= 0x100
        colors[0] ^= 0x100
        matrix_bits(matrix2, model)
        array_bits(color, colors)
        invoke(req, ready, expected=264)
        M.need(ready.all() == old_ready, 'A later Java field update cannot rewrite the earlier Ready snapshot')
        invoke(req, Block(176, empty=True), payload=payload())
        writing = Block(176, empty=True)
        U.from_address(writing.p).value = 1
        invoke(req, writing, expected=264)
        groups.append('immutable-Ready-and-Writing-refusal-independent-draw-raw-bit-updates')

        for original_kind, pending in ((7, 0), (16, 0), (0, 1), (0, 1 << 63), (45057, 0x1234567800000000)):
            invoke(req, Block(176, empty=True), ctx=Context(original_kind, pending), req_pointer=0,
                   out_pointer=0, expected=1, kind=original_kind)
        output = Block(176, empty=True)
        before = output.all()
        calls += 1
        M.need(capture(None, req.p, output.p, 176) == 1 and output.all() == before, 'Null Context never writes')
        groups.append('first-kind16-and-complete64bit-pending-before-invalid-spans-null-Context')

        for offset, fmt, value in ((0, 'I', 0), (4, 'I', 2), (8, 'I', 47),
                                    (12, 'I', 0), (12, 'I', 2), (40, 'Q', 1)):
            bad = request(gfn, matrix2, matrix3)
            raw = bytearray(bad.bytes())
            struct.pack_into('<' + fmt, raw, offset, value)
            bad.put(raw)
            invoke(bad, Block(176, empty=True), expected=2)
        for pointer in (0, 0x800000000000, (1 << 64) - 32):
            invoke(req, Block(176, empty=True), req_pointer=pointer, expected=2)
        invoke(req, Block(176, empty=True), req_pointer=req.p + 1, expected=2)
        for size in (0, 175, 177, 224, (1 << 64) - 1):
            invoke(req, Block(176, empty=True), size=size, expected=2)
        output = Block(176, empty=True)
        for pointer in (0, output.p + 1, 0x800000000000, (1 << 64) - 128,
                        req.p, req.p - 16, gfn, matrix2, color, heap + 128,
                        *pools.values(), C.addressof(color_address)):
            invoke(req, output, out_pointer=pointer, expected=2)
        for delta in (-16, 0, 16):
            ctx = Context()
            invoke(req, output, ctx=ctx, out_pointer=ctx.p + delta, expected=2)
        groups.append('Request-header-exact-spans-alignment-full-partial-Context-request-heap-metadata-alias-refusal')

        for value in (0, other):
            render_cell.value = value
            invoke(req, Block(176, empty=True), expected=3)
        for value in (wrong, foreign_thread):
            render_cell.value = value
            invoke(req, Block(176, empty=True), expected=1, kind=7)
        render_cell.value = main
        for cell in (registry_cell, render_address, color_address):
            saved = cell.value
            cell.value = 0
            invoke(req, Block(176, empty=True), expected=1, kind=20)
            cell.value = saved
        for cell in heap_cells.values():
            cell.value = 0
            invoke(req, Block(176, empty=True), expected=1, kind=20)
            cell.value = foreign
            invoke(req, Block(176, empty=True), expected=1, kind=7)
            cell.value = heap
        groups.append('actual-Java-thread-identity-mismatch-and-every-missing-or-different-heap-binding')

        for mask in range(7):
            uniform_refs(gfn, [uniforms[i] if mask & (1 << i) else 0 for i in range(3)])
            invoke(req, Block(176, empty=True), expected=4)
        uniform_refs(gfn, [uniforms[0]] * 3)
        invoke(req, Block(176, empty=True), payload=payload())
        uniform_refs(gfn, uniforms)
        for slot in range(3):
            values = list(uniforms)
            values[slot] = foreign_gfn
            uniform_refs(gfn, values)
            invoke(req, Block(176, empty=True), expected=1, kind=7)
        uniform_refs(gfn, uniforms)
        groups.append('all-seven-missing-uniform-masks-and-real-faz-type-ownership-required')

        host = Block(256)
        for value, kind in ((0, 4), (host.p, 7), (uniforms[0], 7), (foreign_gfn, 7)):
            invoke(request(value, matrix2, matrix3), Block(176, empty=True), expected=1, kind=kind)
        for slot in (0, 1):
            for value, kind in ((0, 4), (host.p, 7), (uniforms[0], 7), (foreign_matrix, 7)):
                matrices = [matrix2, matrix3]
                matrices[slot] = value
                invoke(request(gfn, *matrices), Block(176, empty=True), expected=1, kind=kind)
        for value, kind in ((0, 4), (host.p, 7), (foreign_color, 7), (short_color, 7), (wrong_array, 7)):
            color_cell.value = value
            invoke(req, Block(176, empty=True), expected=1, kind=kind)
        color_cell.value = color
        groups.append('real-gfn-each-matrix-and-color-null-host-wrongtype-foreignheap-length-refusal')

        nonfinite_cases = 0
        for source_name, values, fill, oop in (('matrix2', model, matrix_bits, matrix2),
                                              ('matrix3', projection, matrix_bits, matrix3),
                                              ('color', colors, array_bits, color)):
            for lane in range(len(values)):
                original = values[lane]
                for bits in (0x7FC01234, 0x7F801234, 0x7F800000, 0xFF800000):
                    values[lane] = bits
                    fill(oop, values)
                    invoke(req, Block(176, empty=True), expected=263)
                    nonfinite_cases += 1
                values[lane] = original
                fill(oop, values)
        invoke(req, Block(176, empty=True), payload=payload())
        groups.append('all36-original-lanes-qNaN-sNaN-plus-minus-infinity-rejected-only-by667-writer')

        garbage = int(allocate(heap, 64, 0, 0xDEADBEEF) or 0)
        M.need(garbage and contains(heap, garbage), 'Real unrooted ASM garbage object')
        M.need(detach(registry) == 0, 'Real current mutator is detached before quiescent GC')
        attached = False
        count = U(0xFFFFFFFF)
        M.need(roots_begin(registry, None, 0, C.byref(count)) == 0 and count.value == 0,
               'Actual empty registry grants the owner-thread quiescent GC root lease')
        leased = True
        roots = (Q * 6)(main, other, gfn, matrix2, matrix3, color)
        freed = int(collect(heap, roots, 6))
        M.need(0 < freed < (1 << 63) and not contains(heap, garbage) and
               all(contains(heap, oop) for oop in (*roots, *uniforms)),
               'Real GC retains direct inputs and traces all three faz objects from gfn alone')
        M.need(roots_end(registry) == 0, 'Actual registry quiescent lease ends')
        leased = False
        tracked = {oop: row for oop, row in tracked.items() if contains(row[0], oop)}
        identity = int(next_id(registry))
        M.need(identity > 1 and attach(registry, main, identity) and int(current(registry) or 0) == main,
               'Actual same managed Thread reattaches after GC without host payload writes')
        attached = True
        invoke(req, Block(176, empty=True), payload=payload())
        gc = dict(actual_collect_calls=1, freed_objects=freed, direct_roots=list(roots),
                  registry_root_lease_acquired_and_released=True, active_mutator_detached=True,
                  gfn_three_faz_retained_transitively=True, retained_addresses_nonmoving=True,
                  no_GC_during_capture=True, production_root_span_admitted=False)
        groups.append('real-quiescent-GC-explicit-roots-gfn-transitive-uniforms-and-recapture-after-FLS-reattach')
    finally:
        for cell in (*heap_cells.values(), registry_cell, render_address, color_address):
            cell.value = 0
        if leased:
            M.need(roots_end(registry) == 0, 'Finally releases actual registry root lease')
        if attached:
            M.need(detach(registry) == 0, 'Finally detaches the actual FLS record')
        if registry:
            M.need(registry_destroy(registry) == 0, 'Actual empty registry is destroyed')
        if heap:
            M.need(destroy(heap) == 1, 'Actual main ASM heap is destroyed')
        if foreign:
            M.need(destroy(foreign) == 1, 'Actual foreign ASM heap is destroyed')
        cleanup = dict(all_component_bindings_zero=True, registry_detached_and_destroyed=True,
                       both_actual_heaps_destroyed=True)
        search.close()
    for item in inputs:
        M.checked(item)
    result = dict(schema='vulkan_gui_uniform_capture_CPU_native_v1', verified=True,
        scope='same-DLL-six-ASM-components-real-managed-inputs-controlled-native-static-cells-CPU-only',
        machine_verification=machine_ref, source_verification=machine['source_verification'],
        composition_machine=composition_ref, actual_loaded_DLL=loaded_DLL,
        groups=groups, group_count=len(groups), actual_capture_calls=calls, rejected_unchanged_cases=rejects,
        nonfinite_cases=nonfinite_cases, successful_complete_snapshots=successes,
        all36_raw_lanes_and_full176B_Ready_checked=True, complete_first_Context_preserved=True,
        setup_uses_actual_FMAPPROC_and_array_store=True, controlled_fixture_reference_writes=True,
        real_registry_FLS_Java_identity=True, GC=gc, cleanup=cleanup,
        comparison_cells='two-controlled-native-QWORD-cells-not-production-original-static-roots',
        Java_Thread_constructor_RenderSystem_clinit_initRenderThread_assert_getter_executed=False,
        production_client_heap_registry_static_roots_or_shader_registry_admitted=False,
        Native_CPU_executed=True, full_game_ready=False, JVM_accounts_or_game_executed=False,
        external_scene_consumer_invoked=scene_consumer is not None,
        CPU_fixture_does_not_assess_external_GPU=True,
        external_scene_consumer=dict(called=scene_consumer is not None, actual_scene_capture_count=len(scene_captures),
            scenes=[facts for _, _, facts in scene_captures], Ready_packets_unchanged=True,
            original_fixture_inputs_restored=True, external_GPU_or_other_scope_admitted_by_this_receipt=False),
        inputs=inputs, inputs_before_after_equal=True)
    return M.save(receipt, result)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--execute-root-native', action='store_true')
    parser.add_argument('--machine-verification', type=Path, required=True)
    parser.add_argument('--receipt', type=Path, required=True)
    args = parser.parse_args()
    M.need(args.execute_root_native, 'Explicit Root-only isolated CPU Native execution is required')
    print(json.dumps(run(args.machine_verification, args.receipt)), flush=True)
