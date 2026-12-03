"""Root opt-in real nonmoving ASM heap/FMAPPROC matrix reader fixture; no GPU."""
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
spec = importlib.util.spec_from_file_location('matrix713_Native_Source', ROOT / 'scripts/vulkan_java_matrix_source.py')
S = importlib.util.module_from_spec(spec); sys.modules[spec.name] = S; spec.loader.exec_module(S)
P, U, Q = C.c_void_p, C.c_uint32, C.c_uint64


def context(kind=0, pending=0):
    return (Q * 4)((0x11223344 << 32) | kind, (2 << 32) | 555522, pending, 0x1234567801020304)


def check_context(ctx, before, kind=0):
    expected = list(before); expected[0] = (expected[0] & 0xFFFFFFFF00000000) | kind
    S.need(tuple(ctx) == tuple(expected), 'All retained Context bytes except new kind are unchanged')


class NativeOutput:
    def __init__(self):
        self.storage = C.create_string_buffer(112)
        self.start = C.addressof(self.storage)
        self.pointer = (self.start + 31) & -16
        C.memset(self.start, 0xA5, 112)

    def all(self):
        return bytes(self.storage)

    def value(self):
        return C.string_at(self.pointer, 64)


def run(machine_file, receipt):
    machine_ref = S.artifact(machine_file)
    machine = json.loads(S.checked(machine_ref).read_bytes())
    S.need(machine['schema'] == 'vulkan_java_matrix_machine_verification_v1' and machine['verified'] and
        machine['complete_actual_canonical_COFF'] and machine['actual_complete_object_materialized'] and
        machine['exports'] == list(S.EXPORTS) and machine['imports'] == list(S.IMPORTS) and machine['FRAME_count'] == 1 and
        not machine['Native_executed'] and machine['inputs_before_after_equal'], 'Completed actual paired/physical matrix machine proof')
    proof = json.loads(S.checked(machine['source_verification']).read_bytes())
    contract = json.loads(S.checked(proof['contract']).read_bytes())
    pair = json.loads(S.checked(machine['object_pair']).read_bytes())
    physical = json.loads(S.checked(machine['physical_checkpoint']).read_bytes())
    S.need(pair['verified'] and pair['whole_nondebug_COFF_equal'] and pair['actual_object'] == machine['actual_object'] and
        pair['canonical_object'] == machine['canonical_object'] and physical['verified'] and physical['DLL'] == machine['DLL'] and
        physical['materialization']['verified'] and physical['named_import_DLLs'] == ['boom-runtime.dll'], 'Exact pair and physical provenance joins')
    refs = [machine_ref, S.artifact(__file__), machine['source_verification'], machine['object_pair'], machine['physical_checkpoint'],
        machine['DLL'], machine['runtime_DLL'], *machine['inputs']]
    for ref in refs:
        S.checked(ref)
    # The DLL boundary exists only in this explicit Root-only run function.
    search = os.add_dll_directory(str(Path(machine['runtime_DLL']['path']).parent)) if os.name == 'nt' else None
    runtime = C.WinDLL(str(S.checked(machine['runtime_DLL'])))
    lib = C.WinDLL(str(S.checked(machine['DLL'])))
    create = runtime.boom_heap_create; create.argtypes = [Q]; create.restype = P
    destroy = runtime.boom_heap_destroy; destroy.argtypes = [P]; destroy.restype = U
    alloc = runtime.boom_heap_alloc; alloc.argtypes = [P, Q, U, Q]; alloc.restype = P
    new = runtime.boom_object_new; new.argtypes = [P, P, P]; new.restype = P
    collect = runtime.boom_heap_collect; collect.argtypes = [P, P, U]; collect.restype = Q
    contains = runtime.boom_heap_contains; contains.argtypes = [P, P]; contains.restype = U
    read = lib.boom_vulkan_java_matrix_read_v1; read.argtypes = [P, P, P]; read.restype = U
    heap_cell = Q.in_dll(lib, S.PREFIX + 'heap_cell_v1')
    S.need(heap_cell.value == 0, 'New component begins with no fabricated Java heap')
    pool = C.addressof((C.c_ubyte * 128).in_dll(lib, S.PREFIX + 'pool_v1'))
    maps = (Q * 16).from_address(Q.from_address(pool + 48).value)
    fmap = [C.WINFUNCTYPE(P, P, P)(address) for address in maps]
    layouts = {cid: C.addressof((C.c_ubyte * 24).in_dll(lib, S.label('layout', cid))) for cid in (57383, 57384, 36567)}
    heap = int(create(65536) or 0); foreign = int(create(65536) or 0)
    S.need(heap and foreign, 'Two actual formal ASM heaps created')
    objects = {}; groups = []; reads = 0; root_gc = None
    bits = [0x80000000, 0, 1, 0x7F800000, 0xFF800000, 0x7FC01234, 0x7F801234, 0xFFFFFFFF,
        0x3F800001, 0x40000003, 0x40400005, 0x40800007, 0x40A0000B, 0x40C0000D, 0x40E00011, 0x41000013]
    expected = struct.pack('<16I', *bits)
    def invoke(ctx, oop, output):
        nonlocal reads
        reads += 1
        return int(read(ctx, oop, output))
    def write_lanes(oop, values):
        for index, value in enumerate(values):
            ctx = context(); before = tuple(ctx); at = int(fmap[index](oop, ctx) or 0)
            S.need(at and tuple(ctx) == before, 'Actual Source FMAPPROC locates a real heap field')
            U.from_address(at).value = value
    def verify(oop, wanted):
        output = NativeOutput(); before = output.all(); ctx = context(); prior = tuple(ctx)
        S.need(invoke(ctx, oop, output.pointer) == 0 and tuple(ctx) == prior and output.value() == wanted, 'Actual16-lane logical read equals original bits')
        offset = output.pointer - output.start; after = output.all()
        S.need(before[:offset] == after[:offset] and before[offset + 64:] == after[offset + 64:], 'All native destination guards unchanged')
    def reject(oop, kind):
        output = NativeOutput(); before = output.all(); ctx = context(); prior = tuple(ctx)
        S.need(invoke(ctx, oop, output.pointer) == 1 and output.all() == before, 'Rejected Java input leaves complete output/guards untouched')
        check_context(ctx, prior, kind)
    try:
        heap_cell.value = heap
        for cid in (57383, 57384, 36567):
            ctx = context(); prior = tuple(ctx); oop = int(new(heap, layouts[cid], ctx) or 0)
            S.need(oop and tuple(ctx) == prior and contains(heap, oop) == 1, 'Actual formal object_new allocates the original client layout')
            objects[cid] = oop
        foreign_ctx = context(); foreign_oop = int(new(foreign, layouts[57383], foreign_ctx) or 0)
        S.need(foreign_oop, 'A genuine Java object from another heap exists for negative ownership test')
        for cid in (57383, 57384):
            oop = objects[cid]; write_lanes(oop, bits)
            before = C.string_at(oop, contract['layouts'][str(cid)]['payload_bytes'])
            verify(oop, expected)
            S.need(C.string_at(oop, len(before)) == before, 'Reader modifies no Java field or reference prefix')
        groups.append('real-ASM-heap-object_new-base-and-subclass-all16-original-FMAPs')
        S.need(int(fmap[0](objects[57383], context())) - objects[57383] == 0 and
            int(fmap[0](objects[57384], context())) - objects[57384] == 8, 'Actual inherited prefix displaces Matrix4fStack.m00')
        groups.append('subclass-reference-prefix8-preserved-with-full80B-layout')
        changed = list(bits); changed[6] = 0x7FAABCDE
        write_lanes(objects[57384], changed); verify(objects[57384], struct.pack('<16I', *changed)); verify(objects[57383], expected)
        groups.append('NaN-infinity-signedzero-rawbits-and-later-Java-field-update')
        host = C.create_string_buffer(expected + bytes(32))
        reject(C.addressof(host), 7); reject(0, 4); reject(objects[36567], 7); reject(foreign_oop, 7)
        heap_cell.value = 0; reject(objects[57383], 20); heap_cell.value = heap
        groups.append('host-value-buffer-null-real-wrongtype-foreignheap-and-unbound-rejection')
        for kind, pending in ((7, 0), (16, 0), (0, 1), (0, 1 << 63), (45057, 0x1234567800000000)):
            output = NativeOutput(); before = output.all(); ctx = context(kind, pending); prior = tuple(ctx)
            S.need(invoke(ctx, None, output.pointer) == 1 and tuple(ctx) == prior and output.all() == before, 'First Context wins before null Java input')
            S.need(invoke(ctx, None, None) == 1 and tuple(ctx) == prior, 'First Context wins before invalid native output')
        output = NativeOutput(); before = output.all()
        S.need(invoke(None, objects[57383], output.pointer) == 1 and output.all() == before, 'Null Context never writes')
        groups.append('complete-first-Context32-kind16-and-full64bit-pending-preservation')
        for destination in (0, 0x800000000000, objects[57383], objects[57383] + 4, heap + 128, pool, C.addressof(heap_cell)):
            ctx = context(); prior = tuple(ctx)
            payload = C.string_at(objects[57383], 68)
            S.need(invoke(ctx, objects[57383], destination) == 2 and tuple(ctx) == prior and C.string_at(objects[57383], 68) == payload, 'Invalid/heap/metadata native output refuses without Context or Java mutation')
        for delta in (0, 4, 16):
            ctx = context(); prior = tuple(ctx)
            S.need(invoke(ctx, objects[57383], C.addressof(ctx) + delta) == 2 and tuple(ctx) == prior, 'Context-aliased destination is refused without kind write')
        output = NativeOutput(); ctx = context(); prior = tuple(ctx); before = output.all()
        S.need(invoke(ctx, objects[57383], output.pointer + 1) == 2 and tuple(ctx) == prior and output.all() == before, 'Misaligned output is unchanged')
        groups.append('native-output-span-Context-wholeheap-and-owned-metadata-alias-guards')
        garbage = int(alloc(heap, 64, 0, 0xDEADBEEF) or 0)
        S.need(garbage and contains(heap, garbage), 'Formal heap_alloc creates a real unrooted garbage block')
        roots = (Q * 3)(objects[57383], objects[57384], objects[36567])
        freed = int(collect(heap, roots, 3))
        S.need(1 <= freed < (1 << 63) and contains(heap, garbage) == 0, 'Actual quiescent mark/sweep retires unrooted block')
        verify(objects[57383], expected); verify(objects[57384], struct.pack('<16I', *changed)); reject(garbage, 7)
        root_gc = dict(actual_collect_calls=1, freed_objects=freed, base_address=objects[57383], subclass_address=objects[57384],
            rooted_objects_remained_at_same_addresses=True, reader_invoked_no_GC=True)
        groups.append('real-quiescent-GC-retains-nonmoving-rooted-matrices-and-rejects-freed-oop')
    finally:
        heap_cell.value = 0
        first_destroy = int(destroy(heap)); second_destroy = int(destroy(foreign))
        S.need(first_destroy and second_destroy, 'Both actual isolated ASM heaps close')
        if search:
            search.close()
    for ref in refs:
        S.checked(ref)
    return S.save(receipt, dict(verified=True, scope='actual_Source_owned_client_matrix_heap_reader_CPU_only', machine_verification=machine_ref,
        source_verification=machine['source_verification'], groups=groups, group_count=len(groups), actual_reader_calls=reads,
        original_Source_Class_IDs=[57383, 57384], real_ASM_heap_object_new=True, setup_uses_actual_FMAPPROC=True,
        real_heap_alloc_and_collect=root_gc, complete_pending_Context_preserved=True, invalid_output_or_input_unchanged=True,
        heap_and_matrix_quiescent_during_each_read=True, concurrent_Java_snapshot_claimed=False,
        Java_constructor_or_original_getter_executed=False, shaderColor_or_GUI_registry_thread_admitted=False,
        Native_CPU_executed=True, JVM_Vulkan_GPU_Guest_executed=False, full_game_ready=False,
        inputs=refs, inputs_before_after_equal=True))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--execute-root-native', action='store_true')
    parser.add_argument('--machine-verification', type=Path, required=True)
    parser.add_argument('--receipt', type=Path, required=True)
    args = parser.parse_args()
    S.need(args.execute_root_native, 'Explicit Root Native authorization flag required')
    print(json.dumps(run(args.machine_verification, args.receipt)), flush=True)
