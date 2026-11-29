"""Controlled native ID/span tests. No Java oop, game VM, or JDK execution."""
import argparse
import ctypes as C
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import struct
import sys
import threading
import time
import traceback

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
U, Q, P = C.c_uint32, C.c_uint64, C.c_void_p
IID = {1: '_linkToVirtual', 2: '_linkToStatic', 3: '_linkToSpecial',
       4: '_linkToInterface', 5: '_linkToNative'}


def check(value, message):
    if not value:
        raise ValueError(message)


def artifact(path):
    path = Path(path).resolve(strict=True)
    with path.open('rb') as stream:
        sha = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=sha))


def checked(ref):
    actual = artifact(ref['path'])
    check(actual == ref, 'Input identity changed: '+ref['path'])
    return Path(ref['path'])


def save(path, value):
    with Path(path).open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(value, stream, indent=2)
        stream.write('\n')
    return artifact(path)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def canonical_ids(model):
    values = dict(model['canonical_type_ids'])
    values.update({'java/lang/Object': values['Object'],
                   'java/lang/invoke/MemberName': values['MemberName'],
                   'jdk/internal/foreign/abi/NativeEntryPoint': values['NativeEntryPoint']})
    return values


class Fixture:
    def __init__(self, native, model, sort_bytes):
        self.native, self.model = native, model
        self.sorts = C.create_string_buffer(sort_bytes+b'\0'*128)
        self.pool = C.create_string_buffer(256)
        self.cap = model['type_capacity']
        self.ids = canonical_ids(model)
        self.epoch = model['source_epoch']
        self.token = model['namespace_token']
        self.calls = 0
        ids = [self.ids[name] for name in ['java/lang/Object', 'java/lang/invoke/MemberName',
                 'jdk/internal/foreign/abi/NativeEntryPoint', *'ZBCSIJFDV']]
        head = struct.pack('<4I3Q14I4Q', 0x43505342, 1, 128, self.cap,
                           self.epoch, self.token, C.addressof(self.sorts), self.cap, 255, *ids, 0, 0, 0, 0)
        check(len(head) == 128, 'BSPC128 fixture encoding')
        C.memmove(C.addressof(self.pool), head, len(head))

    @staticmethod
    def put32(buf, offset, value):
        U.from_address(C.addressof(buf)+offset).value = value

    @staticmethod
    def put64(buf, offset, value):
        Q.from_address(C.addressof(buf)+offset).value = value

    def prepare(self, kind, args, result):
        arg_bytes = struct.pack('<'+'I'*len(args), *args)
        self.args = C.create_string_buffer(arg_bytes+b'\0'*128)
        self.request = C.create_string_buffer(256)
        body = struct.pack('<6I5Q', 0x4e495342, 1, 64, kind, len(args), result,
                           self.epoch, self.token, C.addressof(self.args), len(arg_bytes), 0)
        check(len(body) == 64, 'BSIN64 fixture encoding')
        C.memmove(C.addressof(self.request), body, 64)
        self.output = C.create_string_buffer(b'\xa5'*(16+1088+16))
        self.output_pointer = C.addressof(self.output)+16
        self.output_bytes = 1088
        return self

    def snapshots(self):
        return [bytes(b) for b in (self.pool, self.sorts, self.request, self.args, self.output)]

    def call(self, expected=0, *, pool=None, request=None, output=None, output_bytes=None):
        before = self.snapshots()
        status = self.native(C.addressof(self.pool) if pool is None else pool,
                             C.addressof(self.request) if request is None else request,
                             self.output_pointer if output is None else output,
                             self.output_bytes if output_bytes is None else output_bytes)
        self.calls += 1
        check(status == expected, 'Native status '+str(status)+' expected '+str(expected))
        after = self.snapshots()
        check(before[:4] == after[:4], 'Read-only input changed')
        if status:
            check(before[4] == after[4], 'Rejected output changed')
            return None
        check(output is None, 'Success output override unsupported by fixture')
        header = struct.unpack('<8I2Q2IQ', C.string_at(self.output_pointer, 64))
        magic, abi, header_bytes, used, kind, argc, slots, result, epoch, token, cap, record_kind, reserved = header
        check((magic, abi, header_bytes, used, epoch, token, cap, record_kind, reserved) ==
              (0x4e475342, 1, 64, 64+argc*4, self.epoch, self.token, self.cap, 1, 0), 'Native record header')
        arguments = list(struct.unpack('<'+'I'*argc, C.string_at(self.output_pointer+64, argc*4)))
        check(bytes(self.output)[:16] == before[4][:16] and
              bytes(self.output)[16+used:] == before[4][16+used:], 'Native output span/tail changed')
        return dict(kind=kind, argument_type_ids=arguments, return_type_id=result,
                    parameter_slots=slots, bytes=used, source_epoch=epoch, namespace_token=token)


def cases(native, model, sort_bytes, original, catalogue, prototype):
    records = []
    calls = 0
    ids = canonical_ids(model)
    member, nep, obj = (ids[n] for n in ('java/lang/invoke/MemberName',
                           'jdk/internal/foreign/abi/NativeEntryPoint', 'java/lang/Object'))
    desc = {row['id']: name if len(name) == 1 else 'L'+name+';'
            for name, row in catalogue['types'].items()}
    examples = model.get('reference_examples', [])
    for row in examples:
        desc[row['id']] = row['name'] if row['name'].startswith('[') else 'L'+row['name']+';'
    extra_refs = [row['id'] for row in examples if row['id'] not in (member, nep, obj)]

    def fixture():
        return Fixture(native, model, sort_bytes)

    def agree(f, kind, args, result):
        shape = original.specialize(catalogue, IID[kind], '('+''.join(desc[x] for x in args)+')'+desc[result])
        actual = f.prepare(kind, args, result).call()
        native_id_prototype = prototype.canonicalize(model, kind, args, result, sort_bytes)
        check((actual['kind'], actual['argument_type_ids'], actual['return_type_id'], actual['parameter_slots']) ==
              (kind, shape['argument_type_ids'], shape['return_type_id'], shape['parameter_slots']), 'Original specialize differs')
        check((actual['kind'], actual['argument_type_ids'], actual['return_type_id'], actual['parameter_slots']) ==
              (native_id_prototype['kind'], native_id_prototype['args_ids'], native_id_prototype['return_id'],
               native_id_prototype['parameter_slots']), 'Source native-ID prototype differs')
        return actual

    def group(name, fn):
        nonlocal calls
        f = fixture()
        detail = fn(f) or {}
        records.append(dict(case=name, passed=True, native_calls=f.calls, **detail))
        calls += f.calls
        print(json.dumps(dict(stage=name, native_calls=f.calls)), flush=True)

    def observed(f):
        static = agree(f, 2, [obj, obj, member], obj)
        special = agree(f, 3, [obj, member], ids['V'])
        return dict(actual_observed_Static_LLM_L=static, actual_observed_Special_LM_V=special,
                    Static_type_IDs_directly_captured=True,
                    Special_shape_from_actual_Throwable_text_not_direct_type_ID_capture=True,
                    observation_is_not_intrinsic_execution=True)
    group('two_actual_observed_shapes_canonical_records', observed)

    def primitives(f):
        args = [ids[x] for x in 'ZBCSIJFD']+[member]
        value = agree(f, 2, args, obj)
        for result in [ids[x] for x in 'ZBCSIJFDV']+[obj, member, nep]:
            agree(f, 2, [member], result)
        return dict(all_primitive_arguments=value, primitive_return_sorts_checked=9)
    group('subwords_I_and_exact_J_F_D_V_results', primitives)

    def references(f):
        check(extra_refs, 'No original reference examples supplied')
        for ref in extra_refs:
            check(sort_bytes[ref] == 1, 'Source reference example sort')
            for kind in IID:
                agree(f, kind, [ref, member if kind != 5 else nep], ref)
        return dict(original_reference_examples=examples, arrays_are_references=any(r['name'].startswith('[') for r in examples),
                    interface_examples=any(r.get('kind') == 2 for r in examples), linkToNative_is_canonicalization_only=True)
    group('ordinary_interface_array_receiver_and_reference_erasure', references)

    def identity(f):
        canonical = agree(f, 2, [obj, ids['I'], member], obj)
        for ref in extra_refs:
            check(agree(f, 2, [ref, ids['Z'], member], ref) == canonical, 'Reference/subword alias not canonical')
        virtual = agree(f, 1, [obj, member], obj)
        special = agree(f, 3, [obj, member], obj)
        check(virtual != special and virtual['argument_type_ids'] == special['argument_type_ids'], 'Intrinsic key domains merged')
        check(virtual['argument_type_ids'][-1] == member, 'Trailing MemberName was erased')
    group('canonical_equivalence_and_distinct_intrinsic_identity', identity)

    def slots(f):
        a = agree(f, 2, [ids['I']]*254+[member], ids['V'])
        b = agree(f, 2, [ids['J']]*127+[member], ids['J'])
        check(a['parameter_slots'] == b['parameter_slots'] == 255, '255-slot edge')
        f.prepare(2, [ids['J']]*128+[member], obj).call(7)
        f.prepare(2, [ids['I']]*255+[member], obj).call(7)
        return dict(exact_slots_255=[a['bytes'], b['bytes']], over_255_rejected=True)
    group('slot_limit_includes_trailing_target_and_two_slot_J_D', slots)

    def bad_shapes(f):
        for kind in IID:
            f.prepare(kind, [obj, obj], obj).call(5)
            f.prepare(kind, [obj, member if kind == 5 else nep], obj).call(5)
            f.prepare(kind, [ids['V'], nep if kind == 5 else member], obj).call(11)
        for kind in (1, 3, 4):
            f.prepare(kind, [member], obj).call(6)
            for scalar in 'ZIJFD':
                f.prepare(kind, [ids[scalar], member], obj).call(6)
        f.prepare(2, [], obj).call(5)
        f.prepare(2, [ids['V']], obj).call(11)
        for value in (0, 6, 0xffffffff):
            f.prepare(value, [member], obj).call(10)
    group('receiver_trailing_void_unknown_kind_rejections', bad_shapes)

    def types(f):
        for where in ('argument', 'return'):
            for bad in (model['type_capacity'], 0xffffffff):
                f.prepare(2, [bad if where == 'argument' else obj, member], bad if where == 'return' else obj).call(4)
        f.prepare(2, [obj, member], obj)
        f.sorts[obj] = b'\0'
        f.call(1)  # Object is a required pool sentinel.
        f = fixture()
        hole = next((i for i, s in enumerate(sort_bytes) if s == 0), None)
        spare = next((i for i, s in enumerate(sort_bytes) if s == 1 and i not in (obj, member, nep)), None)
        check(spare is not None, 'Original reference spare needed')
        if hole is not None:
            f.prepare(2, [hole, member], obj).call(4)
        for sort in (0, 11, 255, 6):
            f.sorts[spare] = bytes([sort])
            f.prepare(2, [spare, member], obj).call(4)
        return dict(unknown_tail_or_hole_tested=hole, noncanonical_primitive_alias_rejected=True,
                    additional_fixture_calls=f.calls)
    group('invalid_type_ID_sort_and_primitive_sentinel_rejections', types)

    def request_guards(f):
        for off, value in [(0, 0), (4, 2), (8, 63), (56, 1), (24, model['source_epoch']+1),
                           (32, model['namespace_token'] ^ 1), (48, 3), (48, 5), (40, 0), (16, 0xffffffff)]:
            f.prepare(2, [member], obj)
            (f.put64 if off in (24, 32, 40, 48, 56) else f.put32)(f.request, off, value)
            f.call(3 if off in (24, 32) else 7 if off == 16 else 2)
        f.prepare(2, [obj, member], obj)
        f.put64(f.request, 40, 0xfffffffffffffffc)
        f.call(2)
        f.prepare(2, [member], obj).call(2, request=0)
        f.call(2, request=0xffffffffffffffe0)
    group('request_span_namespace_epoch_reserved_and_wrap_guards', request_guards)

    def pool_guards(f):
        tests = [(0, 0), (4, 2), (8, 127), (12, 0), (40, f.cap-1), (44, 254),
                 (16, 0), (24, 0), (32, 0), (48, f.cap), (52, obj), (60, ids['B']), (96, 1), (120, 1)]
        total = 0
        for off, value in tests:
            g = fixture().prepare(2, [member], obj)
            (g.put64 if off in (16, 24, 32, 96, 120) else g.put32)(g.pool, off, value)
            g.call(1)
            total += g.calls
        f.prepare(2, [member], obj).call(1, pool=0)
        f.call(1, pool=0xffffffffffffffc0)
        g = fixture().prepare(2, [member], obj)
        g.put64(g.pool, 32, 0xffffffffffffffff-g.cap+1)
        g.call(1)
        return dict(additional_fixture_calls=total+g.calls)
    group('pool_header_canonical_IDs_capacity_reserved_and_wrap_guards', pool_guards)

    def output_guards(f):
        f.prepare(2, [obj, member], obj).call(8, output=0)
        f.call(8, output_bytes=71)
        f.call(8, output=0xfffffffffffffff0)
        for name in ('pool', 'request', 'sorts', 'args'):
            for delta in (0, 1):
                before = f.snapshots()
                f.call(9, output=C.addressof(getattr(f, name))+delta)
                check(f.snapshots() == before, 'Exact/partial overlap changed '+name)
        return dict(exact_and_partial_output_aliases=['pool', 'request', 'sorts', 'args'])
    group('output_span_wrap_and_exact_partial_alias_no_write', output_guards)

    def random_vectors(f):
        rng = random.Random(0x563)
        references = [obj, member, nep]+extra_refs
        scalar = [ids[x] for x in 'ZBCSIJFD']
        values = references+scalar
        digest = hashlib.sha256()
        for kind in IID:
            for _ in range(96):
                args = [rng.choice(values) for _ in range(rng.randrange(0, 20))]
                if kind in (1, 3, 4):
                    args.insert(0, rng.choice(references))
                args.append(nep if kind == 5 else member)
                result = rng.choice(values+[ids['V']])
                actual = agree(f, kind, args, result)
                digest.update(json.dumps(actual, sort_keys=True, separators=(',', ':')).encode())
        return dict(vectors=480, source_specialize_comparison_sha256=digest.hexdigest())
    group('seeded_shapes_against_original_source_specialize', random_vectors)

    def concurrency(f):
        barrier = threading.Barrier(4)
        errors, details = [], []
        shared_before = bytes(f.pool), bytes(f.sorts)
        get_id = C.WinDLL('kernel32', use_last_error=True).GetCurrentThreadId
        get_id.restype = U
        def worker(index):
            try:
                g = Fixture(native, model, sort_bytes)
                # Shared immutable metadata, independently owned request and output.
                g.pool, g.sorts = f.pool, f.sorts
                thread_id = int(get_id())
                barrier.wait(5)
                digest = hashlib.sha256()
                for i in range(256):
                    kind = 1+(index+i) % 5
                    args = [obj, ids['J'], ids['Z'], nep if kind == 5 else member]
                    result = ids['V'] if i % 2 else obj
                    actual = agree(g, kind, args, result)
                    digest.update(json.dumps(actual, sort_keys=True).encode())
                details.append(dict(OS_thread_id=thread_id, calls=g.calls, output_digest=digest.hexdigest()))
            except BaseException:
                errors.append(traceback.format_exc())
        threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
        check(not any(t.is_alive() for t in threads) and not errors, 'Concurrent native tests failed '+repr(errors))
        check(len(details) == len({d['OS_thread_id'] for d in details}) == 4, 'Four distinct live OS threads required')
        check(shared_before == (bytes(f.pool), bytes(f.sorts)), 'Shared immutable input changed')
        return dict(real_OS_threads=sorted(details, key=lambda r: r['OS_thread_id']),
                    independent_native_calls=sum(d['calls'] for d in details), shared_input_preserved=True)
    group('four_OS_threads_shared_immutable_pool_independent_outputs', concurrency)
    return records, calls+sum(r.get('additional_fixture_calls', 0)+r.get('independent_native_calls', 0) for r in records)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel-dll', type=Path, required=True)
    parser.add_argument('--type-model', type=Path, required=True)
    parser.add_argument('--type-source-proof', type=Path, required=True)
    parser.add_argument('--prototype-module', type=Path, required=True)
    parser.add_argument('--catalogue', type=Path, required=True)
    parser.add_argument('--catalogue-api', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    out = args.output.resolve()
    check((out.is_relative_to(ROOT/'.boom') or out.is_relative_to(ROOT/'dist')) and not out.exists(),
          'Fresh project .boom/dist output required')
    out.mkdir(parents=True)
    started = time.monotonic()
    refs = []
    try:
        save(out/'owned-job.json', dict(pid=os.getpid(), scope='native canonical-ID kernel tests only',
                                      no_Java_game_VM=True))
        model = json.loads(args.type_model.read_bytes())
        check(model['schema'] == 'BSPC128_original_type_sorts_v1' and
              model['original_provided_namespace_only'] is True and
              model['unknown_type_tail_supported'] is False, 'Explicit original provided type namespace required')
        source_proof = json.loads(args.type_source_proof.read_bytes())
        check(source_proof['verified'] is True and source_proof['metadata'] == artifact(args.type_model) and
              source_proof['sorts'] == model['type_sort_table'], 'Source sort proof differs')
        check(source_proof['API'] == artifact(args.prototype_module), 'Explicit prototype differs from source proof')
        sorts_ref = model['type_sort_table']
        sort_bytes = checked(sorts_ref).read_bytes()
        check(len(sort_bytes) == model['type_capacity'], 'Source type table span differs')
        refs = [artifact(p) for p in [Path(__file__), args.kernel_dll, args.type_model,
                  args.type_source_proof, args.prototype_module, sorts_ref['path'],
                  args.catalogue, args.catalogue_api]]
        save(out/'inputs-before.json', refs)
        source = load('original_intrinsic_specialize', args.catalogue_api)
        prototype = load('original_native_ID_prototype', args.prototype_module)
        catalogue = json.loads(args.catalogue.read_bytes())
        dll = C.WinDLL(str(args.kernel_dll.resolve()), use_last_error=True)
        native = dll.boom_mhn_basic_signature
        native.argtypes, native.restype = [P, P, P, Q], U
        results, calls = cases(native, model, sort_bytes, source, catalogue, prototype)
        check(refs == [artifact(ref['path']) for ref in refs], 'Test input changed')
        proof = dict(verified=True, groups=results, groups_passed=len(results), native_calls=calls,
                     output_is_native_BasicSignature_only=True, source_epoch=model['source_epoch'],
                     namespace_token=model['namespace_token'], type_capacity=model['type_capacity'],
                     original_source_API_specialize_used=True, Java_oop_read=False, allocation=False,
                     class_initialization=False, roots_added=0, ordinary_NMTH_or_UID_added=False,
                     resolved_success=False, target_lookup_or_calling_convention=False,
                     foreign_native_execution=False, game_VM_or_JDK_executed=False,
                     inputs_before_after_equal=True, inputs=refs, elapsed_seconds=time.monotonic()-started)
        save(out/'verification.json', proof)
        print(json.dumps(dict(verified=True, groups=len(results), native_calls=calls,
                             verification=artifact(out/'verification.json'))), flush=True)
    except BaseException as error:
        save(out/'first-failure.json', dict(error=repr(error), traceback=traceback.format_exc(), inputs=refs))
        raise

if __name__ == '__main__':
    main()
