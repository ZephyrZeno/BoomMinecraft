"""Independent named-class ledger expectations and an opt-in ASM fixture runner.

The fixture uses opaque heap/mirror tokens, as permitted by the core ABI. It
does not validate real heap objects, ClassLoader Java adapters, loading hooks,
array lookup, a development JVM, or Minecraft. Importing this module never
loads a DLL. NativeRegistry must be constructed explicitly by a test driver.
"""
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import struct
from threading import Barrier, Event


U, Q, P = C.c_uint32, C.c_uint64, C.c_void_p
UNKNOWN_NAME = 0xFFFFFFFF
SCHEMA = 'class_loading_named_registry_abi_v1'
EXPORTS = ('boom_class_loading_attach', 'boom_class_loading_publish', 'boom_class_loading_find')
SOURCE_CLASS_SHA256 = '1a3959527c8a805391bb21d0bccf9a0bb738383b444a24e87ed4ba130b4e788d'
WRAPPER_CODE = bytes.fromhex('2bb801269a000501b02a2bb601acb0')


def require(value, message):
    if not value:
        raise AssertionError(message)


def artifact(path):
    path = Path(path).resolve(strict=True)
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=digest))


def checked(ref):
    actual = artifact(ref['path'])
    require(actual['digest'] == {key: ref['digest'][key] for key in ('size', 'sha256')}, 'Changed supplied test input')
    return Path(actual['path'])


def put32(buffer, offset, value):
    struct.pack_into('<I', buffer, offset, value)


def put64(buffer, offset, value):
    struct.pack_into('<Q', buffer, offset, value)


def address(buffer):
    return C.addressof(buffer)


def context(kind=0, pending=0):
    # Nonzero retained PC/method/depth/VMplan catch accidental Context clearing.
    return (Q * 4)((0x33445566 << 32) | kind, (3 << 32) | 0xAABBCCDD, pending, 0x1122334455667788)


def context_kind(ctx):
    return U.from_buffer(ctx, 0).value


def error_context_only(ctx, before, kind):
    expected = list(before)
    expected[0] = (expected[0] & 0xFFFFFFFF00000000) | kind
    require(tuple(ctx) == tuple(expected), 'Only the first clear Context.kind may change')


def verify_abi(abi):
    require(abi['schema'] == SCHEMA and abi['pool']['bytes'] == 128 and abi['context']['bytes'] == 32, 'Exact versioned registry ABI')
    require(tuple(row['name'] for row in abi['exports']) == EXPORTS, 'Exact three registry exports')
    require(abi['status'] == dict(success=0, Context_failure=1, publication_name_conflict=2,
        invalid_metadata_Context_kind=7, unprovided_domain_Context_kind=20), 'Exact result and Context domains')


def integration_expectations():
    """Mandatory higher-level cases; core tests cannot mark these as executed."""
    return [
        dict(id='instance_native_argv', layer='actual_Java_adapter', expectation='Original UID41586 consumes receiver then name; descriptor/access/normal wrapper remain original.'),
        dict(id='null_name', layer='actual_Java_adapter', expectation='Original checkName accepts null and JNI ClassLoader.c returns genuine null; no ordinary unknown-name classification is substituted.'),
        dict(id='unknown_custom_receiver', layer='actual_Java_adapter', expectation='A nonnull name on an unrecognized custom loader produces an explicit unprovided result, never a healthy null from a fabricated empty dictionary.'),
        dict(id='Java_receiver_null', layer='original_Java_invocation', expectation='The ordinary instance invocation preserves its null-receiver check before entering the native method; internal registry loader key0 is not evidence about this case.'),
        dict(id='checkName_filter', layer='original_Java_wrapper', expectation='Slash and leading-array names return null through original checkName; this proves no direct-native array behavior.'),
        dict(id='normalization_full_name', layer='actual_Java_adapter', expectation='Direct native dots/slashes are normalized as pinned JVM Source requires, then full UTF16 equality is used. Hash collisions, embedded NUL and distinct Unicode names do not alias.'),
        dict(id='name_length', layer='actual_Java_adapter', expectation='Modified-UTF8/Symbol byte-length limits and the adapter supported domain are explicit; an unsupported name representation is not silently a proven miss.'),
        dict(id='definition_before_clinit', layer='real_loading_hooks', expectation='Successful named definition is published before optional initialization. A cold class may be found without executing its initializer.'),
        dict(id='failed_clinit_still_found', layer='real_loading_hooks', expectation='After an actual initializer failure, the already defined class remains findable. Class state0/1/2/3 is not the loaded predicate.'),
        dict(id='parent_without_initiation', layer='real_loading_hooks', expectation='A parent-defined class is a genuine miss for a complete child dictionary until a source-proven initiating relationship is published.'),
        dict(id='delegated_initiation', layer='real_loading_hooks', expectation='Only a successful VM resolution/load event with constraints completed publishes the child mapping to the exact parent Class identity; a Java parent call alone is insufficient.'),
        dict(id='metadata_is_not_publication', layer='real_loading_hooks', expectation='Source catalogue membership, JCLS mirror presence, SALC class state and metadata-only mirror creation do not automatically populate the dictionary.'),
        dict(id='publication_conflict_caller', layer='actual_Java_adapter', expectation='Core EAX2 is converted to the appropriate Java LinkageError or an explicit unprovided diagnostic, and is never ignored as success.'),
        dict(id='native_existing_array', layer='direct_native_JDK_fixture', expectation='A directly invoked native lookup returns an already existing array Class for the correct initiating/element domain and does not create a new array Klass.'),
        dict(id='native_missing_array', layer='direct_native_JDK_fixture', expectation='The fixture proves the requested dimension is absent before lookup; a real supported native path returns null without array creation. An unsupported scalar adapter reports unprovided.'),
        dict(id='array_fixture_boundary', layer='direct_native_JDK_fixture', expectation='Wrapper-filtered null, a ctypes scalar fixture, and direct-native JDK arrays are separate evidence. None is counted as another layer passing.'),
        dict(id='CDS_profile', layer='Source_profile', expectation='The pinned JVM INCLUDE_CDS branch has an explicit Source profile; a scalar dictionary test does not prove archive behavior.'),
        dict(id='first_Context_adapter', layer='actual_Java_adapter', expectation='Existing kind or any nonzero pending QWORD survives all Java/helper/error paths; trace depth ownership is separately Source verified.'),
        dict(id='generation_and_unloading', layer='Source_profile', expectation='The immutable no-unloading lifetime is explicit. Dynamic loader/transform generation changes require new ownership/invalidation evidence, not reuse of an old complete dictionary.'),
    ]


class NativeRegistry:
    """Explicit native boundary. No construction during imports/source checks."""
    def __init__(self, image):
        self.image = C.CDLL(str(Path(image).resolve(strict=True)))
        self.attach = getattr(self.image, EXPORTS[0])
        self.attach.restype, self.attach.argtypes = U, [P, P, P, Q]
        self.publish = getattr(self.image, EXPORTS[1])
        self.publish.restype, self.publish.argtypes = U, [P, P, P]
        self.find = getattr(self.image, EXPORTS[2])
        self.find.restype, self.find.argtypes = P, [P, P, U, U]


class Fixture:
    """Owned valid C-layout buffers, opaque tokens, and no real VM state."""
    TYPE_CAP, NAME_CAP, LOADER_COUNT = 8, 6, 3
    EPOCH, HEAP, COOKIE = 0xA55ACAFE01020304, 0x41410000, 0xF00D000000000001

    def __init__(self, native, coverage=(1, 1, 1)):
        self.native = native
        self.pool, self.control, self.book, self.jcls = [C.create_string_buffer(n) for n in (128, 32, 32, 144)]
        self.rows = C.create_string_buffer(48 * self.TYPE_CAP)
        self.type_rows = C.create_string_buffer(16 * self.TYPE_CAP)
        self.types = [C.create_string_buffer(40) for _ in range(self.TYPE_CAP)]
        self.mirrors = (Q * self.TYPE_CAP)(*(0x500000 + 0x100 * i for i in range(self.TYPE_CAP)))
        self.loader_roots = (Q * self.LOADER_COUNT)(0, 0x700001, 0x700002)
        self.heap_cell = Q(self.HEAP)
        self.entries = (U * (self.LOADER_COUNT * self.NAME_CAP))()
        self.coverage = (U * self.LOADER_COUNT)(*coverage)
        for offset, value in ((0, 0x4A434C4C), (4, 1), (8, self.TYPE_CAP), (12, self.NAME_CAP), (16, self.LOADER_COUNT)):
            put32(self.pool, offset, value)
        for offset, value in ((24, self.EPOCH), (32, address(self.jcls)), (40, address(self.type_rows)),
            (48, address(self.entries)), (56, address(self.coverage)), (64, address(self.control)), (72, address(self.book))):
            put64(self.pool, offset, value)
        for offset, value in ((0, 0x4A434C42), (4, 1), (16, self.TYPE_CAP), (20, self.NAME_CAP), (24, self.LOADER_COUNT)):
            put32(self.book, offset, value)
        put64(self.book, 8, self.EPOCH)
        for offset, value in ((0, 0x4A434C53), (4, 1), (12, self.TYPE_CAP), (84, self.LOADER_COUNT)):
            put32(self.jcls, offset, value)
        for offset, value in ((16, address(self.mirrors)), (24, address(self.rows)), (48, address(self.heap_cell)), (56, address(self.loader_roots))):
            put64(self.jcls, offset, value)
        # TYPE1 and TYPE2 deliberately share a canonical name, in different
        # defining domains. TYPE5/6/7 are array/hidden/excluded negative inputs.
        specifications = ((UNKNOWN_NAME, 0, 0), (0, 1, 1), (0, 2, 1), (1, 1, 1),
                          (2, 0, 1), (3, 1, 2), (4, 1, 4), (5, 1, 0))
        for tid, (name, definer, flags) in enumerate(specifications):
            for offset, value in ((0, name), (4, definer), (8, flags)):
                put32(self.type_rows, tid * 16 + offset, value)
            descriptor = self.types[tid]
            for offset, value in ((0, 0x54595045), (4, 1), (8, 3 if flags == 2 else 1)):
                put32(descriptor, offset, value)
            put64(self.rows, tid * 48, address(descriptor))
            put32(self.rows, tid * 48 + 16, definer)
            put32(self.rows, tid * 48 + 24, 2 if flags == 4 else 0)

    def attach(self, ctx=None, heap=None, cookie=None):
        ctx = context() if ctx is None else ctx
        return int(self.native.attach(ctx, self.pool, self.HEAP if heap is None else heap,
            self.COOKIE if cookie is None else cookie)), ctx

    def attached(self):
        ctx = context(); before = tuple(ctx); result, _ = self.attach(ctx)
        require(result == 0 and tuple(ctx) == before, 'Fresh valid attach preserves all Context words')
        return self

    def record(self, tid=1, initiator=None, event=1, changes=()):
        record = C.create_string_buffer(64)
        definer = U.from_buffer(self.type_rows, tid * 16 + 4).value
        for offset, value in ((0, tid), (4, definer), (8, definer if initiator is None else initiator), (12, event)):
            put32(record, offset, value)
        for offset, value in ((16, self.mirrors[tid]), (24, self.HEAP), (32, self.EPOCH), (40, self.COOKIE)):
            put64(record, offset, value)
        for width, offset, value in changes:
            (put64 if width == 8 else put32)(record, offset, value)
        return record

    def publish(self, record, ctx=None):
        ctx = context() if ctx is None else ctx
        return int(self.native.publish(ctx, self.pool, record)), ctx

    def find(self, loader, name, ctx=None):
        ctx = context() if ctx is None else ctx
        return int(self.native.find(ctx, self.pool, loader, name) or 0), ctx

    def healthy_find(self, loader, name, expected):
        ctx = context(); before = tuple(ctx); result, _ = self.find(loader, name, ctx)
        require(result == expected and tuple(ctx) == before, 'Exact found/miss identity with all Context words retained')

    def healthy_publish(self, record):
        ctx = context(); before = tuple(ctx); result, _ = self.publish(record, ctx)
        require(result == 0 and tuple(ctx) == before, 'Successful publication preserves all Context words')

    def immutable_metadata(self):
        return tuple(bytes(x) for x in (self.pool, self.book, self.jcls, self.rows, self.type_rows,
            self.mirrors, self.loader_roots, self.heap_cell, self.coverage))


@dataclass
class RegistrySuite:
    native: NativeRegistry

    def attach_does_not_publish_mirrors(self):
        f = Fixture(self.native).attached()
        require(not any(f.entries), 'Attach cannot infer publication from all nonzero mirror roots')
        for loader in range(3):
            for name in (0, 1, 2, UNKNOWN_NAME):
                f.healthy_find(loader, name, 0)
        snapshot = bytes(f.control), bytes(f.entries), f.immutable_metadata()
        result, ctx = f.attach()
        require(result == 0 and context_kind(ctx) == 0 and snapshot == (bytes(f.control), bytes(f.entries), f.immutable_metadata()), 'Repeated same-lifetime attach is idempotent')

    def exact_loader_domains_and_initiation(self):
        f = Fixture(self.native).attached(); f.healthy_publish(f.record(1))
        f.healthy_find(1, 0, f.mirrors[1])
        # Complete child dictionary, but no initiating relationship yet.
        f.healthy_find(2, 0, 0); f.healthy_find(0, 0, 0)
        f.healthy_publish(f.record(1, initiator=2, event=2))
        f.healthy_find(2, 0, f.mirrors[1]); f.healthy_find(1, 0, f.mirrors[1])
        f.healthy_find(0, 0, 0)
        f.healthy_publish(f.record(4))
        f.healthy_find(0, 2, f.mirrors[4]); f.healthy_find(1, 2, 0)
        f = Fixture(self.native).attached(); f.healthy_publish(f.record(1)); f.healthy_publish(f.record(2))
        f.healthy_find(1, 0, f.mirrors[1]); f.healthy_find(2, 0, f.mirrors[2])

    def initiation_requires_successful_definition_first(self):
        f = Fixture(self.native).attached(); before_entries = bytes(f.entries)
        ctx = context(); before = tuple(ctx); result, _ = f.publish(f.record(1, initiator=2, event=2), ctx)
        require(result == 1 and bytes(f.entries) == before_entries, 'Initiation cannot create an absent definition')
        error_context_only(ctx, before, 20)
        f.healthy_publish(f.record(1)); f.healthy_publish(f.record(1, initiator=2, event=2))
        f.healthy_find(2, 0, f.mirrors[1])

    def queries_before_attach_are_unprovided(self):
        f = Fixture(self.native)
        ctx = context(); before = tuple(ctx); result, _ = f.find(1, 0, ctx)
        require(result == 0 and not any(f.entries), 'A missing lifetime binding is not a complete empty dictionary')
        error_context_only(ctx, before, 20)
        ctx = context(); before = tuple(ctx); result, _ = f.publish(f.record(1), ctx)
        require(result == 1 and not any(f.entries), 'Unbound publication cannot populate a future lifetime')
        error_context_only(ctx, before, 20)

    def incomplete_domain_is_not_a_null_miss(self):
        f = Fixture(self.native, coverage=(1, 0, 1)).attached()
        for name in (0, 1, UNKNOWN_NAME):
            ctx = context(); before = tuple(ctx); result, _ = f.find(1, name, ctx)
            require(result == 0, 'An unprovided query has no Class result'); error_context_only(ctx, before, 20)
        f.healthy_publish(f.record(1)); f.healthy_find(1, 0, f.mirrors[1])
        # Complete neighboring domain does have a genuine empty result.
        f.healthy_find(2, 0, 0); f.healthy_find(2, UNKNOWN_NAME, 0)

    def first_Context_and_high_pending_are_preserved(self):
        for kind, pending in ((7, 0), (20, 0), (0, 1), (0, 1 << 63), (45057, 0x1122334455667788)):
            f = Fixture(self.native); initial = bytes(f.entries), bytes(f.control), f.immutable_metadata()
            ctx = context(kind, pending); before = tuple(ctx)
            require(int(self.native.attach(ctx, None, 0, 0)) == 1 and tuple(ctx) == before, 'Incoming Context must win before invalid attach inputs')
            require(int(self.native.publish(ctx, None, None)) == 1 and tuple(ctx) == before, 'Incoming Context must win before invalid publish inputs')
            require(not self.native.find(ctx, None, UNKNOWN_NAME, UNKNOWN_NAME) and tuple(ctx) == before, 'Full pending QWORD guard precedes query validation')
            require(initial == (bytes(f.entries), bytes(f.control), f.immutable_metadata()), 'First-error calls do no ledger work')
        f = Fixture(self.native); before = bytes(f.entries), bytes(f.control), f.immutable_metadata()
        require(int(self.native.attach(None, f.pool, f.HEAP, f.COOKIE)) == 1, 'Null Context attach has no write')
        require(int(self.native.publish(None, f.pool, f.record(1))) == 1, 'Null Context publish has no write')
        require(not self.native.find(None, f.pool, 1, 0), 'Null Context find has no result')
        require(before == (bytes(f.entries), bytes(f.control), f.immutable_metadata()), 'Null Context calls preserve all owned inputs')

    def attach_rejects_mixed_or_dirty_lifetimes(self):
        for mutation, expected in (('null_heap', 20), ('zero_cookie', 7), ('dirty_entries', 7), ('bad_coverage', 7),
                                   ('book_epoch', 7), ('book_count', 7), ('partial_control', 7), ('boot_root', 7)):
            f = Fixture(self.native); heap, cookie = f.HEAP, f.COOKIE
            if mutation == 'null_heap': heap = 0
            elif mutation == 'zero_cookie': cookie = 0
            elif mutation == 'dirty_entries': f.entries[0] = 1
            elif mutation == 'bad_coverage': f.coverage[1] = 2
            elif mutation == 'book_epoch': put64(f.book, 8, f.EPOCH + 1)
            elif mutation == 'book_count': put32(f.book, 20, f.NAME_CAP - 1)
            elif mutation == 'partial_control': put64(f.control, 8, f.HEAP)
            elif mutation == 'boot_root': f.loader_roots[0] = 0xABCD
            before_entries, before_control = bytes(f.entries), bytes(f.control)
            ctx = context(); before = tuple(ctx); result, _ = f.attach(ctx, heap, cookie)
            require(result == 1, 'Invalid attach fails'); error_context_only(ctx, before, expected)
            require(bytes(f.entries) == before_entries and bytes(f.control) == before_control, 'Rejected attach leaves binding and entries unchanged')
        for heap, cookie in ((Fixture.HEAP + 8, Fixture.COOKIE), (Fixture.HEAP, Fixture.COOKIE + 1)):
            f = Fixture(self.native).attached(); before_control = bytes(f.control)
            ctx = context(); before = tuple(ctx); result, _ = f.attach(ctx, heap, cookie)
            require(result == 1, 'Rebinding another lifetime fails'); error_context_only(ctx, before, 7)
            require(bytes(f.control) == before_control and not any(f.entries), 'No detach/reset/rebind side effect')

    def publication_validates_independent_provenance(self):
        mutations = (
            ('type_oob', ((4, 0, 8),), 7), ('definer_mismatch', ((4, 4, 2),), 7),
            ('definition_initiator', ((4, 8, 2),), 7), ('event', ((4, 12, 3),), 7),
            ('mirror', ((8, 16, 0xDEAD),), 7), ('heap', ((8, 24, Fixture.HEAP + 8),), 7),
            ('epoch', ((8, 32, Fixture.EPOCH + 1),), 7), ('cookie', ((8, 40, Fixture.COOKIE + 1),), 7),
            ('reserved48', ((8, 48, 1),), 7), ('reserved56', ((8, 56, 1),), 7))
        for label, changes, expected in mutations:
            f = Fixture(self.native).attached(); metadata = f.immutable_metadata(); entries = bytes(f.entries)
            ctx = context(); before = tuple(ctx); result, _ = f.publish(f.record(changes=changes), ctx)
            require(result == 1, 'Publication mutation rejected: ' + label); error_context_only(ctx, before, expected)
            require(bytes(f.entries) == entries and f.immutable_metadata() == metadata, 'Rejected publication is atomic: ' + label)
        for tid in (5, 6, 7):
            f = Fixture(self.native).attached(); ctx = context(); before = tuple(ctx); result, _ = f.publish(f.record(tid), ctx)
            require(result == 1 and not any(f.entries), 'Array/hidden/excluded publication is not a named scalar success'); error_context_only(ctx, before, 20)
        for mutation, expected in (('JCLS_definer', 7), ('JCLS_hidden', 7), ('TYPE_kind', 7),
                                   ('missing_mirror', 20), ('TypeRow_reserved', 7)):
            f = Fixture(self.native).attached(); record = f.record(1)
            if mutation == 'JCLS_definer': put32(f.rows, 48 + 16, 2)
            elif mutation == 'JCLS_hidden': put32(f.rows, 48 + 24, 2)
            elif mutation == 'TYPE_kind': put32(f.types[1], 8, 3)
            elif mutation == 'missing_mirror': f.mirrors[1] = 0
            elif mutation == 'TypeRow_reserved': put32(f.type_rows, 16 + 12, 1)
            metadata = f.immutable_metadata(); ctx = context(); before = tuple(ctx)
            result, _ = f.publish(record, ctx)
            require(result == 1 and not any(f.entries) and f.immutable_metadata() == metadata, 'Independent metadata rejection is atomic: ' + mutation)
            error_context_only(ctx, before, expected)

    def queries_do_not_fabricate_a_custom_loader_dictionary(self):
        f = Fixture(self.native).attached()
        for loader, name in ((3, 0), (UNKNOWN_NAME, 0), (1, f.NAME_CAP), (1, 0xFFFFFFFE)):
            ctx = context(); before = tuple(ctx); result, _ = f.find(loader, name, ctx)
            require(result == 0, 'Malformed key has no Class result'); error_context_only(ctx, before, 7)
        f.loader_roots[1] = 0
        ctx = context(); before = tuple(ctx); result, _ = f.find(1, 0, ctx)
        require(result == 0, 'A real unbound nonboot identity is not fabricated'); error_context_only(ctx, before, 20)

    def duplicate_and_conflict_publication_are_atomic(self):
        f = Fixture(self.native).attached(); f.healthy_publish(f.record(1)); before_entries = bytes(f.entries)
        f.healthy_publish(f.record(1)); require(bytes(f.entries) == before_entries, 'Repeated same mapping is idempotent')
        f.healthy_publish(f.record(1, initiator=2, event=2)); before_entries = bytes(f.entries)
        # TYPE2 is defined by loader2 with the same name already initiated to
        # TYPE1. The caller must observe EAX2 and handle Java LinkageError.
        ctx = context(); before = tuple(ctx); result, _ = f.publish(f.record(2), ctx)
        require(result == 2 and tuple(ctx) == before and bytes(f.entries) == before_entries, 'Name conflict does not overwrite or clear first Context')
        f.healthy_find(2, 0, f.mirrors[1]); f.healthy_find(1, 0, f.mirrors[1])

    def concurrent_duplicate_publish_has_one_complete_mapping(self):
        f = Fixture(self.native).attached(); gate = Barrier(8)
        def worker(_):
            record = f.record(1); ctx = context(); before = tuple(ctx); gate.wait()
            result, _ = f.publish(record, ctx)
            require(result == 0 and tuple(ctx) == before, 'Concurrent duplicate publish is healthy')
        with ThreadPoolExecutor(max_workers=8) as executor:
            list(executor.map(worker, range(8)))
        require(sum(bool(x) for x in f.entries) == 1 and f.entries[f.NAME_CAP] == 2, 'Exactly one complete type+1 cell is published')
        f.healthy_find(1, 0, f.mirrors[1]); f.healthy_find(2, 0, 0)

    def concurrent_queries_observe_only_before_or_after_publish(self):
        f = Fixture(self.native).attached(); gate = Barrier(5); published = Event()
        def reader(_):
            gate.wait()
            for _ in range(128):
                after_return = published.is_set()
                ctx = context(); before = tuple(ctx); result, _ = f.find(1, 0, ctx)
                require(tuple(ctx) == before and result in (0, f.mirrors[1]), 'No torn or foreign mirror under overlapping publication')
                if after_return: require(result == f.mirrors[1], 'Query starting after publication returns the published mapping')
        def writer():
            gate.wait(); f.healthy_publish(f.record(1)); published.set()
        with ThreadPoolExecutor(max_workers=5) as executor:
            futures = [executor.submit(reader, i) for i in range(4)] + [executor.submit(writer)]
            for future in futures: future.result()
        f.healthy_find(1, 0, f.mirrors[1]); f.healthy_find(2, 0, 0)

    def concurrent_name_conflicts_keep_one_identity(self):
        f = Fixture(self.native).attached(); f.healthy_publish(f.record(1)); gate = Barrier(8)
        def writer(index):
            tid = 1 if index & 1 else 2
            record = f.record(tid, initiator=2, event=2 if tid == 1 else 1)
            ctx = context(); before = tuple(ctx); gate.wait()
            result, _ = f.publish(record, ctx)
            require(result in (0, 2) and tuple(ctx) == before, 'Concurrent name conflict preserves all Context words')
            return tid, result
        with ThreadPoolExecutor(max_workers=8) as executor:
            results = list(executor.map(writer, range(8)))
        winner = f.entries[2 * f.NAME_CAP] - 1
        require(winner in (1, 2), 'Exactly one valid name identity wins the shared loader domain')
        require(all(result == (0 if tid == winner else 2) for tid, result in results), 'All duplicate/conflicting writers agree with the winning identity')
        require(sum(bool(x) for x in f.entries) == 2, 'Parent definition and one child mapping are the only published cells')
        f.healthy_find(1, 0, f.mirrors[1]); f.healthy_find(2, 0, f.mirrors[winner])

    def run(self):
        results = []
        for name in (
            'attach_does_not_publish_mirrors', 'exact_loader_domains_and_initiation',
            'initiation_requires_successful_definition_first', 'queries_before_attach_are_unprovided',
            'incomplete_domain_is_not_a_null_miss', 'first_Context_and_high_pending_are_preserved',
            'attach_rejects_mixed_or_dirty_lifetimes', 'publication_validates_independent_provenance',
            'queries_do_not_fabricate_a_custom_loader_dictionary', 'duplicate_and_conflict_publication_are_atomic',
            'concurrent_duplicate_publish_has_one_complete_mapping',
            'concurrent_queries_observe_only_before_or_after_publish', 'concurrent_name_conflicts_keep_one_identity'):
            getattr(self, name)()
            results.append(dict(case=name, passed=True, scope='isolated_ASM_named_registry_fixture'))
        return dict(verified=True, registry_core_cases=results, opaque_heap_and_mirror_tokens=True,
            real_heap_or_JCLS_object_validation=False, real_Java_adapter_executed=False, real_loading_hooks_executed=False,
            clinit_independence_integration_executed=False, direct_native_array_or_JDK_fixture_executed=False,
            required_integration_cases=integration_expectations(), full_native_family_admitted=False,
            original_game_started=False, full_game_ready=False)
