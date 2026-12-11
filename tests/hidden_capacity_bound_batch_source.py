"""Pure Source contracts only. Fixture receipts are not native/game evidence."""
from pathlib import Path
import copy
import hashlib
import importlib.util
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


M = load('bound_capacity_tests_API', ROOT / 'scripts/hidden-capacity-bound-batch-source.py')
FIX = load('bound_capacity_cursor_fixture', ROOT / 'tests/generated_hidden_batch_source.py')
NAMES = load('bound_capacity_names_fixture', ROOT / 'tests/hidden_class_names_source.py')


def view(limit=512):
    result = object.__new__(M.BoundBatch)
    result.binding = dict(template_limit=limit, slot_limit=4096, namespace=FIX.fixtures()[1][0]['old_namespace'],
                          Source_only=True, fixture_only=True)
    result.io = None
    result._build_views()
    return result


def cursor(count):
    base, locals_ = FIX.fixtures()
    ref = lambda i: dict(path='fixture-' + str(i), digest=dict(size=10, sha256=hashlib.sha256(str(i).encode()).hexdigest()))
    base['templates'] = [dict(index=i, class_file=ref(i)) for i in range(count)]
    for ordinal, local in enumerate(locals_):
        cf = ref(count + ordinal)
        local['class_file'] = cf
        local['templates'] = copy.deepcopy(base['templates']) + [dict(index=count, class_file=cf)]
        for slot in local['slots']:
            slot.update(template_index=count, class_file=cf, source_sha256=cf['digest']['sha256'])
        local['all_slots'] = copy.deepcopy(base['all_slots']) + copy.deepcopy(local['slots'])
        local['new_failure_root_spans'][0]['symbol'] = 'boom_hidden_definition_roots_template' + str(count)
    return base, locals_


class SourceViews(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bound = view()

    def test_65_template_cursor_is_not_a_planner_only_constant_change(self):
        old, locals_ = cursor(63)
        with self.assertRaises(ValueError):
            M.BATCH.combine(old, locals_)
        result, groups = self.bound.batch.combine(old, locals_)
        self.assertEqual(len(result['templates']), 65)
        self.assertEqual([row['template_index'] for row in result['slots']], [63, 63, 64])
        self.assertEqual(len(groups), 2)

    def test_512_and_overflow_cursor_boundaries(self):
        old, locals_ = cursor(510)
        self.assertEqual(len(self.bound.batch.combine(old, locals_)[0]['templates']), 512)
        old, locals_ = cursor(511)
        with self.assertRaises(ValueError):
            self.bound.batch.combine(old, locals_)

    def test_inputs_and_original_API_are_not_modified(self):
        old, locals_ = cursor(63)
        before = copy.deepcopy((old, locals_))
        reserve = M.BATCH.F.reserve
        names = M.SPARSE.B.B.NAMES.template_names
        self.bound.batch.combine(old, locals_)
        self.assertEqual((old, locals_), before)
        self.assertIs(M.BATCH.F.reserve, reserve)
        self.assertIs(M.SPARSE.B.B.NAMES.template_names, names)

    def test_legacy64_view_is_still_bounded(self):
        old, locals_ = cursor(63)
        with self.assertRaises(ValueError):
            view(64).batch.combine(old, locals_)

    def test_foreign_actual_namespace_is_rejected(self):
        old, locals_ = cursor(63)
        locals_[0]['old_namespace'] = dict(path='foreign')
        with self.assertRaises(ValueError):
            self.bound.batch.combine(old, locals_)

    def test_original_identity_guards_remain(self):
        for change in [lambda ls: ls[0]['slots'][0]['methods'][0].update(class_id=999),
                       lambda ls: ls[0]['slots'][0]['class_mirror'].update(type_id=999),
                       lambda ls: ls[0]['new_failure_root_spans'][0].update(count=3),
                       lambda ls: ls[0].update(flags=7)]:
            old, locals_ = cursor(63)
            change(locals_)
            with self.assertRaises(ValueError):
                self.bound.batch.combine(old, locals_)

    def test_independent_slot_limit_is_preserved(self):
        old, locals_ = cursor(63)
        old['all_slots'] *= 4095
        for local in locals_:
            local['all_slots'] = copy.deepcopy(old['all_slots']) + copy.deepcopy(local['slots'])
        with self.assertRaises(ValueError):
            self.bound.batch.combine(old, locals_)

    def test_names65_and512_preserve_exact_original_names(self):
        blobs = [NAMES.classfile('fixture/Hidden' + str(i)) for i in range(512)]
        names = self.bound.renderer.B.B.NAMES.template_names(blobs)
        self.assertEqual(names, ['fixture/Hidden' + str(i) for i in range(512)])
        with self.assertRaises(ValueError):
            M.SPARSE.B.B.NAMES.template_names(blobs[:65])

    def test_names513_and_invalid_original_bytes_are_rejected(self):
        blobs = [NAMES.classfile('fixture/Hidden' + str(i)) for i in range(513)]
        with self.assertRaises(ValueError):
            self.bound.renderer.B.B.NAMES.template_names(blobs)
        with self.assertRaises(ValueError):
            self.bound.renderer.B.B.NAMES.template_names([b'not-a-class'])

    def test_invalid_source_limits_and_slot_strides_are_rejected(self):
        for value in [True, 63, 65, 513, '512', 512.0]:
            with self.assertRaises(ValueError):
                view(value)
        bad = object.__new__(M.BoundBatch)
        bad.binding = dict(template_limit=512, slot_limit=512)
        with self.assertRaises(ValueError):
            bad._build_views()

    def test_every_count_projection_has_a_whole_source_inverse(self):
        self.assertEqual(set(self.bound.inverses), {'reservation', 'dimensions', 'combine', 'prepare', 'template_names'})
        for proof in self.bound.inverses.values():
            self.assertTrue(proof['whole_original_function_inverse'])
            self.assertEqual(len(proof['edits']), 1)
            self.assertNotEqual(proof['original_function_SHA256'], proof['projected_function_SHA256'])

    def test_preparation_and_whole_reservation_replay_use_the_same_view(self):
        bound = self.bound
        self.assertIs(bound.batch.F, bound.F)
        self.assertIs(bound.batch.M, bound.preparer)
        self.assertIs(bound.batch.prepare.__globals__['M'], bound.preparer)
        self.assertIs(bound.preparer.prepare.__globals__['_prepare'], bound.preparer._prepare)
        self.assertIs(bound.preparer._prepare.__globals__['F'], bound.F)
        self.assertIs(bound.runtime.validate.__globals__['F'], bound.F)
        self.assertIs(bound.runtime.validate.__globals__['B'], bound.batch)
        self.assertIs(bound.runtime._project.__globals__['validate_batch'], bound.runtime.validate)
        self.assertIs(bound.runtime._project.__globals__['load']('derived-lambdaform-reference-typed-source'), bound.F)
        self.assertIs(bound.runtime.project_units.__globals__['_project'], bound.runtime._project)

    def test_nested_renderer_validation_uses_the_isolated_names_view(self):
        captured = self.bound.renderer.B
        policy = captured.B
        names = policy.NAMES
        self.assertIs(self.bound.renderer.data_assembly_v6.__globals__['B'], captured)
        self.assertIs(captured.validate_templates_v5.__globals__['B'], policy)
        self.assertIs(captured.data_assembly_v5.__globals__['B'], policy)
        self.assertIs(policy.validate_templates.__globals__['NAMES'], names)
        self.assertIsNot(names, M.SPARSE.B.B.NAMES)
        self.assertIsNot(names.template_names, M.SPARSE.B.B.NAMES.template_names)


class Admission(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.values = {}
        root = Path(self.temp.name)

        def artifact(path):
            path = Path(path)
            data = path.read_bytes()
            return dict(path=str(path), digest=dict(size=len(data), sha256=hashlib.sha256(data).hexdigest()))

        def file(name, data):
            p = root / name
            p.write_bytes(data)
            return artifact(p)

        def receipt(name, value):
            ref = file(name, name.encode())
            self.values[ref['path']] = value
            return ref

        def checked(ref):
            self.assertEqual(artifact(ref['path']), ref)
            return Path(ref['path'])

        self.io = type('FixtureIO', (), dict(read=staticmethod(lambda r: self.values[r['path']]),
            checked=staticmethod(checked), artifact=staticmethod(artifact)))()
        asm = M.CAPACITY.project_kernel(M.CAPACITY.original_kernel(), 512)[0]
        assembly = file('kernel.asm', asm.encode('ascii'))
        obj, canonical = file('actual.obj', b'fixture actual'), file('canonical.obj', b'fixture canonical')
        self.owner = dict(role='hidden-class-definition-kernel', assembly=assembly, object=obj)
        build, pe, namespace = [receipt(name, {}) for name in ['build.json', 'PE.json', 'namespace.json']]
        self.evidence = dict(verified=True, actual_build=build, actual_PE=pe, namespace=namespace, owner=self.owner,
            native_template_capacity=512, native_slot_capacity=4096, installed_templates=63, installed_slots=504,
            complete_current_retained_kernel_materialization=dict(verified=True, role=self.owner['role']), pending_resolved=1)
        er = receipt('capacity.json', self.evidence)
        self.machine = dict(verified=True, whole_COFF_equal=True, units=[dict(object=obj, canonical_object=canonical, complete_COFF_equal=True)])
        mr = receipt('machine.json', self.machine)
        self.native = dict(verified=True, cases=44, results=[dict(label='old64', results=[]), dict(label='new512', results=[
            dict(templates=n, accepted=n not in (0, 513)) for n in [0, 65, 128, 256, 511, 512, 513]])])
        tr = receipt('tests.json', self.native)
        self.context = dict(state=dict(current_native_capacity_PE=er, native_template_capacity=512,
            current_native_capacity_machine=mr, current_native_capacity_tests=tr), actual_parent_ref=build, current_PE=pe,
            namespace_ref=namespace, namespace=dict(templates=[None] * 63, all_slots=[None] * 504),
            units={self.owner['role']: self.owner}, objects=[obj])

    def test_source_contract_fixture_is_explicitly_not_native_evidence(self):
        result = M.admit(self.io, self.context)
        self.assertTrue(result['Source_only'])
        self.assertFalse(result['proposed_bank_installed'])

    def test_foreign_build_PE_namespace_rejected(self):
        for key in ['actual_build', 'actual_PE', 'namespace']:
            before = self.evidence[key]
            self.evidence[key] = dict(path='foreign')
            with self.assertRaises(ValueError):
                M.admit(self.io, self.context)
            self.evidence[key] = before

    def test_unselected_or_duplicate_kernel_is_rejected(self):
        for objects in [[], [self.owner['object'], self.owner['object']]]:
            self.context['objects'] = objects
            with self.assertRaises(ValueError):
                M.admit(self.io, self.context)

    def test_wrong_installed_bank_or_slot_limit_rejected(self):
        for key, value in [('installed_templates', 512), ('installed_slots', 4096), ('native_slot_capacity', 512)]:
            before = self.evidence[key]
            self.evidence[key] = value
            with self.assertRaises(ValueError):
                M.admit(self.io, self.context)
            self.evidence[key] = before

    def test_materialization_and_native_boundary_proofs_are_required(self):
        self.evidence['complete_current_retained_kernel_materialization']['verified'] = False
        with self.assertRaises(ValueError):
            M.admit(self.io, self.context)
        self.evidence['complete_current_retained_kernel_materialization']['verified'] = True
        self.native['results'][1]['results'][-1]['accepted'] = True
        with self.assertRaises(ValueError):
            M.admit(self.io, self.context)

    def test_independent_paired_kernel_required(self):
        self.machine['units'][0]['canonical_object'] = self.owner['object']
        with self.assertRaises(ValueError):
            M.admit(self.io, self.context)


if __name__ == '__main__':
    unittest.main()
