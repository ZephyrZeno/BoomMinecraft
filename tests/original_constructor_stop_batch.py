"""Automatic constructor discovery uses the earliest observed diagnostic write."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts' / 'original-constructor-stop-batch.py'
spec = importlib.util.spec_from_file_location('constructor_stop', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class Sources:
    name = 'app/Scalar'
    access = 0x21

    def __init__(self):
        self.classes = {3: dict(id=3, name=self.name, access=self.access, method_ids=[7, 8],
                                origin=dict(sha256='original', loader='vanilla-application'))}
        self.methods = [dict(name='<init>', descriptor=descriptor, access=1)
                        for descriptor in ('()V', '(J)V')]
        self.bodies = [bytes.fromhex('2a 09 b70001 b1'), b'\xb1']

    def raw(self, cls):
        return self

    def lookup(self, loader, name):
        if (loader, name) == ('vanilla-application', self.name):
            return self.classes[3]

    def code(self, method):
        return dict(bytes=self.bodies[self.methods.index(method)])

    def member(self, index):
        return dict(owner=self.name, name='<init>', descriptor='(J)V', interface=False)


def capture(pid):
    rows = [dict(ordinal=i, Context_fields=dict(kind=k, method=u, pc=0),
                 instruction_pointer=dict(is_main=True, RVA=rva))
            for i, (k, u, rva) in enumerate([(0, 0, 10), (20, 7, 133), (20, 92, 800)])]
    return dict(timeline=dict(verified=True, actual_build='build', actual_PE='image', rows=rows,
                              all_observed_Context_kind_writes_retained=True,
                              code_or_Context_or_Java_fields_written=False),
                execution=dict(owned_pid=pid, exit_event_seen=True, exit_code=70, error=None,
                               code_or_data_written=False, timed_out=False, hardware_write_hits=3))


class ConstructorStop(unittest.TestCase):
    def setUp(self):
        self.src = Sources()
        self.linked = dict(verified=True, actual_build='build', actual_PE='image', all_stubs_original=True,
                           helper_range=[100, 136], known=dict(boom_unselected_original_constructor_stop=100,
                                                              boom_m7=300))
        self.row = dict(UID=7, symbol='boom_m7', Class=3, slot=0, descriptor='()V',
                        original_Class_SHA256='original', Java_implementation_supplied=False,
                        original_Code_SHA256=hashlib.sha256(self.src.bodies[0]).hexdigest())
        self.model = dict(verified=True, diagnostic_only=True, provided_Java_methods=0, Context_kind=20,
                          Context_PC=0, Context_UID_from_original_declaration=True, rows=[self.row])
        self.runs = [capture(25), capture(26)]

    def discover(self, **kwargs):
        return M.discover(self.src, dict(selected_methods={}), self.linked, self.model, self.runs, **kwargs)

    def test_constructor_and_chained_overload(self):
        plan = self.discover()
        self.assertEqual([r['UID'] for r in plan['original_method_roots']], [7, 8])
        self.assertEqual([r['ordinal'] for r in plan['constructor_writes']], [1, 1])
        self.assertEqual(self.discover(max_methods=1)['deferred_UIDs'], [8])
        self.assertFalse(plan['execution_inferred'])

    def test_different_program_or_incomplete_run(self):
        for k, value in [('actual_PE', 'other'), ('actual_build', 'other'),
                         ('all_observed_Context_kind_writes_retained', False)]:
            self.runs[1] = capture(26)
            self.runs[1]['timeline'][k] = value
            with self.subTest(k=k), self.assertRaises(ValueError):
                self.discover()

    def test_unrelated_earlier_error_must_not_be_skipped(self):
        rows = self.runs[0]['timeline']['rows']
        rows[0]['Context_fields']['kind'] = 20
        with self.assertRaises(ValueError):
            self.discover()

    def test_rejects_different_method_or_reused_process(self):
        self.runs[0]['timeline']['rows'][1]['Context_fields']['method'] = 8
        with self.assertRaises(ValueError):
            self.discover()
        self.runs[0] = copy.deepcopy(self.runs[1])
        with self.assertRaises(ValueError):
            self.discover()

    def test_original_identity_is_required(self):
        for k, value in [('slot', 1), ('descriptor', '(J)V'), ('original_Code_SHA256', 'changed'),
                         ('original_Class_SHA256', 'changed'), ('Java_implementation_supplied', True)]:
            self.model['rows'] = [{**self.row, k: value}]
            with self.subTest(k=k), self.assertRaises(ValueError):
                self.discover()
