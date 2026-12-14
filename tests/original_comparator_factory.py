"""Tests for the serializable comparator bootstrap and its shared diagnostic."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    'comparison_factory', Path(__file__).resolve().parents[1] / 'scripts/original-comparator-factory-source.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class Source:
    def __init__(self):
        self.cp = [None, (18,), (16,), (15,), (3,), (3,)]
        handle = dict(owner=M.OWNER, name='lambda$comparing$abc$1', descriptor=M.IMPL,
                      reference_kind=6, interface=True)
        site = dict(name='compare', descriptor=M.FACTORY, bootstrap=deepcopy(M.ALT), arguments=[2, 3, 2, 4, 5])
        self.values = [None, dict(InvokeDynamic=site), dict(MethodType=M.SAM), dict(Handle=handle),
                       dict(Int=5), dict(Int=0)]

    def symbol(self, k):
        return self.values[k]


class Bootstrap(unittest.TestCase):
    def test_reference_capture_and_int_return(self):
        p = M.contract(Source(), 1)
        self.assertEqual(p['captures'], [M.FUNCTION])
        self.assertTrue(p['serializable'])
        self.assertEqual(p['bridges'], [])

    def test_wrong_flags_and_bridge_count(self):
        for flags, count in [(0, 0), (1, 0), (5, 1), (7, 0), (13, 0)]:
            with self.subTest(flags=flags, count=count), self.assertRaises(ValueError):
                raw = Source()
                raw.values[4:6] = [dict(Int=flags), dict(Int=count)]
                M.contract(raw, 1)

    def test_bootstrap_descriptor_or_argument_shape(self):
        for change in [dict(arguments=[2, 3, 2]), dict(arguments=[2, 3, 2, 4, -1]),
                       dict(descriptor='()Ljava/util/Comparator;'), dict(bootstrap=dict(M.ALT, name='metafactory'))]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                raw = Source()
                raw.values[1]['InvokeDynamic'].update(change)
                M.contract(raw, 1)

    def test_wrong_implementation(self):
        for change in [dict(owner='other'), dict(reference_kind=5), dict(interface=False), dict(descriptor=M.SAM)]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                raw = Source()
                raw.values[3]['Handle'].update(change)
                M.contract(raw, 1)


class SharedStop(unittest.TestCase):
    def resolve(self, diagnostic_uid, distinct=False):
        label = 'boom_batch_call_4_1_186'
        assembly = (f'boom_diagnostic_row12 DWORD 12,3,4,{diagnostic_uid},1,186\n'
                    ' QWORD OFFSET boom_diagnostic_label12,OFFSET boom_diagnostic_source12,0\n'
                    f'PUBLIC {label}\n{label} PROC\n lea rdx,boom_diagnostic_row12\n'
                    f' lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\n{label} ENDP\n')
        ctx = dict(UID=11, PC=6, kind=45057)
        entry = dict(verified=True, Main_stages=[1, 1, 0], original_Context=ctx, natural_termination=True,
                     timed_out=False, context_row_drops=0, process_exit=86, main_source_row=12,
                     first_diagnostic_row=12, actual_build={}, actual_PE={}, execution={})
        plan = dict(caller=dict(original=dict(ClassID=4)), binding_label=label, contract=dict(constant=1),
                    shared_sites=[dict(caller=11), dict(caller=14)])
        fields = dict(context=ctx, distinct=distinct, main=12)
        with patch.object(M.D.ROUTE, 'rows', return_value=fields), patch.object(M, 'project', return_value=plan):
            return M.resolve(b'', entry, {}, dict(role='remaining-original-diagnostics'), assembly, None, {})

    def test_diagnostic_uid_is_not_evidence_of_execution(self):
        result = self.resolve(14)
        self.assertEqual(result['original_Context']['UID'], 11)
        self.assertEqual(result['diagnostic']['DWORDs'][3], 14)
        self.assertIsNone(result['target'])
        self.assertFalse(result['factory_installed'])
        self.assertFalse(result['serialization_verified'])

    def test_unrelated_owner_or_conflicting_rows(self):
        with self.assertRaises(ValueError):
            self.resolve(10)
        with self.assertRaises(ValueError):
            self.resolve(11, distinct=True)


if __name__ == '__main__':
    unittest.main()
