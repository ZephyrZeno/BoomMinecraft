"""Original GUID fields, JNA call admission and owner-thread COM cleanup."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import struct
import unittest
from unittest.mock import Mock

import jna_com_process_source as process


spec = importlib.util.spec_from_file_location(
    'wbem_locator', Path(__file__).resolve().parents[1] / 'scripts/jna-wbem-locator.py')
J = importlib.util.module_from_spec(spec)
spec.loader.exec_module(J)


def slot(owner, name, descriptor, offset, width, reference=False):
    return dict(member=dict(owner=owner, name=name, descriptor=descriptor),
                offset=offset, storage_bytes=width, reference=reference)


class Locator(unittest.TestCase):
    def setUp(self):
        base = process.ComProcess()
        base.setUp()
        base.apartment['export']['class_id'] = 7
        self.refs = (base.prior, base.apartment, base.binding)
        owner = J.Z.project(base.owner, base.binding, base.prior, base.apartment)
        self.owner = owner.replace('EXTERN CoInitializeEx:', 'EXTERN boom_layout8:BYTE\nEXTERN CoInitializeEx:')
        ids = {J.INTEGER: 4, J.AUTO: 6, J.C.OLE: 7, J.MEMORY: 8, J.POINTER: 9, J.LOCATOR: 10}
        memory = [slot(8, 'cleanable', 'Lcom/sun/jna/internal/Cleaner$Cleanable;', 0, 8, True),
                  slot(9, 'peer', 'J', 8, 8), slot(8, 'size', 'J', 16, 8)]
        layouts = {name: {'class': ids[name], 'payload_bytes': 24, 'reference_prefix': 1,
                          'fields': deepcopy(memory)} for name in (J.MEMORY, J.AUTO)}
        layouts[J.INTEGER] = {'class': 4, 'payload_bytes': 4, 'reference_prefix': 0,
                              'fields': [slot(4, 'value', 'I', 0, 4)]}
        request = dict(base.apartment['samples'][0]['request'], function_name=J.API, only_types_recorded=True,
                       argument_count=5, argument_types=[6, None, 4, 6, 8])
        samples = [dict(pid=pid, request=deepcopy(request), same_startup_reports=True, invoke_int_same=True,
                        output_zeroed=True, apartment_initialized=True) for pid in (121, 122)]
        self.binding = dict(verified=True, platform_uid=88, caller=89, initializer=90, ids=ids, layouts=layouts,
                            site=dict(PC=20, opcode=185, constant=9, member=J.MEMBER), samples=samples)

    def test_call_must_match_in_both_processes(self):
        J.validate(self.binding, *self.refs)
        for key, value in [('library', 'OleAuto'), ('function_name', 'CoInitializeEx'), ('passed_flags', 1),
                           ('argument_count', 4), ('argument_types', [6, None, 4, 6, 6]),
                           ('argument_array', 33), ('peer_matches', False), ('only_types_recorded', False)]:
            changed = deepcopy(self.binding)
            changed['samples'][1]['request'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                J.validate(changed, *self.refs)
        for key, value in [('pid', 121), ('output_zeroed', False), ('apartment_initialized', False),
                           ('same_startup_reports', False), ('invoke_int_same', False)]:
            changed = deepcopy(self.binding)
            changed['samples'][1][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                J.validate(changed, *self.refs)

    def test_must_use_actual_memory_layout(self):
        for name in (J.MEMORY, J.AUTO, J.INTEGER):
            for key, value in [('offset', 3), ('reference', True), ('storage_bytes', 2)]:
                changed = deepcopy(self.binding)
                changed['layouts'][name]['fields'][-1][key] = value
                with self.subTest(name=name, key=key), self.assertRaises(ValueError):
                    J.validate(changed, *self.refs)

    def test_guids_are_constructed_and_stored_in_order(self):
        members, symbols, code = {}, {}, bytearray()
        for i, (_, name, kind, guid) in enumerate(J.GUIDS):
            n = 4*i + 1
            code.extend([187, 0, n, 89, 18, n+1, 183, 0, n+2, 179, 0, n+3])
            symbols[n] = {'Class': kind}
            symbols[n+1] = {'StringUtf16': list(guid.encode('ascii'))}
            members[n+2] = J.constructor(kind, '(Ljava/lang/String;)V')
            members[n+3] = J.field(J.LOCATOR, name, kind)
        code.append(177)
        raw = Mock()
        raw.symbol.side_effect = symbols.__getitem__
        raw.member.side_effect = members.__getitem__
        J.check_guids(raw, bytes(code))
        for pos, value in ((5, 6), (11, 8), (17, 2), (20, 3)):
            bad = bytearray(code)
            bad[pos] = value
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                J.check_guids(raw, bytes(bad))

    def test_factory_rejects_aggregation_or_other_context(self):
        raw = Mock()
        raw.symbol.return_value = {'Class': J.REFERENCE}
        members = {2: J.constructor(J.REFERENCE, '()V'), 3: J.field(J.C.OLE, 'INSTANCE', J.C.OLE),
                   4: J.field(J.LOCATOR, *J.GUIDS[0][1:3]), 5: J.field(J.LOCATOR, *J.GUIDS[1][1:3]), 6: J.MEMBER}
        raw.member.side_effect = members.__getitem__
        code = bytes([187, 0, 1, 89, 183, 0, 2, 75, 178, 0, 3, 178, 0, 4, 1, 4, 178, 0, 5, 42, 185, 0, 6, 6, 0])
        self.assertEqual(J.check_factory(raw, code)['constant'], 6)
        for pos, value in ((13, 5), (14, 42), (15, 5), (18, 4), (19, 43), (23, 5)):
            bad = bytearray(code)
            bad[pos] = value
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                J.check_factory(raw, bytes(bad))

    def test_project_preserves_existing_calls_and_balances_ownership(self):
        code = J.project(self.owner, self.binding, *self.refs)
        self.assertIn(' JWL_SELECT\n JCS_SELECT\n', code)
        self.assertIn(' JWL_DISPATCH\n JCS_DISPATCH\n', code)
        for name in ('CoCreateInstance', 'CoInitializeSecurity', 'CoInitializeEx', 'CoUninitialize',
                     'jwl_release_all', 'QWORD PTR [rax+16]'):
            self.assertEqual(code.count(f' call {name}\n'), 1)
        self.assertLess(code.index(' call jwl_release_all\n'), code.index(' call CoUninitialize\n'))
        with self.assertRaises(ValueError):
            J.project(code, self.binding, *self.refs)
        for token in ('JII_ADDRESS EQU 8', 'JII_BYTES EQU 16', 'JCS_SELECT', 'JCS_DISPATCH', 'jco_balance:'):
            with self.subTest(token=token), self.assertRaises(ValueError):
                J.project(self.owner.replace(token, ''), self.binding, *self.refs)

    def test_entry_writes_both_reports_once(self):
        base = (' call boom_jna_com_drain\n call boom_jna_com_drain\n lea rcx,jco_report_name\n'
                ' lea rdx,boom_jna_com_report\n mov r8d,96\n call WriteFile\n'
                ' cmp DWORD PTR [boom_vm_entry_written],96\n call CloseHandle\n jz vpe_io_failed\nEND\n')
        text = J.project_entry(base)
        self.assertEqual(text.count(' call WriteFile\n'), 2)
        for report in (J.REPORT, J.C.REPORT):
            self.assertEqual(text.count(f' lea rdx,{report}\n'), 1)
        with self.assertRaises(ValueError):
            J.project_entry(text)

    def decode(self, words):
        return J.decode(struct.pack('<24I', *words), dict(initialized=1, closed=1, owner=13, drain_thread=13))

    def test_success_requires_no_leaked_objects_or_leases(self):
        words = [0x4c574e4a, 1, 96, 1, 2, 2, 0, 0, 2, 2, 0, 2, 0, 2, 13, 13, 0, 2, 6, 6, 0, 0, 0, 0]
        self.assertEqual(self.decode(words)['released'], 2)
        for pos, value in ((0, 1), (4, 3), (8, 1), (9, 1), (11, 1), (12, 1), (13, 3), (14, 2), (15, 1),
                           (16, 0x80004005), (17, 1), (18, 5), (19, 4), (20, 1), (21, 1), (22, 1), (23, 1)):
            bad = list(words)
            bad[pos] = value
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                self.decode(bad)

    def test_failed_activation_and_rejected_call_are_distinct(self):
        header = [0x4c574e4a, 1, 96, 1]
        self.assertEqual(self.decode(header + [0]*20)['requests'], 0)
        failure = header + [1, 1, 0, 0, 1, 0, 1, 0, 0, 0, 13, 0, 0x80040154, 0, 3, 3, 0, 0, 0, 0]
        self.assertEqual(self.decode(failure)['failed'], 1)
        rejected = header + [1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 13, 0, 0, 0, 1, 1, 0, 0, 1, 0]
        self.assertEqual(self.decode(rejected)['activations'], 0)
        failure[16] = 0
        with self.assertRaises(ValueError):
            self.decode(failure)


if __name__ == '__main__':
    unittest.main()
