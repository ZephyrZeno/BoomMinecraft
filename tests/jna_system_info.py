"""Win64 system-info source, ownership and report checks."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'jna_system_info', Path(__file__).resolve().parents[1] / 'scripts/jna-system-info.py')
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)


def argument():
    fields = []
    for owner, name, descriptor, offset in (
            (26938, 'cleanable', 'Lcom/sun/jna/internal/Cleaner$Cleanable;', 0),
            (26965, 'peer', 'J', 8), (26938, 'size', 'J', 16)):
        fields.append(dict(member=dict(owner=owner, name=name, descriptor=descriptor),
                           offset=offset, storage_bytes=8, reference=offset == 0))
    return dict(class_id=26974, name=S.ARGUMENT, defining_loader='vanilla-application', source_sha256='arg',
                candidate={'class': 26974, 'reference_prefix': 1, 'payload_bytes': 24, 'fields': fields})


HEADER = b"""
typedef struct _SYSTEM_INFO {
 union { DWORD dwOemId; /* alternative view */
   struct { WORD wProcessorArchitecture; WORD wReserved; } DUMMYSTRUCTNAME;
 } DUMMYUNIONNAME;
 DWORD dwPageSize;
 LPVOID lpMinimumApplicationAddress;
 LPVOID lpMaximumApplicationAddress;
 DWORD_PTR dwActiveProcessorMask;
 DWORD dwNumberOfProcessors;
 DWORD dwProcessorType;
 DWORD dwAllocationGranularity;
 WORD wProcessorLevel;
 WORD wProcessorRevision;
} SYSTEM_INFO, *LPSYSTEM_INFO;
WINBASEAPI VOID WINAPI GetNativeSystemInfo(_Out_ LPSYSTEM_INFO lpSystemInfo);
"""


def run_inputs():
    stop = dict(kind=20, PC=271, UID=223571, depth=0)
    origin = dict(verified=True, actual_build='program', actual_PE='image', original_Context=stop)
    samples = [dict(origin, execution=dict(path=p), main_called=True,
                    invoke_void=dict(unsupported=1, requests=8, completed=7, active=0, invalid=0)) for p in 'ab']
    request = dict(origin, selection='selection', call=deepcopy(S.CALL), API_executed=False, additional_diagnostics=2)
    methods = [
        dict(uid=227226, owner=S.WIN + 'Kernel32', name='GetNativeSystemInfo', descriptor=S.SIGNATURE,
             access=1025, code=None),
        dict(uid=223808, owner=S.NATIVE, name='invokeVoid', descriptor=S.VOID, access=264, code=None, source_sha256='jna')]
    calls = []
    for uid, holder, pc, opcode, owner, name, desc in (
            (522809, S.PROCESSOR, 171, 185, S.WIN + 'Kernel32', 'GetNativeSystemInfo', S.SIGNATURE),
            (223571, S.FUNCTION, 271, 182, S.FUNCTION, 'invoke', S.INVOKE),
            (223573, S.FUNCTION, 44, 184, S.NATIVE, 'invokeVoid', S.VOID)):
        methods.append(dict(uid=uid, owner=holder, selected=True, code='code'))
        calls.append(dict(caller=uid, holder=holder, pc=pc, opcode=opcode,
                          member=dict(owner=owner, name=name, descriptor=desc, interface=opcode == 185)))
    jar = dict(source_id='lib/jna-platform/5.14.0/jna-platform-5.14.0.jar')
    classes = {'26974': dict(name=S.ARGUMENT, origin=dict(sha256='arg', source_id=S.F.J.JAR)),
               '27570': dict(name=S.WIN + 'Kernel32', origin=jar), '27887': dict(name=S.INFO, origin=jar)}
    native = dict(method=223808, class_id=26943, operation=13, family='jna_invoke_void', owner=S.NATIVE,
                  name='invokeVoid', descriptor=S.VOID, class_sha256='jna')
    inventory = dict(verified=True, actual_parent='program', actual_PE='image', classes=classes, selection='selection',
                     layouts={'26974': argument()}, native=native, methods=methods, calls=calls)
    return request, inventory, HEADER, samples


class SystemInfo(unittest.TestCase):
    def test_sdk_signature_layout_and_widths(self):
        self.assertEqual(S.check_header(HEADER), 48)
        for old, new in [(b'DWORD_PTR', b'DWORD'), (b'_Out_', b'_In_'), (b'VOID WINAPI', b'BOOL WINAPI'),
                         (b'lpMaximumApplicationAddress', b'other'), (b'wProcessorLevel', b'wProcessorRevision')]:
            with self.subTest(old=old), self.assertRaises(ValueError):
                S.check_header(HEADER.replace(old, new))

    def test_exact_buffer_and_inherited_fields(self):
        S.check_argument(argument())
        for idx in range(3):
            for key, value in [('offset', 1), ('storage_bytes', 4)]:
                arg = argument()
                arg['candidate']['fields'][idx][key] = value
                with self.subTest(idx=idx, key=key), self.assertRaises(ValueError):
                    S.check_argument(arg)
        arg = argument()
        arg['candidate']['fields'][1]['member']['owner'] = 26974
        with self.assertRaises(ValueError):
            S.check_argument(arg)

    def test_observed_call_chain_and_native_binding(self):
        proof = S.qualify(*run_inputs())
        self.assertEqual(proof['size'], 48)
        self.assertEqual([c['pc'] for c in proof['calls']], [171, 271, 44])
        self.assertFalse(proof['API_executed'])
        for i in range(3):
            args = run_inputs()
            args[1]['calls'][i]['opcode'] = 183
            with self.subTest(i=i), self.assertRaises(ValueError):
                S.qualify(*args)
        args = run_inputs()
        args[1]['native']['operation'] = 12
        with self.assertRaises(ValueError):
            S.qualify(*args)

    def test_reject_unrelated_symbol_or_unobserved_execution(self):
        for k, v in [('module', 'ole32'), ('export', 'GetSystemInfo'), ('flags', 0), ('argument_count', 0),
                     ('types', [None])]:
            args = run_inputs()
            args[0]['call'][k] = v
            with self.subTest(key=k), self.assertRaises(ValueError):
                S.qualify(*args)
        args = run_inputs()
        args[3][0]['execution'] = args[3][1]['execution']
        with self.assertRaises(ValueError):
            S.qualify(*args)

    def test_success_and_refusals(self):
        words = (0x49534a42, 1, 64, 48)
        self.assertFalse(any(S.decode(struct.pack('<4I', *words) + bytes(48)).values()))
        r = S.decode(struct.pack('<16I', *words, 8, 1, 3, 4, 7, 8, 8, 1, 1, 1, 4, 0))
        self.assertEqual((r['calls'], r['span_errors'], r['retired']), (1, 4, 8))

    def test_report_rejects_malformed_or_leaked_ownership(self):
        valid = [0x49534a42, 1, 64, 48, 1, 1, 0, 0, 1, 1, 1, 1, 1, 1, 0, 0]
        for i in range(len(valid)):
            changed = valid.copy()
            changed[i] ^= 1
            with self.subTest(i=i), self.assertRaises(ValueError):
                S.decode(struct.pack('<16I', *changed))
        with self.assertRaises(ValueError):
            S.decode(bytes(63))

    def test_duplicate_binding_and_unknown_call_sites_fail_closed(self):
        proof = S.qualify(*run_inputs())
        for shared in ('END\n', 'EXTERN GetNativeSystemInfo:PROC\nEND\n', S.SERVICE + '\nEND\n'):
            with self.assertRaises(ValueError):
                S.project(shared, '', proof)
        with self.assertRaises(ValueError):
            S.insert('same\nsame\n', 'same\n', 'changed\n')


if __name__ == '__main__':
    unittest.main()
