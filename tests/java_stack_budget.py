"""Exercise both depth boundaries, including a native Win64 stack-size test."""
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


def load(name):
    path = Path(__file__).resolve().parents[1] / 'scripts' / (name + '.py')
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


B = load('java-stack-budget-source')
C = load('serializable-comparator-assembly')
METHOD = b"""\
boom_m72_body PROC FRAME
 sub rsp,56
 .allocstack 56
 .endprolog
 mov QWORD PTR [rsp+48],rcx
 cmp DWORD PTR [rcx+12], 128
 jae boom_m72_body_stack_limit
 inc DWORD PTR [rcx+12]
 call boom_trace_enter
 mov rcx,QWORD PTR [rsp+48]
 dec DWORD PTR [rcx+12]
 jmp method_exit
boom_m72_body_stack_limit:
 mov r10,QWORD PTR [rsp+48]
 mov DWORD PTR [r10],10
 mov DWORD PTR [r10+4],0
 mov DWORD PTR [r10+8],72
 xor eax,eax
method_exit:
 add rsp,56
 ret
boom_m72_body ENDP
"""
LAMBDA = b"""\
boom_m73_body PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 cmp DWORD PTR [rbx+12],128
 jae lambda_m73_stack_limit
 inc DWORD PTR [rbx+12]
 call boom_trace_enter
 dec DWORD PTR [rbx+12]
 jmp lambda_exit
lambda_m73_stack_limit:
 mov DWORD PTR [rbx],10
 mov DWORD PTR [rbx+4],0
 mov DWORD PTR [rbx+8],73
 xor eax,eax
lambda_exit:
 add rsp,48
 pop rbx
 ret
boom_m73_body ENDP
"""


class Projection(unittest.TestCase):
    def test_both_abis_and_unrelated_validation(self):
        validation = b' cmp DWORD PTR [rsi+12],128\n jne sw_valid_bad\n'
        result, plan = B.project(METHOD + validation + LAMBDA, 2)
        self.assertEqual(plan['registers'], {'rcx': 1, 'rbx': 1})
        self.assertIn(validation, result)
        self.assertEqual(result.count(B.DECLARATION), 1)
        self.assertEqual(result.count(b'call ' + B.HELPER), 2)
        for method, label in ((METHOD, b'boom_m72_body'), (LAMBDA, b'lambda_m73')):
            self.assertIn(method[method.index(b'inc DWORD PTR'):], result)
            self.assertIn(b'jc ' + label + b'_stack_limit\n', result)

    def test_crlf_source(self):
        source = METHOD.replace(b'\n', b'\r\n')
        actual, _ = B.project(source, 1)
        self.assertNotIn(b'\n', actual.replace(b'\r\n', b''))

    def test_wrong_count_and_duplicate(self):
        for assembly, count in ((METHOD, 2), (METHOD, 0), (METHOD + METHOD, 2),
                                (B.project(METHOD, 1)[0], 1)):
            with self.assertRaises(ValueError):
                B.project(assembly, count)

    def test_reject_changed_generator(self):
        for old, new in ((b'jae ', b'je '), (b'inc DWORD', b'dec DWORD'),
                         (b'[r10],10', b'[r10],20'), (b'[r10+8],72', b'[r10+8],71'),
                         (b'call boom_trace_enter', b'nop'), (b'.allocstack 56', b'.allocstack 48'),
                         (b'.endprolog', b''), (b'boom_m72_body PROC', b'boom_m71_body PROC'),
                         (b'body_stack_limit:', b'bad:')):
            with self.subTest(old=old), self.assertRaises(ValueError):
                B.project(METHOD.replace(old, new), 1)

    def test_serialized_comparator_reports_write_replace(self):
        methods = [{}, {}, dict(id=12), dict(id=19)]
        source = ('.code\nPUBLIC boom_m12\n call boom_object_check\n jz lambda_m12_throw\n'
                  + C.pc(12, 1) + ' jmp lambda_m12_done\n call boom_trace_leave\n'
                  'lambda_m12_stack_limit:\n mov DWORD PTR [rbx+8],12\nboom_m12_body ENDP\n')
        _, tail = C._method_frame(source, dict(methods=methods))
        self.assertIn('lambda_m19_stack_limit:\n mov DWORD PTR [rbx+8],19\n', tail)


class Batch(unittest.TestCase):
    def setUp(self):
        self.batch = load('assemble-java-stack-budget')
        self.code = bytes.fromhex('81790c800000000f8300010000')
        self.data = self.obj(self.code, False)
        self.method = self.obj(self.code)

    @staticmethod
    def obj(code, executable=True):
        import struct
        data = bytearray(60)
        struct.pack_into('<HH', data, 0, 0x8664, 1)
        struct.pack_into('<II', data, 36, len(code), 60)
        struct.pack_into('<I', data, 56, 0x20000000 if executable else 0x40000000)
        return bytes(data) + code

    @staticmethod
    def pair(index, code):
        from hashlib import sha256
        return dict(object=f'new-{index}', projected_sha256=sha256(code).hexdigest(),
                    normalized_sha256='a' * 64, paired_sha256='a' * 64)

    def test_order_unchanged_input_and_one_helper(self):
        table = {'one': self.method, 'data': self.data, 'two': self.obj(self.code[:7] + b'\x73\x40')}
        result = self.batch.assemble(table, table.__getitem__, lambda i, _: METHOD, self.pair)
        self.assertEqual(result['objects'], ['new-0', 'data', 'new-2', 'new-None'])
        self.assertEqual(result['sites'], 2)

    def test_no_match_does_not_require_source_or_helper(self):
        other = self.obj(bytes.fromhex('817e0c800000007505'))
        result = self.batch.assemble([self.data, other], bytes, None, None)
        self.assertEqual(result, dict(objects=[self.data, other], changes=[], sites=0))

    def test_reject_invalid_or_processed_object(self):
        for obj in [self.method[:18], self.method[:39], self.method[:-1],
                    self.obj(self.code[:7] + b'\x72\x18')]:
            with self.assertRaises(ValueError):
                self.batch.inventory(obj)

    def test_reject_wrong_pair_cache_identity(self):
        for field in ('normalized_sha256', 'projected_sha256', 'paired_sha256', 'object'):
            with self.subTest(field=field), self.assertRaises(ValueError):
                def mismatch(i, code):
                    return dict(self.pair(i, code), **{field: ''})
                self.batch.assemble([self.method], bytes, lambda i, _: METHOD, mismatch)

    def test_reuse_and_append_keep_one_helper(self):
        def read(obj):
            return obj if isinstance(obj, bytes) else obj.encode()

        first = self.batch.assemble([self.method, self.data], read, lambda i, _: METHOD, self.pair)
        calls = []

        def assemble(i, code):
            calls.append(i)
            return self.pair(i, code)

        second = self.batch.assemble([self.method, self.data, self.method], read, lambda i, _: LAMBDA,
                                     assemble, previous=([self.method, self.data], first))
        self.assertEqual(calls, [2])
        self.assertEqual(second['objects'], ['new-0', self.data, 'new-2', 'new-None'])
        self.assertEqual(second['sites'], 2)
        self.assertEqual(second['changes'][0], first['changes'][0])
        self.assertEqual(second['changes'][1]['policy']['registers'], {'rbx': 1})

    def test_replaced_slot_and_removal_of_final_guard(self):
        old = self.batch.assemble([self.method], bytes, lambda i, _: METHOD, self.pair)
        prior = ([self.method], old)
        result = self.batch.assemble([self.data], bytes, None, None, previous=prior)
        self.assertEqual(result, dict(objects=[self.data], changes=[], sites=0))
        changed = self.obj(self.code + b'\x90')

        def assemble(i, code):
            return dict(self.pair(i, code), object='rebuilt')

        next_plan = self.batch.assemble([changed], lambda obj: obj, lambda i, _: LAMBDA,
                                        assemble, previous=prior)
        self.assertEqual(next_plan['objects'], ['rebuilt', 'new-None'])
        self.assertEqual(next_plan['changes'][0]['policy']['registers'], {'rbx': 1})

    def test_recheck_cached_bytes_and_policy(self):
        for broken in ('object', 'helper', 'policy', 'duplicate', 'count'):
            old = self.batch.assemble([self.method], bytes, lambda i, _: METHOD, self.pair)
            if broken == 'policy':
                old['changes'][0]['policy']['max_depth'] += 1
            elif broken == 'duplicate':
                old['changes'].append(old['changes'][0])
            elif broken == 'count':
                old['sites'] = 2

            def read(ref):
                if ref == {'object': 'new-0', 'helper': 'new-None'}.get(broken):
                    raise ValueError('Cached file changed')
                return ref
            with self.subTest(broken=broken), self.assertRaises(ValueError):
                self.batch.assemble([self.method], read, None, None, previous=([self.method], old))


class Linked(unittest.TestCase):
    def setUp(self):
        self.check = load('java-stack-budget-linked')
        _, self.policy = B.project(METHOD, 1)
        # +7 jb +33, +16 jae +40, +22 call +512, +27 jc +40, +33 inc
        self.code = (bytes.fromhex('81790c80000000 7218 81790c00010000 0f8312000000 '
                                   'e8e5010000 0f8207000000 ff410c') + bytes(12))

    def verify(self, code, end=48):
        return self.check.verify(code, 4096, [(4096, 4096 + end, 0)], 4608, self.policy)

    def test_machine_guard(self):
        self.assertEqual(self.verify(self.code), dict(sites=1, rcx=1, rbx=0))

    def test_short_branches(self):
        code = bytes.fromhex('81790c80000000 7210 81790c00010000 7316 '
                             'e8e9010000 720f ff410c') + bytes(20)
        self.assertEqual(self.verify(code)['sites'], 1)

    def test_corrupt_depth_call_destinations_and_register(self):
        for off in (3, 7, 8, 10, 13, 17, 18, 22, 23, 28, 29, 34):
            with self.subTest(byte=off), self.assertRaises(ValueError):
                code = bytearray(self.code)
                code[off] ^= 1
                self.verify(bytes(code))

    def test_truncated_or_cross_method(self):
        for n in (0, 8, 21, 25, 30, 35, 40):
            with self.subTest(size=n), self.assertRaises(ValueError):
                self.verify(self.code[:n])
        with self.assertRaises(ValueError):
            self.verify(self.code, 40)


def fixture(large):
    cases = []
    for uid in (72, 73):
        for depth in (0, 127, 128, 255, 256, 0xffffffff):
            ok = depth < 128 or (depth < 256 and large)
            cases.append(f"""
 mov ecx,7654
 call SetLastError
 mov DWORD PTR [state],0
 mov DWORD PTR [state+4],0
 mov DWORD PTR [state+8],0
 mov DWORD PTR [state+12],{depth}
 lea rcx,state
 mov edx,79
 mov r8d,80
 mov r9d,81
 mov r10d,82
 mov r11d,83
 mov eax,84
 movd xmm0,eax
 movd xmm5,eax
 call boom_m{uid}_body
 cmp eax,{1 if ok else 0}
 jne failed
 cmp DWORD PTR [state+12],{depth}
 jne failed
 cmp DWORD PTR [state],{0 if ok else 10}
 jne failed
 cmp DWORD PTR [state+4],0
 jne failed
 cmp DWORD PTR [state+8],{0 if ok else uid}
 jne failed
 call GetLastError
 cmp eax,7654
 jne failed
""")
    # The sentinel trace function observes the machine state immediately
    # after increment. This fixture never loads a game class or runtime.
    begin = b"""\
option casemap:none
EXTERN ExitProcess:PROC
EXTERN GetLastError:PROC
EXTERN SetLastError:PROC
.data
state DWORD 8 DUP(0)
.code
boom_trace_enter PROC
 cmp eax,84
 jne bad_args
 lea rax,state
 cmp rax,rcx
 jne bad_args
 cmp edx,79
 jne bad_args
 cmp r8d,80
 jne bad_args
 cmp r9d,81
 jne bad_args
 cmp r10d,82
 jne bad_args
 cmp r11d,83
 jne bad_args
 movd eax,xmm0
 cmp eax,84
 jne bad_args
 movd eax,xmm5
 cmp eax,84
 jne bad_args
 mov eax,1
 ret
bad_args:
 mov eax,2
 ret
boom_trace_enter ENDP
"""
    main = """\
PUBLIC test_entry
test_entry PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
""" + ''.join(cases) + """
 xor ecx,ecx
 call ExitProcess
failed:
 mov ecx,1
 call ExitProcess
test_entry ENDP
END
"""
    return B.project(begin + METHOD + LAMBDA + main.encode(), 2)[0]


@unittest.skipUnless(os.name == 'nt' and os.environ.get('BOOM_TEST_ML64')
                     and os.environ.get('BOOM_TEST_KERNEL32'), 'Requires Windows x64 build tools')
class Win64Stack(unittest.TestCase):
    def exercise(self, reserve):
        ml = Path(os.environ['BOOM_TEST_ML64']).resolve(strict=True)
        kernel = Path(os.environ['BOOM_TEST_KERNEL32']).resolve(strict=True)
        base = Path(__file__).resolve().parents[1] / '.boom'
        base.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=base, prefix='stack-budget-') as folder:
            root = Path(folder)

            def run(*args):
                result = subprocess.run(args, cwd=root, creationflags=subprocess.CREATE_NO_WINDOW,
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                        timeout=30, stdin=subprocess.DEVNULL)
                self.assertEqual(result.returncode, 0, result.stdout.decode(errors='replace'))
            for name, text in [('guard', B.STACK_CHECK), ('test', fixture(reserve > B.MIN_REMAINING))]:
                (root / (name + '.asm')).write_bytes(text)
                run(ml, '/nologo', '/c', name + '.asm')
            run(ml.with_name('link.exe'), '/nologo', '/nodefaultlib', '/entry:test_entry',
                '/subsystem:console', '/machine:x64', '/cgthreads:1', f'/stack:{reserve}',
                '/out:test.exe', 'guard.obj', 'test.obj', kernel)
            run(root / 'test.exe')

    def test_half_megabyte_stack(self):
        self.exercise(512 << 10)

    def test_eight_megabyte_stack(self):
        self.exercise(8 << 20)


if __name__ == '__main__':
    unittest.main()
