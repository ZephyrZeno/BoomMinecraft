"""Check exact local WMI statement selection without opening a WMI connection."""
from importlib.util import module_from_spec, spec_from_file_location
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
spec = spec_from_file_location('memory_wql', ROOT / 'scripts/jna-wbem-memory-query.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)
QUERIES = ('SELECT PROCESSORID FROM Win32_Processor',
           'SELECT BANKLABEL,CAPACITY,SPEED,MANUFACTURER,SMBIOSMEMORYTYPE FROM Win32_PhysicalMemory',
           'SELECT BANKLABEL,CAPACITY,SPEED,MANUFACTURER,MEMORYTYPE FROM Win32_PhysicalMemory')


def fixture(suffix, last):
    enum = M.DRIVER + '$PhysicalMemoryProperty' + suffix
    descriptor = 'L' + enum + ';'
    query = M.Q.QUERY

    def method(owner, name, desc):
        return dict(Method=dict(owner=owner, name=name, descriptor=desc, interface=False))

    def row(symbols, codes):
        return dict(symbols=symbols, ops=[dict(opcode=op) for op in codes])

    driver = {'0': dict(Class=query), '4': dict(StringUtf16=list(map(ord, 'Win32_PhysicalMemory'))),
              '6': dict(Class=enum), '8': method(query, '<init>', '(Ljava/lang/String;Ljava/lang/Class;)V'),
              '22': method('oshi/util/platform/windows/WmiQueryHandler', 'queryWMI',
                           '(L' + query + ';)Lcom/sun/jna/platform/win32/COM/WbemcliUtil$WmiResult;')}
    stored = dict(Field=dict(owner=enum, name='$VALUES', descriptor='[' + descriptor))
    values = {'0': stored, '3': method('[' + descriptor, 'clone', '()Ljava/lang/Object;'),
              '6': dict(Class='[' + descriptor)}
    initial = {'65': method(enum, '$values', '()[' + descriptor), '68': stored}
    array = {'1': dict(Class=enum)}
    init_ops, array_ops = [], [8, 189]
    for i, name in enumerate(('BANKLABEL', 'CAPACITY', 'SPEED', 'MANUFACTURER', last)):
        initial[str(13*i)] = dict(Class=enum)
        initial[str(4+13*i)] = dict(StringUtf16=list(map(ord, name)))
        initial[str(7+13*i)] = method(enum, '<init>', '(Ljava/lang/String;I)V')
        field = dict(Field=dict(owner=enum, name=name, descriptor=descriptor))
        initial[str(10+13*i)] = array[str(6+6*i)] = field
        init_ops.extend([187, 89, 18, 3+i, 183, 179])
        array_ops.extend([89, 3+i, 178, 83])
    return (row(driver, []), row(initial, init_ops + [184, 179, 177]), row(array, array_ops + [176]),
            row(values, []), suffix, last)


class MemoryStatement(unittest.TestCase):
    def test_derived_statements(self):
        self.assertEqual([M.Q.STATEMENT, *[M._statement(*fixture(*v)) for v in M.VARIANTS]], list(QUERIES))

    def test_different_table(self):
        rows = fixture(*M.VARIANTS[0])
        rows[0]['symbols']['4']['StringUtf16'].append(0)
        with self.assertRaises(ValueError):
            M._statement(*rows)

    def test_wildcard(self):
        rows = fixture(*M.VARIANTS[1])
        rows[1]['symbols']['4']['StringUtf16'] = [42]
        with self.assertRaises(ValueError):
            M._statement(*rows)

    def test_reordered_enum(self):
        rows = fixture(*M.VARIANTS[0])
        symbols = rows[2]['symbols']
        symbols['6'], symbols['12'] = symbols['12'], symbols['6']
        with self.assertRaises(ValueError):
            M._statement(*rows)

    def test_foreign_array(self):
        rows = fixture(*M.VARIANTS[0])
        rows[3]['symbols']['6'] = dict(Class='[Ljava/lang/Object;')
        with self.assertRaises(ValueError):
            M._statement(*rows)

    def test_missing_source(self):
        with self.assertRaises(ValueError):
            M.qualify([], {})


def probe():
    data = [M._word('jqx_query', QUERIES[0]), M._memory_words('jqx_physical', QUERIES[1]),
            M._memory_words('jqx_legacy', QUERIES[2])]
    cases = []
    for text in QUERIES:
        for value, length, ok in ((text, len(text), 1), (text, len(text) - 1, 0), (text, len(text) + 1, 0),
                                  ('x' + text[1:], len(text), 0), (text[:-1] + 'x', len(text), 0),
                                  (text[:12] + '\0' + text[13:], len(text), 0),
                                  (text[:3] + chr(256 + ord(text[3])) + text[4:], len(text), 0)):
            name = 'query_case_' + str(len(cases))
            units = [str(ord(c)) for c in value] + ['0']
            data.append(name + ''.join(' WORD ' + ','.join(units[i:i+24]) + '\n'
                                       for i in range(0, len(units), 24)))
            cases.append(f' lea rcx,{name}\n mov edx,{length}\n call jqx_match_query\n cmp eax,{ok}\n jne bad\n')
    return ('option casemap:none\nEXTERN ExitProcess:PROC\n.const\n' + ''.join(data)
            + '.code\n' + M.MATCHER.read_text('utf8') + '\nstart_test PROC FRAME\n sub rsp,40\n'
            ' .allocstack 40\n .endprolog\n' + ''.join(cases) +
            ' xor ecx,ecx\n mov edx,39\n call jqx_match_query\n test eax,eax\n jnz bad\n'
            ' xor ecx,ecx\n call ExitProcess\nbad:\n mov ecx,1\n call ExitProcess\nstart_test ENDP\nEND\n')


@unittest.skipUnless(os.name == 'nt' and os.environ.get('BOOM_TEST_ML64')
                     and os.environ.get('BOOM_TEST_KERNEL32'), 'Requires Windows x64 build tools')
class NativeQuery(unittest.TestCase):
    def test_counted_utf16(self):
        ml = Path(os.environ['BOOM_TEST_ML64']).resolve(strict=True)
        kernel = Path(os.environ['BOOM_TEST_KERNEL32']).resolve(strict=True)
        base = ROOT / '.boom'
        base.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=base, prefix='wql-') as folder:
            work = Path(folder)
            (work / 'test.asm').write_bytes(probe().encode('ascii'))
            for argv in ([ml, '/nologo', '/c', 'test.asm'],
                         [ml.with_name('link.exe'), '/nologo', '/entry:start_test', '/nodefaultlib',
                          '/subsystem:console', '/machine:x64', '/cgthreads:1', 'test.obj', kernel],
                         [work / 'test.exe']):
                r = subprocess.run(argv, cwd=work, creationflags=subprocess.CREATE_NO_WINDOW,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   timeout=30)
                self.assertEqual(r.returncode, 0, r.stdout.decode(errors='replace'))


if __name__ == '__main__':
    unittest.main()
