"""Run the actual MASM name resolver over both original name directories on Win64.

This fixture calls the no-allocation lookup procedure only. It does not publish
mirrors or initialize classes. The server entry must verify those separately.
"""
from collections import Counter
import ctypes
import json
from pathlib import Path
import re
import subprocess
import zipfile


def require(value, message):
    if not value:
        raise ValueError(message)


def fixture(builtin, bootstrap):
    """Keep production directories, assembly procedures and array index verbatim."""
    def procedure(label):
        start = builtin.index(label + ' PROC PRIVATE FRAME\n')
        end = builtin.index(label + ' ENDP\n', start) + len(label + ' ENDP\n')
        return builtin[start:end]

    # Only the four name-directory pointers and the bootstrap pool are used by
    # these procedures. No heap, class initialization or VM callbacks are linked.
    keep = {'boom_java_class_lookup_pool', 'boom_java_class_lookup_rows',
            'boom_java_class_lookup_names', 'boom_class_lookup_domain_rows',
            'boom_class_lookup_domain_units'}

    def directory(text, label, end):
        start = text.index(label + ' DWORD ')
        chunk = text[start:text.index(end, start)]
        return re.sub(r'OFFSET (\w+)', lambda m: m[0] if m[1] in keep else '0', chunk)

    boot = directory(bootstrap, 'boom_java_class_lookup_pool', '\n.code\n')
    app = directory(builtin, 'boom_class_lookup_loader_config', '; Private helpers over')
    arrays = builtin[builtin.index('boom_class_lookup_array_next LABEL DWORD'):builtin.rindex('\nEND\n')]
    return ('option casemap:none\n.const\nALIGN 8\n' + boot + '\nALIGN 8\n' + app +
            '\nALIGN 4\n' + arrays + '\n.code\n' + procedure('jfn_find_domain') +
            procedure('jfn_lookup_builtin_name') + """
PUBLIC lookup_test
lookup_test PROC FRAME
 sub rsp,56
 .allocstack 56
 .endprolog
 call jfn_lookup_builtin_name
 mov rcx,QWORD PTR [rsp+96]
 mov DWORD PTR [rcx],eax
 mov DWORD PTR [rcx+4],edx
 mov DWORD PTR [rcx+8],r8d
 mov DWORD PTR [rcx+12],r9d
 add rsp,56
 ret
lookup_test ENDP
END
""")


def build(out, tools, builtin, bootstrap):
    out = Path(out).resolve()
    out.mkdir()
    asm, obj, dll = [out / ('lookup.' + suffix) for suffix in ('asm', 'obj', 'dll')]
    asm.write_text(fixture(builtin, bootstrap), encoding='utf8', newline='\n')
    commands = [
        [tools / 'ml64.exe', '/nologo', '/c', '/Fo' + str(obj), asm],
        [tools / 'link.exe', '/nologo', '/dll', '/noentry', '/nodefaultlib',
         '/noimplib', '/noexp', '/export:lookup_test', '/out:' + str(dll), obj],
    ]
    for command in commands:
        with (out / (command[0].stem + '.log')).open('xb') as log:
            subprocess.run(command, cwd=out, stdout=log, stderr=subprocess.STDOUT,
                           creationflags=subprocess.CREATE_NO_WINDOW, timeout=180, check=True)
    return dll


def run(dll, summary, source_classes, checked):
    library = ctypes.WinDLL(str(dll))
    probe = library.lookup_test
    probe.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint32,
                      ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]
    probe.restype = None
    result = (ctypes.c_uint32 * 4)()
    counts = Counter()

    def expect(name, domain, initiator, uid, available, array):
        for coder, codec in enumerate(('latin1', 'utf-16-le')):
            try:
                raw = name.encode(codec, 'surrogatepass')
            except UnicodeEncodeError:
                continue
            probe(raw, len(raw) >> coder, coder, initiator, result)
            if initiator < domain:
                wanted = 'unavailable' if array else 'missing'
            else:
                wanted = ('array' if array else 'ordinary') if available else 'unavailable'
            if wanted == 'unavailable':
                ok = result[1] == 20
            elif wanted == 'missing':
                ok = result[1] == 0 and result[0] == 0xffffffff
            else:
                ok = tuple(result) == (uid, 0, domain, 3 if array else 1)
            require(ok, (name, initiator, domain, coder, uid, wanted, tuple(result)))
            counts[wanted] += 1
            counts[codec] += 1

    meta = summary['class_literals']
    with zipfile.ZipFile(checked(meta['index'])) as archive, archive.open('types.jsonl') as data:
        mirrors = {item['type_id']: item for item in map(json.loads, data)}
    original = {}
    with checked(source_classes).open(encoding='utf8') as stream:
        for row in map(json.loads, stream):
            if row['name'] == 'module-info' or row['origin'].get('generated'):
                continue
            loader = meta['loader_keys'].index(row['origin']['loader'])
            original.setdefault(row['name'].replace('/', '.'), {})[loader] = row['id']
    with checked(summary['array_types']).open(encoding='utf8') as stream:
        for row in map(json.loads, stream):
            loader = meta['loader_keys'].index(row['defining_loader'])
            original.setdefault(row['descriptor'].replace('/', '.'), {})[loader] = row['id']
    for name, candidates in original.items():
        first = min(candidates)
        uid = candidates[first]
        for initiator in range(3):
            expect(name, first, initiator, uid, uid in mirrors, name.startswith('['))
    for initiator in range(3):
        for invalid in ('[', '[V', '[I;', '[L;', '[L[B;', '[Ljava/lang/String;',
                        '[Ljava.lang.String', '[[Lunknown.Missing;', '[' * 256 + 'I'):
            expect(invalid, 3, initiator, None, False, True)
        for absent in ('', 'int', 'java/lang/Object', 'no.such.Type'):
            expect(absent, 3, initiator, None, False, False)
    for length, coder, key in ((65536, 0, 0), (2, 2, 0), (2, 0, 3)):
        probe(b'[B', length, coder, key, result)
        require(result[1] == 7, 'Expected invalid lookup arguments')
    return dict(counts=dict(counts), names=len(original), invalid_arguments=3,
                calls=counts['latin1'] + counts['utf-16-le'] + 3)
