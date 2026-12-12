"""Build a separate diagnostic kernel for failed java.base LambdaForm requests.

The output contains transient VM references. Use a fresh isolated development
working directory. The selected player kernel never imports this fixture.
"""
import hashlib
from pathlib import Path
import re

BODY = Path(__file__).with_name('fixtures')/'lookup_hidden_request.asm.inc'
REPORT = 'class-request.bin'
IMPORTS = 'EXTERN CreateFileW:PROC\nEXTERN WriteFile:PROC\nEXTERN CloseHandle:PROC\n'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def replace(source, before, after):
    require(source.count(before) == 1, 'Unique source anchor required')
    return source.replace(before, after, 1)


def diagnostic_body():
    # The filename resides in the leaf's stack frame, outside the 256-byte record.
    name = (REPORT+'\0').encode('utf-16le')
    name += bytes(-len(name) % 8)
    require(len(name) <= 48, 'Filename exceeds local capacity')
    moves = []
    for index in range(0, len(name), 8):
        value = int.from_bytes(name[index:index+8], 'little')
        moves.append(f' mov r10,0{value:016X}h\n mov QWORD PTR [rsp+{352+index}],r10\n')
    return replace(BODY.read_text('ascii').rstrip()+'\n', '; CLASS_REQUEST_FILENAME\n', ''.join(moves))


def project(previous):
    start = 'hcd6_define0 PROC PRIVATE FRAME\n'
    end = 'hcd6_define0 ENDP\n'
    require(previous.count(start) == previous.count(end) == 1 and
            'boom_dev_record_request' not in previous and ' call boom_class_define_lookup_named\n' in previous,
            'The selected Lookup definition kernel is required')
    old = previous[previous.index(start):previous.index(end)]
    require(' sub rsp,280\n .allocstack 280\n' in old and
            not re.search(r'rsp\+2(?:6[5-9]|7\d)|QWORD PTR \[rsp\+264\]', old),
            'Reserved diagnostic flag would overlap the current definition frame')
    init = ' mov DWORD PTR [rsp+132],eax\n test rbx,rbx\n'
    checked = ' cmp rax,QWORD PTR [rbp-16]\n ja hcd6_bounds\n'
    finish = 'hcd6_finally:\n'
    changes = [
        (init, ' mov DWORD PTR [rsp+268],eax\n'+init),
        (checked, checked+' mov DWORD PTR [rsp+268],1\n'),
        (finish, finish+""" cmp DWORD PTR [rsp+268],1
 jne rq_resume
 cmp DWORD PTR [rbx],20
 jne rq_resume
 mov rcx,rbx
 mov rdx,rsi
 mov r8d,DWORD PTR [rsp+264]
 mov r9,rdi
 call boom_dev_record_request
rq_resume:
""")]
    current = old
    for before, after in changes:
        current = replace(current, before, after)
    body = diagnostic_body()
    source = replace(previous, old, current)
    source = replace(source, 'option casemap:none\n', 'option casemap:none\n'+IMPORTS)
    source = replace(source, '\nEND\n', '\n'+body+'END\n')
    inverse = replace(replace(source, IMPORTS, ''), body, '')
    for before, after in reversed(changes):
        inverse = replace(inverse, after, before)
    require(inverse == previous, 'The full original kernel must be recoverable')
    return source, dict(verified=True, whole_source_inverse=True, report=REPORT, report_header_bytes=256,
                        kernel_sha256=hashlib.sha256(previous.encode('ascii')).hexdigest(),
                        diagnostic_sha256=hashlib.sha256(source.encode('ascii')).hexdigest(),
                        after_checked_error_only=True, full_game_ready=False)
