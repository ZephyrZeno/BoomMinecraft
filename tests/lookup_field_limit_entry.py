"""Development-only observation of the original MHFR declaring-class rejection.

The branch still returns kind 20. Only the first failed request in a fresh
working directory is recorded. No Java references or process addresses leave
the assembly service.
"""
import struct

REPORT = 'field-limit.bin'
HEADER = (0x314C464D, 1, 32)
IMPORTS = 'EXTERN CreateFileW:PROC\nEXTERN WriteFile:PROC\nEXTERN CloseHandle:PROC\n'
GUARD = ''' mov DWORD PTR [rsp+68],eax
 cmp eax,DWORD PTR [r13+160]
 jae mhf_unsupported
'''
HOOK = GUARD.replace('jae mhf_unsupported', 'jae mhf_dev_declaring_limit')
REJECTION = '''mhf_unsupported:
 mov DWORD PTR [rbx],20
 jmp mhf_done
'''
DIAGNOSTIC = '''mhf_dev_declaring_limit:
 mov DWORD PTR [rbx],20
 mov ecx,DWORD PTR [rsp+68]
 mov edx,DWORD PTR [r13+160]
 mov r8d,DWORD PTR [rsp+144]
 mov r9d,DWORD PTR [rsp+64]
 call boom_dev_field_limit
 jmp mhf_done
'''
WRITER = '''
.const
mhf_dev_filename WORD ''' + ','.join(str(ord(c)) for c in REPORT) + ''',0
.code
PUBLIC boom_dev_field_limit
boom_dev_field_limit PROC FRAME
 sub rsp,136
 .allocstack 136
 .endprolog
 mov DWORD PTR [rsp+64],0314C464Dh
 mov DWORD PTR [rsp+68],1
 mov DWORD PTR [rsp+72],32
 mov DWORD PTR [rsp+76],20
 mov DWORD PTR [rsp+80],ecx
 mov DWORD PTR [rsp+84],edx
 mov DWORD PTR [rsp+88],r8d
 mov DWORD PTR [rsp+92],r9d
 lea rcx,mhf_dev_filename
 mov edx,040000000h
 xor r8d,r8d
 xor r9d,r9d
 mov QWORD PTR [rsp+32],1
 mov QWORD PTR [rsp+40],128
 mov QWORD PTR [rsp+48],0
 call CreateFileW
 cmp rax,-1
 je mhf_dev_done
 mov QWORD PTR [rsp+104],rax
 mov rcx,rax
 lea rdx,[rsp+64]
 mov r8d,32
 lea r9,[rsp+96]
 mov QWORD PTR [rsp+32],0
 call WriteFile
 mov rcx,QWORD PTR [rsp+104]
 call CloseHandle
mhf_dev_done:
 add rsp,136
 ret
boom_dev_field_limit ENDP
'''


def _replace(text, old, new):
    if text.count(old) != 1:
        raise ValueError('Expected exactly one bound field service site')
    return text.replace(old, new, 1)


def restore(text):
    for before, after in ((WRITER, ''), (DIAGNOSTIC, ''), (HOOK, GUARD), (IMPORTS, '')):
        text = _replace(text, before, after)
    return text


def instrument(original, fragment):
    """Only accept the retained field resolver implementation with the known frame layout."""
    code = fragment[fragment.index('; MHFR256/1.'):].rstrip()
    if (original.count(code) != 1 or 'mhf_dev_' in original or 'boom_dev_field_limit' in original
            or ' sub rsp,384\n .allocstack 384\n' not in code
            or ' mov DWORD PTR [rsp+144],r9d\n' not in code
            or ' mov DWORD PTR [rsp+64],eax\n' not in code):
        raise ValueError('Unrecognized field service or local layout')
    text = _replace(original, 'option casemap:none\n', 'option casemap:none\n'+IMPORTS)
    text = _replace(text, GUARD, HOOK)
    text = _replace(text, REJECTION, DIAGNOSTIC+REJECTION)
    text = _replace(text, '\nEND\n', '\n'+WRITER+'END\n')
    if restore(text) != original:
        raise ValueError('Field observation changes are not reversible')
    return text


def decode(raw, *, class_count, type_capacity):
    if len(raw) != HEADER[2]:
        raise ValueError('Truncated or extended field limit record')
    values = struct.unpack('<8I', raw)
    kind, owner, bound, mode, flags = values[3:]
    if (values[:3] != HEADER or kind != 20 or bound != class_count or not bound <= owner < type_capacity
            or mode > 4 or flags & 0xf0000 != 0x40000 or not 1 <= (flags >> 24) & 15 <= 4):
        raise ValueError('Invalid field receiver or declaration bound')
    return dict(kind=kind, declaring_type_id=owner, original_class_count=bound, service=mode,
                reference_kind=(flags >> 24) & 15, flags=flags)
