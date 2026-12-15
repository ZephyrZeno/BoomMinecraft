"""Bound deeper Java calls in the MASM build, before assembling any COFF.

Only specialize complete generated Context32 guards. Keep the emitter's limit
label (including the Java exception and method ID), the increment, trace entry
and all exit paths. The input and output are bytes to preserve source identity.
"""
import re
from collections import Counter
from hashlib import sha256


FAST_DEPTH = 128
MAX_DEPTH = 256
MIN_REMAINING = 1 << 20
HELPER = b'boom_java_check_deep_stack'
DECLARATION = b'EXTERN ' + HELPER + b':PROC'
PREFIX = b'boom_java_depth_ok_'

# Leaf depth tests must not clobber the Java argument registers. The new slow
# path has the same contract, except that it returns the denial bit in CF.
# Save the caller's last error as well. rsp+0..31 is Win64 call home space.
STACK_CHECK = f"""\
option casemap:none
EXTERN GetCurrentThreadStackLimits:PROC
EXTERN GetLastError:PROC
EXTERN SetLastError:PROC
PUBLIC {HELPER.decode()}
.code
{HELPER.decode()} PROC FRAME
 push rbp
 .pushreg rbp
 sub rsp,208
 .allocstack 208
 mov rbp,rsp
 .setframe rbp,0
 .endprolog
 mov QWORD PTR [rsp+48],rax
 mov QWORD PTR [rsp+56],rcx
 mov QWORD PTR [rsp+64],rdx
 mov QWORD PTR [rsp+72],r8
 mov QWORD PTR [rsp+80],r9
 mov QWORD PTR [rsp+88],r10
 mov QWORD PTR [rsp+96],r11
 movaps XMMWORD PTR [rsp+112],xmm0
 movaps XMMWORD PTR [rsp+128],xmm1
 movaps XMMWORD PTR [rsp+144],xmm2
 movaps XMMWORD PTR [rsp+160],xmm3
 movaps XMMWORD PTR [rsp+176],xmm4
 movaps XMMWORD PTR [rsp+192],xmm5
 call GetLastError
 mov DWORD PTR [rsp+104],eax
 lea rcx,[rsp+32]
 lea rdx,[rsp+40]
 call GetCurrentThreadStackLimits
 mov ecx,DWORD PTR [rsp+104]
 call SetLastError
 mov rax,rsp
 mov rcx,QWORD PTR [rsp+32]
 test rcx,rcx
 jz deep_deny
 cmp rax,QWORD PTR [rsp+40]
 jae deep_deny
 sub rax,rcx
 jc deep_deny
 cmp rax,{MIN_REMAINING}
 jmp deep_restore
deep_deny:
 stc
deep_restore:
 movaps xmm0,XMMWORD PTR [rsp+112]
 movaps xmm1,XMMWORD PTR [rsp+128]
 movaps xmm2,XMMWORD PTR [rsp+144]
 movaps xmm3,XMMWORD PTR [rsp+160]
 movaps xmm4,XMMWORD PTR [rsp+176]
 movaps xmm5,XMMWORD PTR [rsp+192]
 mov r11,QWORD PTR [rsp+96]
 mov r10,QWORD PTR [rsp+88]
 mov r9,QWORD PTR [rsp+80]
 mov r8,QWORD PTR [rsp+72]
 mov rdx,QWORD PTR [rsp+64]
 mov rcx,QWORD PTR [rsp+56]
 mov rax,QWORD PTR [rsp+48]
 lea rsp,[rbp+208]
 pop rbp
 ret
{HELPER.decode()} ENDP
END
""".encode()

GUARD = re.compile(
    rb'cmp DWORD PTR \[(r[bc]x)\+12\], ?128(\r?\n)( +)'
    rb'jae ((boom|lambda|wtz|hnam|dnsm|sbn|crcb|gsig)_m([0-9]+)(_body_stack_limit|_stack_limit|_limit))'
    rb'\2\3inc DWORD PTR \[\1\+12\](?=\2)')
FRAME = re.compile(rb'boom_m([0-9]+)(_body)? PROC FRAME\r?\n')
ALLOC = re.compile(rb'\.allocstack +([0-9]+)')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def validate_site(source, match):
    reg, nl, indent, label, family, uid, suffix = match.groups()
    fail = b'\n' + label + b':' + nl
    start = source.rfind(b' PROC', 0, match.start())
    declaration = source.rfind(b'\n', 0, start) + 1
    entry = FRAME.match(source, declaration)
    require(entry and entry[1] == uid, 'Depth check outside its Java frame')
    body = bool(entry[2])
    if family == b'boom':
        expected = b'_body_stack_limit' if body else b'_limit'
        require(reg == b'rcx' and suffix == expected, 'Wrong method guard')
    elif family == b'lambda':
        require(reg == b'rbx' and body and suffix == b'_stack_limit', 'Wrong lambda guard')
    else:
        require(reg == b'rbx' and not body and suffix == b'_limit', 'Wrong bridge guard')

    preamble = source[entry.end():match.start()]
    sizes = ALLOC.findall(preamble)
    require(len(sizes) == 1 and int(sizes[0]) >= 32 and preamble.count(b'.endprolog') == 1
            and (int(sizes[0]) + 8 * preamble.count(b'.pushreg')) % 16 == 8
            and b' ENDP' not in preamble, 'Missing Win64 call frame')
    end = source.find(b' ENDP', match.end())
    branch = source.find(fail, match.end(), end)
    require(end >= 0 and branch >= 0 and source.find(fail, branch + 1, end) < 0,
            'Missing or duplicate stack failure label')
    require(source.find(b'call boom_trace_enter', match.end(), branch) >= 0,
            'Expected a Java trace entry')
    # Match the original kind, PC and UID where the emitter supplies all three.
    dest = b'r10' if body and reg == b'rcx' else reg
    failure = b''
    if dest == b'r10':
        failure += b'mov r10,QWORD PTR [rsp+48]\n'
    failure += b'mov DWORD PTR [' + dest + b'],10\n'
    if body:
        failure += (b'mov DWORD PTR [' + dest + b'+4],0\nmov DWORD PTR [' +
                    dest + b'+8],' + uid + b'\n')
    offset = branch + len(fail)
    actual = source[offset:offset + 240].replace(b'\r', b'').replace(b', ', b',')
    require(actual.replace(indent + b'mov ', b'mov ').startswith(failure),
            'StackOverflowError edge changed')
    return label, reg, nl, indent


def project(source, expected):
    """Require the caller's independently inventoried number of depth checks."""
    require(isinstance(source, bytes) and type(expected) is int and expected > 0,
            'An original MASM unit and a positive guard count are required')
    require(HELPER not in source and PREFIX not in source, 'Depth guard already installed')
    sites = set()
    counts = Counter()
    pieces = []
    cursor = 0
    for match in GUARD.finditer(source):
        label, reg, nl, indent = validate_site(source, match)
        require(label not in sites, 'Duplicate Java depth guard')
        sites.add(label)
        counts[reg.decode()] += 1
        skip = PREFIX + label
        extra = (nl + indent).join([
            b'jb ' + skip,
            b'cmp DWORD PTR [' + reg + b'+12], ' + str(MAX_DEPTH).encode(),
            b'jae ' + label,
            b'call ' + HELPER,
            b'jc ' + label,
        ]) + nl + skip + b':' + nl + indent
        # Insert before the original jae, replacing only that one branch.
        left = match.start(4) - len(b'jae ')
        right = match.end(4) + len(nl) + len(indent)
        pieces.extend((source[cursor:left], extra))
        cursor = right
    require(len(sites) == expected, 'Incomplete Java guard inventory')
    pieces.append(source[cursor:])
    nl = b'\r\n' if b'\r\n' in source[:512] else b'\n'
    result = b''.join(pieces)
    insert = result.rfind(b'\n', 0, result.index(b' PROC FRAME')) + 1
    result = result[:insert] + DECLARATION + nl + result[insert:]
    return result, dict(sites=len(sites), registers=dict(counts),
                        original_sha256=sha256(source).hexdigest(),
                        projected_sha256=sha256(result).hexdigest(),
                        fast_depth=FAST_DEPTH, max_depth=MAX_DEPTH, min_remaining=MIN_REMAINING,
                        helper_sha256=sha256(STACK_CHECK).hexdigest())
