"""Project a bootstrap Lookup.defineClass route onto the existing ASM services.

The strong named request uses neither hidden slots nor defineClass1 admission.
It shares the reservation, domain publication, commit and abort machinery.
"""
import hashlib
import re
from pathlib import Path

FRAGMENT = Path(__file__).resolve().parents[1] / 'native/providers/class_define_lookup_named.asm.inc'
ENTRY = 'boom_class_define_lookup_named'
KERNEL = 'hidden-class-definition-kernel'
SERVICE = 'bootstrap-Class-definition-service'
CHANGED = {
    KERNEL: ['hcd6_define0'],
    SERVICE: ['cdb_name_matches', 'cdb_define_transaction', 'cdb_bind_generated_bootstrap_null', ENTRY],
}


def require(value, reason):
    if not value:
        raise ValueError(reason)


def digest(source):
    return hashlib.sha256(source.encode('utf8')).hexdigest()


def replace(source, before, after):
    require(source.count(before) == 1, 'Expected a unique ASM splice site: '+before.splitlines()[0])
    return source.replace(before, after, 1)


def restore(source, proof):
    require(digest(source) == proof['after'], 'Projected service source differs')
    for before, after in reversed(proof['changes']):
        source = replace(source, after, before)
    require(digest(source) == proof['before'], 'Original service source differs')
    return source


def project(role, previous):
    require(role in CHANGED and previous.endswith('END\n') and ENTRY not in previous,
            'Complete unmodified definition service required')
    source = previous
    changes = []

    def edit(before, after, procedure=None):
        nonlocal source
        if procedure:
            start = source.index('\n'+procedure+' PROC ')
            end = source.index('\n'+procedure+' ENDP', start)
            require(before in source[start:end], 'ASM splice outside '+procedure)
        source = replace(source, before, after)
        changes.append([before, after])

    if role == KERNEL:
        header = 'option casemap:none\n'
        edit(header, header+'EXTERN boom_class_define_builtin_pool:BYTE\nEXTERN '+ENTRY+':PROC\n')
        bounds = ' add rbp,rcx\n cmp DWORD PTR [rdi+4],1\n je hcd6_bytes_legacy\n'
        edit(bounds, """ cmp QWORD PTR [rsi+64],4
 jne hcd6_check_hidden_bytes
 ; Strong named definitions have no class data or hidden template.
 cmp DWORD PTR [rdi+4],6
 jne hcd6_unsupported
 mov rax,QWORD PTR [rsi]
 or rax,QWORD PTR [rsi+32]
 or rax,QWORD PTR [rsi+48]
 or rax,QWORD PTR [rsi+56]
 or rax,QWORD PTR [rsi+72]
 jnz hcd6_unsupported
 mov DWORD PTR [rsp+132],-1
 mov QWORD PTR [rsp+112],0
 jmp hcd6_input_ready
hcd6_check_hidden_bytes:
"""+bounds, 'hcd6_define0')
        scratch = """ mov r9,QWORD PTR [rsp+112]
 call boom_mhn_method_scratch_set
 test eax,eax
 jnz hcd6_unsupported
"""
        edit(scratch, scratch+""" cmp DWORD PTR [rsp+132],-1
 jne hcd6_reserve_hidden
 ; Reuse the owner and both argument roots. No hidden slot is reserved.
 lea r8,boom_class_define_builtin_pool
 mov rax,QWORD PTR [rdi+32]
 cmp rax,QWORD PTR [r8+56]
 jne hcd6_bad
 mov rax,QWORD PTR [rdi+16]
 cmp rax,QWORD PTR [r8+96]
 jne hcd6_bad
 mov rax,QWORD PTR [rdi+224]
 cmp rax,QWORD PTR [r8+64]
 jne hcd6_bad
 mov rcx,rbx
 mov rdx,rsi
 mov r9d,DWORD PTR [rsp+264]
 call boom_class_define_lookup_named
 cmp DWORD PTR [rbx],0
 jne hcd6_finally
 cmp QWORD PTR [rbx+16],0
 jne hcd6_finally
 test rax,rax
 jz hcd6_unsupported
 mov QWORD PTR [rsp+32],rax
 mov rax,QWORD PTR [rsp+40]
 mov QWORD PTR [rbx+4],rax
 mov eax,DWORD PTR [rsp+48]
 mov DWORD PTR [rbx+12],eax
 jmp hcd6_finally
hcd6_reserve_hidden:
""", 'hcd6_define0')
    else:
        edit(""" cmp eax,46
 jne cdb_n_normalized
 mov eax,47
""", """ cmp eax,46
 jne cdb_n_normalized
 cmp DWORD PTR [rdi+16],8
 je cdb_n_gap
 mov eax,47
""", 'cdb_name_matches')
        edit("""cdb_t_original_generated_PD:
 cmp DWORD PTR [r12+16],6
 jne cdb_t_PD_ready
""", """cdb_t_original_generated_PD:
 cmp DWORD PTR [r12+16],6
 je cdb_t_generated_bootstrap_PD
 cmp DWORD PTR [r12+16],8
 jne cdb_t_PD_ready
cdb_t_generated_bootstrap_PD:
""", 'cdb_define_transaction')
        edit(""" cmp DWORD PTR [rsi+16],6
 jne cdbpd_done
 cmp DWORD PTR [rsi+8],0
 jne cdbpd_done
 cmp DWORD PTR [rsi+12],0
 je cdbpd_done
""", """ cmp DWORD PTR [rsi+8],0
 jne cdbpd_done
 cmp DWORD PTR [rsi+16],8
 je cdbpd_lookup_base
 cmp DWORD PTR [rsi+16],6
 jne cdbpd_done
 cmp DWORD PTR [rsi+12],0
 je cdbpd_done
 jmp cdbpd_bootstrap
cdbpd_lookup_base:
 cmp DWORD PTR [rsi+12],0
 jne cdbpd_done
cdbpd_bootstrap:
""", 'cdb_bind_generated_bootstrap_null')
        edit(""" cmp DWORD PTR [rax+24],0
 jne cdbpd_done
""", """ test edx,edx
 setz dl
 movzx edx,dl
 cmp DWORD PTR [rax+24],edx
 jne cdbpd_done
""", 'cdb_bind_generated_bootstrap_null')
        fragment = FRAGMENT.read_text(encoding='utf8')
        require(re.findall(r'(?mi)^PUBLIC (\w+)$', fragment) == [ENTRY] and
                not re.search(r'(?mi)^END\s*$', fragment), 'One named definition export required')
        edit('\nEND\n', '\n'+fragment.rstrip()+'\nEND\n')
    proof = dict(role=role, changes=changes, before=digest(previous), after=digest(source),
                 changed_procedures=CHANGED[role])
    require(restore(source, proof) == previous, 'Full ASM projection inverse required')
    return source, proof
