"""Reversible trusted original-class acquisition extension; no policy grants.

The actual current whole definition TU is an explicit input. Existing Object,
interface and transaction procedures are preserved verbatim. An independent
source qualification must produce any policy5 or executable policy4 data.
"""
import hashlib
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
KERNEL=ROOT/'native/providers/class_define_bootstrap_class.asm.inc'


def need(value,message):
    if not value:raise ValueError(message)


def project(previous):
    need(previous.endswith('END\n'),'Complete current definition TU required')
    before=''' mov rcx,rbx
 mov rdx,rsi
 mov r8,r12
 mov r9,QWORD PTR [rdi]
 call cdb_dependencies_and_module
'''
    acquire=''' ; Acquire original bootstrap parents only for independently admitted policy4.
 cmp DWORD PTR [r12+16],4
 jne cdb_native_parents_ready
 mov rcx,rbx
 mov rdx,rsi
 mov r8d,DWORD PTR [r12]
 xor r9d,r9d
 call boom_class_define_bootstrap_dependencies
 cmp DWORD PTR [rbx],0
 jne cdb_zero
 cmp QWORD PTR [rbx+16],0
 jne cdb_zero
 test eax,eax
 jnz cdb_zero
cdb_native_parents_ready:
'''
    need(previous.count(before)==1 and 'boom_class_define_bootstrap_class PROC'not in previous,
        'Exact native dependency boundary and unextended current TU required')
    kernel=KERNEL.read_text(encoding='utf8').rstrip()+'\n'
    text=previous.replace(before,acquire+before).removesuffix('END\n')+'\n'+kernel+'\nEND\n'
    proof=dict(verified=True,source_only=True,before=before,after=acquire+before,appended_kernel=kernel,
        previous_SHA256=hashlib.sha256(previous.encode()).hexdigest(),projected_SHA256=hashlib.sha256(text.encode()).hexdigest(),
        native_policy4_rows_admitted=0,trusted_policy5_rows_admitted=0,old_transaction_Object_interface_checks_retained=True,
        class_initialization_requested=False,original_Java_Code_execution_admitted=False,recursion_limit=128)
    need(restore(text,proof)==previous,'Complete bootstrap-class extension inverse required')
    return text,proof


def restore(text,proof):
    suffix='\n'+proof['appended_kernel']+'\nEND\n'
    need(text.endswith(suffix)and text.count(proof['after'])==1,'Exact appended kernel and inverse edit required')
    return text.removesuffix(suffix).replace(proof['after'],proof['before'])+'END\n'
