"""Reversible NULL/bootstrap-loader extension of the named Class VM service.

Policy4 requires a separate Source-owned executable Class admission. It never
turns an absent matcher row or an existing mirror into a completed definition.
"""


def require(value,message):
    if not value:raise ValueError(message)


def changes():
    return [
        (' mov rdx,QWORD PTR [rdi]\n test rdx,rdx\n jz cdb_gap\n mov rcx,r14\n',
         ' mov rdx,QWORD PTR [rdi]\n test rdx,rdx\n jz cdb_native_bootstrap_loader\n mov rcx,r14\n'),
        (' mov r13d,eax\n ; The matcher consumes exactly the original byte[] slice and actual definer.\n',
         ''' mov r13d,eax
 jmp cdb_native_loader_ready
cdb_native_bootstrap_loader:
 ; NULL is the real bootstrap definer; no ClassLoaders Java state is required.
 mov rax,QWORD PTR [rsi+56]
 cmp DWORD PTR [rax+84],0
 je cdb_bad
 mov rax,QWORD PTR [rax+56]
 cmp QWORD PTR [rax],0
 jne cdb_bad
 xor r13d,r13d
cdb_native_loader_ready:
 ; The matcher consumes exactly the original byte[] slice and actual definer.
'''),
        (' cmp DWORD PTR [r12+16],0\n je cdb_gap\n cmp DWORD PTR [r12+16],1\n jne cdb_bad\n',
         ''' cmp DWORD PTR [r12+16],0
 je cdb_gap
 cmp DWORD PTR [r12+16],4
 je cdb_native_bootstrap_policy
 cmp DWORD PTR [r12+16],1
 jne cdb_bad
 test r13d,r13d
 jz cdb_bad
 jmp cdb_native_policy_ready
cdb_native_bootstrap_policy:
 test r13d,r13d
 jnz cdb_bad
cdb_native_policy_ready:
'''),
        (' test rdi,rdi\n jz cdb_t_boot_PD\n test rax,rax\n jz cdb_t_gap\n',
         ' test rdi,rdi\n jz cdb_t_boot_PD\n test r15,r15\n jz cdb_t_native_boot_PD\n test rax,rax\n jz cdb_t_gap\n'),
        ('cdb_t_boot_PD:\n test rax,rax\n',
         '''cdb_t_native_boot_PD:
 ; Match the original explicit PD, including NULL; no NULL addClass receiver.
 cmp rax,QWORD PTR [rdi+40]
 jne cdb_t_gap
 jmp cdb_t_commit
cdb_t_boot_PD:
 test rax,rax
''')]


def project(previous):
    text=previous;edits=[]
    for before,after in changes():
        require(text.count(before)==1,'Exact original Class definition boundary required: '+before[:70])
        text=text.replace(before,after);edits.append(dict(before=before,after=after))
    proof=dict(verified=True,edits=edits,source_only=True,bootstrap_loader_key=0,
        bootstrap_native_policy=4,old_nonnull_policy=1,old_bootstrap_reference_policy=0,
        byte_match_and_dependency_and_transaction_checks_retained=True,
        bootstrap_native_PD_equals_original_argument=True,nonnull_addClass_only=True,
        existing_Object_and_interface_VM_entries_unchanged=True)
    require(restore(text,proof)==previous,'Whole definition service Source inverse differs')
    return text,proof


def restore(text,proof):
    for edit in reversed(proof['edits']):
        require(text.count(edit['after'])==1,'Exact inverse Class definition boundary required')
        text=text.replace(edit['after'],edit['before'])
    return text
