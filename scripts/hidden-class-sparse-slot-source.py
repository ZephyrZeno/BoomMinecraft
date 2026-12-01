"""HDCP256/6 Source with explicit global capacity and ordered sparse HCD IDs.

ABI1..5 remain byte-reversible delegates. Pool6 shares the existing Bank5 and
Record128 format. This API renders Source only; it allocates no Class identity.
"""
import copy
import hashlib
import importlib.util
import inspect
from pathlib import Path
import re
import sys


def installed_root():
    for path in Path(__file__).resolve().parents:
        if(path/'Cargo.toml').is_file()and(path/'scripts/hidden-class-bank-captured-source.py').is_file():return path
    raise ValueError('Installed HCD Source root missing')


ROOT=installed_root()
spec=importlib.util.spec_from_file_location('sparse_HCD_original_bank5',ROOT/'scripts/hidden-class-bank-captured-source.py')
B=importlib.util.module_from_spec(spec);sys.modules[spec.name]=B;spec.loader.exec_module(B)
EXPORTS={'boom_hidden_class_open','boom_hidden_class_close','boom_hidden_class_define0'}
MAP='boom_hidden_class_slot_type_ids'


def require(ok,why):
    if not ok:raise ValueError(why)


def _sha(text):return hashlib.sha256(text.encode()).hexdigest()


def validate_slot_map(model,slots,global_capacity,slot_type_ids,*,excluded_normal_ids=()):
    require(type(global_capacity)is int and 0<global_capacity<=0x100000,'Explicit bounded global type capacity')
    require(isinstance(slot_type_ids,list)and len(slot_type_ids)==len(slots)and 1<=len(slots)<=4096,
        'Exact nonempty slot-map count')
    base=model['baseline_type_capacity']
    require(type(base)is int and 0<base<global_capacity and slot_type_ids[0]==base,'Exact original HCD baseline/first ID')
    require(all(type(t)is int and base<=t<global_capacity for t in slot_type_ids)and
        all(a<b for a,b in zip(slot_type_ids,slot_type_ids[1:])),'Strict ordered unique HCD IDs in global capacity')
    require(slot_type_ids==[s['type_id']for s in slots]and
        all(s['class_root_index']==s['type_id']for s in slots),'Every mapped ID must equal the explicit Slot64/root identity')
    require(not(set(slot_type_ids)&set(excluded_normal_ids)),'An ordinary normal Class may never be an HCD slot')
    return dict(global_type_capacity=global_capacity,slot_map_count=len(slots),slot_type_ids=slot_type_ids[:],
        baseline_type_capacity=base,excluded_normal_ids=list(excluded_normal_ids))


def assembly_v6(original5):
    """Return (complete MASM TU, complete source inverse/finite seam record)."""
    require(isinstance(original5,str)and '\r'not in original5 and original5.endswith('\nEND\n'),'Whole LF ABI1..5 MASM TU')
    require(set(re.findall(r'^PUBLIC (\w+)',original5,re.M))==EXPORTS,'Only original three native exports')
    begin=original5.index('; HDCP256/5: captured instance lambda policy; no generated Java Code.')
    end=original5.index('; ABI1/2/3/4 remain the exact private original delegate.',begin)
    original_front=original5[begin:end]
    require('hcd5_pool_valid PROC PRIVATE'in original_front and 'hcd5_slot_valid PROC PRIVATE FRAME'in original_front,
        'Complete current ABI5 private front')
    cloned=original_front.replace('hcd5_','hcd6_')
    edits=[]
    def replace(before,after):
        nonlocal cloned
        require(cloned.count(before)==1,'One exact HCD5-to6 source seam: '+before[:90])
        cloned=cloned.replace(before,after,1);edits.append(dict(before=before,after=after))
    replace('; HDCP256/5: captured instance lambda policy; no generated Java Code.',
        '; HDCP256/6: explicit global capacity/sparse HCD slots; no generated Java Code.')
    replace('; RCX HDCP5,RDX Policy64 -> EAX1/0;', '; RCX HDCP6,RDX Policy64 -> EAX1/0;')
    replace(' cmp DWORD PTR [rcx+4],5\n jne hcd6_pv_no\n',' cmp DWORD PTR [rcx+4],6\n jne hcd6_pv_no\n')
    before=''' mov edx,232
 jmp hcd6_pv_reserved
hcd6_pv_legacy_reserved:
 mov edx,192
hcd6_pv_reserved:
 cmp QWORD PTR [rcx+rdx],0
 jne hcd6_pv_no
 add edx,8
 cmp edx,256
 jb hcd6_pv_reserved
'''
    after=f''' cmp QWORD PTR [rcx+248],0
 jne hcd6_pv_no
 mov rdx,QWORD PTR [rcx+232]
 test rdx,rdx
 jz hcd6_pv_no
 test dl,3
 jnz hcd6_pv_no
 lea rax,{MAP}
 cmp rdx,rax
 jne hcd6_pv_no
 mov eax,DWORD PTR [rcx+244]
 cmp eax,DWORD PTR [rcx+12]
 jne hcd6_pv_no
 jmp hcd6_pv_map_header_ok
hcd6_pv_legacy_reserved:
 jmp hcd6_pv_no
hcd6_pv_map_header_ok:
'''
    replace(before,after)
    before=''' mov eax,DWORD PTR [rcx+168]
 add eax,DWORD PTR [rcx+12]
 jc hcd6_pv_no
 cmp DWORD PTR [r8+12],eax
 jne hcd6_pv_no
 cmp eax,0100000h
 ja hcd6_pv_no
'''
    after=''' mov eax,DWORD PTR [rcx+240]
 test eax,eax
 jz hcd6_pv_no
 cmp eax,0100000h
 ja hcd6_pv_no
 cmp DWORD PTR [r8+12],eax
 jne hcd6_pv_no
 mov r10,QWORD PTR [rcx+232]
 mov edx,DWORD PTR [rcx+244]
 mov r11d,DWORD PTR [rcx+168]
 cmp DWORD PTR [r10],r11d
 jne hcd6_pv_no
 xor r9d,r9d
hcd6_pv_slot_type_ids:
 mov eax,DWORD PTR [r10+r9*4]
 cmp eax,DWORD PTR [rcx+168]
 jb hcd6_pv_no
 cmp eax,DWORD PTR [rcx+240]
 jae hcd6_pv_no
 test r9d,r9d
 jz hcd6_pv_slot_type_first
 cmp eax,r11d
 jbe hcd6_pv_no
hcd6_pv_slot_type_first:
 mov r11d,eax
 inc r9d
 cmp r9d,edx
 jb hcd6_pv_slot_type_ids
'''
    replace(before,after)
    before=''' mov eax,DWORD PTR [rcx+168]
 add eax,r8d
 jc hcd6_sv_no
 cmp DWORD PTR [rdx],eax
 jne hcd6_sv_no
'''
    after=f''' cmp r8d,DWORD PTR [rcx+244]
 jae hcd6_sv_no
 mov rax,QWORD PTR [rcx+232]
 lea r11,{MAP}
 cmp rax,r11
 jne hcd6_sv_no
 mov eax,DWORD PTR [rax+r8*4]
 cmp DWORD PTR [rdx],eax
 jne hcd6_sv_no
'''
    replace(before,after)
    replace(' mov eax,DWORD PTR [rsi+4]\n mov DWORD PTR [rbx+4],eax\n',' mov DWORD PTR [rbx+4],5\n')
    replace(' mov eax,DWORD PTR [rsi+4]\n cmp DWORD PTR [rbx+4],eax\n',' cmp DWORD PTR [rbx+4],5\n')
    restored=cloned
    for row in reversed(edits):
        require(restored.count(row['after'])==1,'Unique HCD6 source inverse seam')
        restored=restored.replace(row['after'],row['before'],1)
    require(restored.replace('hcd6_','hcd5_')==original_front,'Whole cloned ABI5 private front inverse')
    legacy=original5[:-len('\nEND\n')]
    renames={name:'hcl5_export_'+name.removeprefix('boom_hidden_class_')for name in EXPORTS}
    for name,target in renames.items():
        require(legacy.count('PUBLIC '+name+'\n')==1,'Original export declaration')
        legacy=legacy.replace('PUBLIC '+name+'\n','',1)
        legacy=re.sub(r'\b'+name+r'\b',target,legacy)
        require(legacy.count(target+' PROC\n')==1,'Original leaf export wrapper')
        legacy=legacy.replace(target+' PROC\n',target+' PROC PRIVATE\n',1)
    inverse=legacy
    for name,target in renames.items():
        inverse=inverse.replace(target+' PROC PRIVATE\n','PUBLIC '+target+'\n'+target+' PROC\n',1)
        inverse=re.sub(r'\b'+target+r'\b',name,inverse)
    require(inverse+'\nEND\n'==original5,'Whole ABI1..5 TU inverse, including all old native functions')
    marker='EXTERN boom_hidden_class_slots:BYTE\n'
    require(legacy.count(marker)==1,'Unique original data import')
    legacy=legacy.replace(marker,marker+f'EXTERN {MAP}:BYTE\n',1)
    wrappers='\n; Pool6 dispatch; all other versions keep the complete ABI1..5 delegate.\n'
    for name,register in(('open','rcx'),('close','rcx'),('define0','r8')):
        wrappers+=f'''PUBLIC boom_hidden_class_{name}
boom_hidden_class_{name} PROC
 lea rax,boom_hidden_class_pool
 cmp {register},rax
 jne hcl5_export_{name}
 cmp DWORD PTR [{register}+4],6
 je hcd6_{name}
 jmp hcl5_export_{name}
boom_hidden_class_{name} ENDP
'''
    text=legacy+'\n'+cloned+wrappers+'\nEND\n'
    require(set(re.findall(r'^PUBLIC (\w+)',text,re.M))==EXPORTS,'Same public native API')
    old_procs={m[1]:m[0]for m in re.finditer(r'(?ms)^(\w+) PROC[^\n]*\n.*?^\1 ENDP[^\n]*$',original5)}
    new_procs={m[1]:m[0]for m in re.finditer(r'(?ms)^(\w+) PROC[^\n]*\n.*?^\1 ENDP[^\n]*$',text)}
    require(all(new_procs[name]==body for name,body in old_procs.items()if name not in EXPORTS),'All ABI1..5 private PROC text exact')
    return text,dict(complete_original_ABI1_to5_TU_inverse=True,old_private_PROCs_exact=True,
        original_TU_sha256=_sha(original5),cloned_original5_front_sha256=_sha(original_front),
        new6_front_sha256=_sha(cloned),new6_edits=edits,old_export_private_renames=renames,
        new6_functions=sorted(name for name in new_procs if name.startswith('hcd6_')),
        added_data_import=MAP,Pool_ABI=6,Bank_ABI=5,Record_bytes=128)


def data_assembly_v6(model,slots,classfiles,global_capacity,slot_type_ids,*,excluded_normal_ids=(),
                     symbols=None,protection_domain_pool='boom_class_protection_domain_pool'):
    """Full Source renderer, including future HCD IDs that skip ordinary Classes."""
    view=validate_slot_map(model,slots,global_capacity,slot_type_ids,excluded_normal_ids=excluded_normal_ids)
    old=inspect.getsource(B.B.LEGACY.data_assembly)
    before="slot['type_id']!=base+i";after="slot['type_id']!=SLOT_TYPE_IDS[i]"
    require(old.count(before)==1,'Exact inherited sparse-slot validation seam')
    changed=old.replace(before,after,1);require(changed.replace(after,before,1)==old,'Complete inherited legacy renderer inverse')
    scope=dict(B.B.LEGACY.__dict__,SLOT_TYPE_IDS=slot_type_ids)
    exec(compile(changed,str(Path(__file__).resolve()),'exec'),scope);legacy=scope['data_assembly']
    original=inspect.getsource(B.data_assembly_v5)
    needle='B.LEGACY.data_assembly(model,slots,classfiles[0],symbols=symbols)'
    replacement='SPARSE_LEGACY(model,slots,classfiles[0],symbols=symbols)'
    require(original.count(needle)==1,'Exact ABI5 renderer delegation seam')
    changed5=original.replace(needle,replacement,1);require(changed5.replace(replacement,needle,1)==original,'Whole inherited ABI5 renderer inverse')
    scope5=dict(B.__dict__,SPARSE_LEGACY=legacy);exec(compile(changed5,str(Path(__file__).resolve()),'exec'),scope5)
    text5=scope5['data_assembly_v5'](model,slots,classfiles,symbols=symbols,protection_domain_pool=protection_domain_pool)
    header='boom_hidden_class_pool DWORD 050434448h,5,256,'
    require(text5.count(header)==1 and text5.count('.data?\n')==1,'Whole old bank5 Source shape')
    text=text5.replace(header,header.replace(',5,256,',',6,256,'),1)
    pd=B.symbol(protection_domain_pool)
    before=f' QWORD OFFSET {pd}\n QWORD 0,0,0\n'
    after=f' QWORD OFFSET {pd}\n QWORD OFFSET {MAP}\n DWORD {global_capacity},{len(slots)}\n QWORD 0\n'
    require(text.count(before)==1,'Exact 24-byte pool reserved tail')
    text=text.replace(before,after,1)
    maptext=f'ALIGN 4\nPUBLIC {MAP}\n{MAP} LABEL DWORD\n'
    maptext+=''.join(' DWORD '+','.join(map(str,slot_type_ids[i:i+16]))+'\n'for i in range(0,len(slot_type_ids),16))
    text=text.replace('.data?\n',maptext+'.data?\n',1)
    inverse=text.replace(maptext+'.data?\n','.data?\n',1)
    inverse=inverse.replace(after,before,1).replace(header.replace(',5,256,',',6,256,'),header,1)
    require(inverse==text5,'Whole bank5 Source inverse, all old slots/policies/bytes unchanged')
    return text,dict(verified_source_projection=True,slot_map=view,complete_old_bank5_source_inverse=True,
        before_implicit_bank5_Source=text5,source_edits=[dict(before=header,after=header.replace(',5,256,',',6,256,')),
            dict(before=before,after=after),dict(insert_before='.data?\n',text=maptext)],
        full_legacy_renderer_source_inverse=True,full_ABI5_renderer_source_inverse=True,
        all_existing_slots_policy_template_name_binding_and_root_source_preserved=True,
        new_capture_or_HCD_template_fabricated=False,Pool_ABI=6,Bank_ABI=5,Record_bytes=128)
