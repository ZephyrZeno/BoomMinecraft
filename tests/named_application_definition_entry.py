"""Second-Class post-return observer; never calls a VM definition helper."""
import importlib.util
from pathlib import Path
import re

spec=importlib.util.spec_from_file_location('application_observer_base',Path(__file__).with_name('named_structure_definition_entry.py'))
B=importlib.util.module_from_spec(spec);spec.loader.exec_module(B)
need=B.need


def project_entry(previous,*,observer_name='boom_named_application_observe',after_observer='boom_named_structure_observe'):
    need(all(isinstance(n,str)and re.fullmatch(r'boom_named_[A-Za-z0-9_]+_observe',n)for n in(observer_name,after_observer))and observer_name!=after_observer,
         'Distinct source-owned observer symbols required')
    before=f' call {after_observer}\n mov rax,QWORD PTR [boom_named_structure_main_result]\n'
    after=f' call {after_observer}\n call {observer_name}\n mov rax,QWORD PTR [boom_named_structure_main_result]\n'
    declaration=f'EXTERN {observer_name}:PROC\n';case='option casemap:none\n'
    need(observer_name not in previous,'New observer must not already be in the entry')
    need(previous.count(before)==previous.count(case)==1,'Exact existing post-original-return observer boundary required')
    text=previous.replace(case,case+declaration,1).replace(before,after,1)
    need(text.replace(after,before,1).replace(declaration,'',1)==previous,'Whole current actual entry inverse required')
    return text,dict(verified=True,before=before,after=after,imports=declaration,original_game_call_and_return_preserved=True,original_Context_writes=False,definition_helper_calls=0)


def assembly(old_rows,new_rows,*,name_capacity=53591,class_ids=(116049,5222,51138,4761),
             observer_name='boom_named_application_observe',report_name='named-application-definition.bin'):
    need(len(class_ids)==len(set(class_ids))==4 and all(type(cid)is int and 0<=cid<2**32 for cid in class_ids)and
         len(new_rows)==4 and [r['class_id']for r in new_rows]==list(class_ids),
         'Exact application proxy and source-bound direct/transitive parent rows required')
    need(isinstance(observer_name,str)and re.fullmatch(r'boom_named_[A-Za-z0-9_]+_observe',observer_name)and
         observer_name!='boom_named_structure_observe'and isinstance(report_name,str)and
         re.fullmatch(r'[A-Za-z0-9_.-]+\.bin',report_name),'Explicit safe observer symbol and report basename required')
    text=B.assembly(old_rows)
    need(type(name_capacity)is int and 0<name_capacity<=1048576 and
         all(type(r.get('defining_loader'))is int and 0<=r['defining_loader']<3 and
             0<=r['name_id']<name_capacity for r in new_rows),
         'Explicit source-bound loader/name ledger dimensions required')
    target=class_ids[0]
    edits=[('EXTERN boom_class116048:BYTE',f'EXTERN boom_class{target}:BYTE'),
           ('[r10+116048*8]',f'[r10+{target}*8]'),(' lea r10,boom_class116048\n',f' lea r10,boom_class{target}\n')]
    for i,(old,new)in enumerate(zip(old_rows,new_rows)):
        slot=new['defining_loader']*name_capacity+new['name_id']
        for base,stride,offset in[('r10',4,88+i*8),('r11',32,92+i*8)]:
            suffix=''if base=='r10'else'+20'
            before=f' mov eax,DWORD PTR [{base}+{old["name_id"]}*{stride}{suffix}]\n mov DWORD PTR [rbx+{offset}],eax\n'
            after=f' mov eax,DWORD PTR [{base}+{slot}*{stride}{suffix}]\n mov DWORD PTR [rbx+{offset}],eax\n'
            if before!=after:edits.append((before,after))
    oldname=','.join(str(ord(c))for c in'named-structure-definition.bin')+',0\n'
    newname=','.join(str(ord(c))for c in report_name)+',0\n';edits.append((oldname,newname))
    for before,after in edits:need(text.count(before)==1,'Unique source-bound observer field required');text=text.replace(before,after,1)
    own='PUBLIC boom_named_structure_main_result\nboom_named_structure_main_result QWORD ?\n'
    need(text.count(own)==1,'Existing actual Main return storage declaration required')
    text=text.replace(own,'',1).replace('option casemap:none\n','option casemap:none\nEXTERN boom_named_structure_main_result:QWORD\n',1)
    text=text.replace('boom_named_structure_observe',observer_name)
    need('call boom_class_'not in text and 'call boom_java_class_'not in text,'Observer cannot define, allocate or initialize a Class')
    return text
