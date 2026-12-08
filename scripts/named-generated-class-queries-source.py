"""Append raw Classfile-derived query rows without aliasing an ordinary Class.

This initial profile has no lexical, annotation or sealed attributes; it keeps
the actual ordered direct interfaces. Unsupported attributes are rejected for
separate projection rather than silently treated as absent.
"""
import importlib.util
from pathlib import Path
import re

spec=importlib.util.spec_from_file_location('named_query_source_helpers',Path(__file__).with_name('normal-lambda-runtime-append-source.py'))
R=importlib.util.module_from_spec(spec);spec.loader.exec_module(R)
need=R.require


def project_units(namespace,type_ids,current_units):
    g,=namespace['named_additions'];I=R.module('verify-translation-ir');raw=I.Source(R.checked(g['class_file']).read_bytes())
    need(raw.name==g['raw_class_name']and not any(name in{'InnerClasses','EnclosingMethod','NestHost','NestMembers','RuntimeVisibleAnnotations','PermittedSubclasses'}for name,_ in raw.attrs),
         'Explicit ordinary Class with absent lexical/annotation/sealed attributes required')
    old,new=namespace['old_type_capacity'],namespace['type_capacity'];need(new==old+1 and g['type_id']==old,'One complete ordinary type append required')
    units=current_units if isinstance(current_units,dict)else{u['role']:u for u in current_units};plans=[]
    for role,pool,magic,label,count,empty in [
        ('enclosing-method-service','boom_enclosing_method_pool','0454E434Dh','encm_rows',3,' DWORD 0,4294967295\n QWORD 0,0\n DWORD 0,0\n'),
        ('declaring-class-service','boom_declaring_class_pool','044434C52h','dclr_rows',4,' DWORD 0,4294967295\n QWORD 0\n DWORD 0,0\n QWORD 0\n')]:
        e=R.Edit(units[role]);e.replace(f'{pool} DWORD {magic},1,{old},32',f'{pool} DWORD {magic},1,{new},32','Ordinary lexical Class capacity')
        marker=label+' LABEL BYTE\n';start=e.text.index(marker)+len(marker);at=start
        for _ in range(old*count):at=e.text.index('\n',at)+1
        anchor=e.text[at:at+80];need(anchor,'Exact complete lexical directory tail required')
        e.replace(anchor,empty+anchor,'Raw ordinary Class has no lexical attribute')
        plans.append(e.plan(type_capacity=new,absent_attributes_source=g['class_file']))
    for role,pool,magic,rows,endlabel in [
        ('class-raw-annotations-service','boom_class_raw_annotations_pool','04E4E4152h','boom_class_raw_annotations_rows','boom_class_raw_annotations_bytes LABEL BYTE\n'),
        ('class-permitted-subclasses-service','boom_class_permitted_subclasses_pool','043535043h','boom_class_permitted_subclasses_rows','boom_class_permitted_subclasses_ids LABEL DWORD\n')]:
        size=64 if 'annotations'in role else 80;e=R.Edit(units[role])
        e.replace(f'{pool} DWORD {magic},1,{size},{old}',f'{pool} DWORD {magic},1,{size},{new}','Ordinary raw-attribute Class capacity')
        label=rows+' LABEL BYTE\n';start=e.text.index(label)+len(label);end=e.text.index(endlabel,start)
        need(len(e.text[start:end].splitlines())==2*old,'Complete original raw-attribute Row16 directory required')
        e.replace(endlabel,' DWORD 1,0\n QWORD 0\n'+endlabel,'Source-proven absent ordinary Class attribute')
        plans.append(e.plan(type_capacity=new,absent_attributes_source=g['class_file']))
    role='class-interfaces-service';e=R.Edit(units[role]);pool='boom_class_interfaces_pool'
    e.replace(f'{pool} DWORD 043464943h,1,80,{old}',f'{pool} DWORD 043464943h,1,80,{new}','Ordinary direct-interface Class capacity')
    ids_label='boom_class_interfaces_ids LABEL DWORD\n';rows_label='boom_class_interfaces_rows LABEL BYTE\n'
    start=e.text.index(rows_label)+len(rows_label);end=e.text.index(ids_label,start)
    need(len(e.text[start:end].splitlines())==2*old,'Complete original direct-interface rows required')
    header=re.findall(r'(?m)^ DWORD (\d+),16,(\d+),0$',e.text);need(len(header)==1,'Exact direct-interface ID count and Class[] identity required')
    count,array=map(int,header[0]);at=e.text.index(ids_label)+len(ids_label);tail=at;values=[]
    while True:
        match=re.match(r' DWORD (\d+(?:,\d+)*)\n',e.text[tail:])
        if match is None:break
        values.extend(map(int,match[1].split(',')));tail+=len(match[0])
    need(len(values)==count or count==0 and values==[0],'Complete retained ordered direct-interface IDs required')
    if count==0:values=[]
    direct=[]
    for name in raw.interfaces:
        desc='L'+name+';';need(desc in type_ids,'Exact original direct interface type required');direct.append(type_ids[desc])
    need(len(direct)==len(set(direct))and all(t in g['type']['ancestors']for t in direct),'Unique source direct interfaces must belong to the ancestry')
    oldbody=e.text[at:tail];all_ids=values+direct
    newbody=''.join(' DWORD '+','.join(map(str,all_ids[i:i+16]))+'\n'for i in range(0,len(all_ids),16))or' DWORD 0\n'
    e.replace(ids_label+oldbody,ids_label+newbody,'Retained interface IDs plus original direct declarations')
    e.replace(f' DWORD {count},16,{array},0\n',f' DWORD {count+len(direct)},16,{array},0\n','Direct-interface ID count')
    e.replace(ids_label,f' DWORD 1,{len(direct)}\n QWORD {count}\n'+ids_label,'Ordinary declared direct-interface row')
    plans.append(e.plan(type_capacity=new,direct_interfaces=direct,declaration_order_preserved=True))
    return plans,dict(type_capacity=new,Class_source=g['class_file'],direct_interfaces=direct,
        absent_lexical_annotation_and_sealed_attributes=True,ordinary_Class_not_host_aliased=True,
        class_nest_identity_from_new_MHRM_self_row=True,actual_graph_installed=False,Class_defined=False)
