"""HDCP5 bank data with explicit strong captured-reference-lambda policy.

ABI4 source rendering remains untouched. This version adds no Java Code, oop
root bank or Class identity; every slot and current source receipt is explicit.
"""
import copy
import hashlib
import importlib.util
from pathlib import Path
import re
import sys


def load(name,file):
    s=importlib.util.spec_from_file_location(name,Path(__file__).with_name(file));m=importlib.util.module_from_spec(s)
    sys.modules[name]=m;s.loader.exec_module(m);return m


B=load('hidden_captured_original_bank','hidden-class-bank-policy-source.py')
C=load('hidden_captured_source_contract','derived-captured-lambda-source.py')
N=load('hidden_captured_namespace_contract','derived-class-namespace-source.py')
require,symbol=B._require,B._symbol


def validate_templates_v5(model,slots,classfiles):
    names=B.NAMES.template_names(classfiles);hashes=[hashlib.sha256(x).hexdigest()for x in classfiles]
    policies=model['template_policies'];defined=model['template_defined_names'];proofs=model['template_definition_sources']
    require(len(classfiles)==len(policies)==len(defined)==len(proofs)and
            model['template_sha256s']==hashes and model['classfile_sha256']==hashes[0]and
            model['template_internal_names']==names,'Exact per-template Classfile/name/source policy directory required')
    legacy=[i for i,p in enumerate(policies)if p.get('profile')in(1,2)]
    require(legacy and legacy[0]==0,'Original LF template0 must remain the header authority')
    remap={old:new for new,old in enumerate(legacy)}
    retained=copy.deepcopy(model)
    for key,values in [('template_sha256s',hashes),('template_internal_names',names),('template_defined_names',defined),('template_policies',policies)]:
        retained[key]=[values[i]for i in legacy]
    oldslots=[]
    for s in slots:
        if s['template_index']in remap:
            row=copy.deepcopy(s);row['template_index']=remap[row['template_index']];oldslots.append(row)
    B.validate_templates(retained,oldslots,[classfiles[i]for i in legacy])
    counts=[0]*len(policies);keys=set()
    for i,(blob,p,name)in enumerate(zip(classfiles,policies,defined)):
        if p['profile']==3:
            ref=proofs[i];proof=N.read(ref)
            proof,request,raw,_,_=C.definition(proof['parent_build'],proof['capture'],ref)
            require(blob==N.checked(proof['class_file']).read_bytes()and name==raw.name==proof['requested_binary_name'],
                    'Captured exact raw/defined name and bytes required')
            host=proof['host']
            expected=dict(profile=3,lookup_type_id=host['type_id'],loader_index=host['loader'],module_index=host['module'],flags=7,
                initialize_mask=2,class_data_mode=3,class_data_type_id=0,class_flags=2,nullable_initializer=1,static_root_cells=0,method_count=2)
            require(p==expected,'Exact source-bound ABI5 captured definition policy required')
        else:require(p['profile']in(1,2),'Unknown HDCP5 template policy')
        key=(hashes[i],name,p['lookup_type_id'],p['loader_index'],p['module_index'],p['flags'])
        require(key not in keys,'Duplicate complete definition template domain');keys.add(key)
    for s in slots:
        i=s['template_index'];require(type(i)is int and 0<=i<len(policies),'Exact template ordinal required')
        p=policies[i];counts[i]+=1
        require(s['static_root_cells']==p['static_root_cells']and s['method_count']==p['method_count'],'Slot storage/method policy differs')
    require(all(counts),'Each exact definition domain requires independent slots')
    return policies,defined,counts


def data_assembly_v5(model,slots,classfiles,*,symbols=None,protection_domain_pool='boom_class_protection_domain_pool'):
    """Render the same HDCP256/Policy64/Slot64 layout under ABI5 authority."""
    policies,defined,counts=validate_templates_v5(model,slots,classfiles);pd=symbol(protection_domain_pool)
    text=B.LEGACY.data_assembly(model,slots,classfiles[0],symbols=symbols)
    def replace(before,after):
        nonlocal text
        require(text.count(before)==1,'Exact legacy bank anchor required');text=text.replace(before,after)
    replace('boom_hidden_class_pool DWORD 050434448h,1,256,','boom_hidden_class_pool DWORD 050434448h,5,256,')
    replace(' QWORD 8 DUP(0)\n',f' QWORD OFFSET hcd_template_directory\n DWORD {len(classfiles)},32\n'
        f' QWORD OFFSET hcd_template_policies\n DWORD {len(policies)},64\n QWORD OFFSET {pd}\n QWORD 0,0,0\n')
    for s in slots:
        i=s['template_index'];replace(f' DWORD {s["type_id"]},0\n',f' DWORD {s["type_id"]},{i}\n')
        if i and s.get('binding_symbol')is None:
            replace(' QWORD OFFSET hcd_template_bytes,OFFSET '+s['class_descriptor']+'\n',f' QWORD OFFSET hcd_template_bytes_{i},OFFSET '+s['class_descriptor']+'\n')
    directory=['ALIGN 8','hcd_template_directory LABEL BYTE']
    for i,(blob,count)in enumerate(zip(classfiles,counts)):
        label='hcd_template_bytes'if i==0 else'hcd_template_bytes_'+str(i)
        directory += [f' QWORD OFFSET {label},{len(blob)}',f' DWORD {i},{count}',f' QWORD OFFSET hcd_template_name_{i}']
    directory += ['ALIGN 8','hcd_template_policies LABEL BYTE']
    for p in policies:
        directory += [' DWORD '+','.join(str(p[k])for k in('profile','lookup_type_id','loader_index','module_index','flags','initialize_mask','class_data_mode','class_data_type_id')),
            ' QWORD '+('OFFSET '+symbol('boom_layout'+str(p['class_data_type_id']))if p['class_data_mode']==1 else'0'),
            ' DWORD '+','.join(str(p[k])for k in('class_flags','nullable_initializer','static_root_cells','method_count')),' QWORD 0']
    replace('.const\n','.const\n'+'\n'.join(directory)+'\n')
    extra=[];name_labels={model['nominal_internal_name']:'hcd_expected_name'}
    for i,name in enumerate(defined):
        encoded=name.encode('utf-16-le');units=[int.from_bytes(encoded[j:j+2],'little')for j in range(0,len(encoded),2)]
        fresh=name not in name_labels
        if fresh:name_labels[name]='hcd_template_name_units_'+str(i)
        words=name_labels[name];extra += ['ALIGN 8',f'hcd_template_name_{i} QWORD OFFSET {words}',f' DWORD {len(units)},0']
        if fresh:
            extra += [words+' LABEL WORD']
            extra += [' WORD '+','.join(map(str,units[j:j+24]))for j in range(0,len(units),24)]
    for i,blob in enumerate(classfiles[1:],1):
        extra += ['ALIGN 8',f'hcd_template_bytes_{i} LABEL BYTE']
        extra += [' BYTE '+','.join(str(v)for v in blob[j:j+24])for j in range(0,len(blob),24)]
    replace('.data?\n','\n'.join(extra)+'\n.data?\n')
    imports={pd}|{'boom_layout'+str(p['class_data_type_id'])for p in policies if p['class_data_mode']==1}
    present=set(re.findall(r'^EXTERN (\w+):BYTE$',text,re.M))
    return ''.join('EXTERN '+name+':BYTE\n'for name in sorted(imports-present))+text
