"""Pure HDCP4 bank data for exact bytes and source-proven definition domains.

The ASM policy provider owns execution. Namespace, original Code, canonical
Class/loader/module/Access roots and source receipts remain explicit inputs.
No captured oop, Class identity or Java initializer is created by this renderer.
"""
import hashlib
import importlib.util
from pathlib import Path
import re
import sys


def _load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s)
    sys.modules[name]=m;s.loader.exec_module(m);return m


LEGACY=_load('hidden_policy_original_bank',Path(__file__).with_name('hidden-class-source.py'))
NAMES=_load('hidden_policy_original_names',Path(__file__).with_name('hidden-class-names-source.py'))


def _require(value,message):
    if not value:raise ValueError(message)


def _symbol(value):
    _require(isinstance(value,str)and re.fullmatch(r'[A-Za-z_]\w*',value),'Explicit native symbol required')
    return value


def validate_templates(model,slots,classfiles):
    """Validate per-template policy/slot relations without reading source files."""
    raw_names=NAMES.template_names(classfiles)
    hashes=[hashlib.sha256(b).hexdigest()for b in classfiles]
    _require(model.get('template_sha256s')==hashes and model.get('classfile_sha256')==hashes[0],
             'Exact complete template byte identities required')
    _require(model.get('template_internal_names')==raw_names,'Original raw Classfile names differ')
    policies=model.get('template_policies');defined=model.get('template_defined_names')
    _require(isinstance(policies,list)and isinstance(defined,list)and len(policies)==len(defined)==len(classfiles),
             'One source-owned policy and defined name per template required')
    counts=[0]*len(classfiles);keys=set()
    for i,(blob,name,policy)in enumerate(zip(classfiles,defined,policies)):
        _require(isinstance(name,str)and 1<=len(name.encode('utf-16-le'))//2<=65535 and
                 not any(c in name for c in('.',';','[','\0')),'Exact defined internal Class name required')
        for field in('profile','lookup_type_id','loader_index','module_index','flags','initialize_mask','class_data_mode',
                     'class_data_type_id','class_flags','nullable_initializer','static_root_cells','method_count'):
            _require(type(policy.get(field))is int and 0<=policy[field]<2**32,'Policy uint32 field required: '+field)
        profile=policy['profile']
        if profile==1:
            expected=dict(lookup_type_id=model['lookup_type_id'],loader_index=0,module_index=0,flags=10,
                initialize_mask=model['initialize_mask'],class_data_mode=1,class_data_type_id=model['class_data_type_id'],
                class_flags=3,nullable_initializer=0,static_root_cells=1,method_count=2)
            _require(all(policy[k]==v for k,v in expected.items())and name==raw_names[i],
                     'Legacy LF definition policy/name must remain exact')
        elif profile==2:
            expected=dict(flags=3,initialize_mask=2,class_data_mode=2,class_data_type_id=model['Class_type_id'],
                class_flags=2,nullable_initializer=1,static_root_cells=0,method_count=2)
            _require(all(policy[k]==v for k,v in expected.items())and policy['lookup_type_id']>0 and
                     policy['loader_index']>0 and policy['module_index']>0 and raw_names[i]=='InjectedInvoker' and
                     name.endswith('$$InjectedInvoker'),'Exact app injected-invoker policy required')
            raw=NAMES.ORIGINAL.Source(blob)
            _require(raw.access==0x22 and raw.parent=='java/lang/Object' and not raw.fields and not raw.interfaces and
                     not raw.attrs and [(m['name'],m['descriptor'],m['access'])for m in raw.methods]==[
                     ('invoke_V','(Ljava/lang/invoke/MethodHandle;[Ljava/lang/Object;)Ljava/lang/Object;',8),
                     ('reflect_invoke_V','(Ljava/lang/invoke/MethodHandle;Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;',8)],
                     'Original two-entry zero-field NoWork injected Class required')
            _require([raw.code(m)['bytes']for m in raw.methods]==[bytes.fromhex('2a2bb6000cb0'),bytes.fromhex('2a2b2cb60011b0')],
                     'Only the source-bound injected-invoker bytecode shape is supported')
        else:raise ValueError('Unsupported hidden definition policy profile')
        key=(hashes[i],name,policy['lookup_type_id'],policy['loader_index'],policy['module_index'],policy['flags'])
        _require(key not in keys,'Duplicate complete definition template domain');keys.add(key)
    for slot in slots:
        index=slot.get('template_index')
        _require(type(index)is int and 0<=index<len(policies),'Exact slot template index required')
        policy=policies[index];counts[index]+=1
        _require(slot['static_root_cells']==policy['static_root_cells']and slot['method_count']==policy['method_count'],
                 'Slot storage/method count differs from its template policy')
    _require(all(counts),'Every source template must retain independent slots')
    return policies,defined,counts


def data_assembly_v4(model,slots,classfiles,*,symbols=None,protection_domain_pool='boom_class_protection_domain_pool'):
    """Render HDCP256/4, TemplateRow32, NameSpan16 and Policy64 source.

    The legacy header retains template0 LF defaults. Identical raw Classfile
    bytes may occur in distinct source-proven lookup/name/loader domains.
    Template indexes and fresh slot identities come only from the caller.
    """
    policies,defined,counts=validate_templates(model,slots,classfiles)
    pd=_symbol(protection_domain_pool)
    text=LEGACY.data_assembly(model,slots,classfiles[0],symbols=symbols)
    def replace(before,after):
        nonlocal text
        _require(text.count(before)==1,'Exact legacy bank source anchor required')
        text=text.replace(before,after)
    replace('boom_hidden_class_pool DWORD 050434448h,1,256,','boom_hidden_class_pool DWORD 050434448h,4,256,')
    replace(' QWORD 8 DUP(0)\n',
        f' QWORD OFFSET hcd_template_directory\n DWORD {len(classfiles)},32\n'
        f' QWORD OFFSET hcd_template_policies\n DWORD {len(policies)},64\n QWORD OFFSET {pd}\n QWORD 0,0,0\n')
    for slot in slots:
        index=slot['template_index'];replace(f' DWORD {slot["type_id"]},0\n',f' DWORD {slot["type_id"]},{index}\n')
        if index and slot.get('binding_symbol')is None:
            replace(' QWORD OFFSET hcd_template_bytes,OFFSET '+slot['class_descriptor']+'\n',
                    f' QWORD OFFSET hcd_template_bytes_{index},OFFSET '+slot['class_descriptor']+'\n')
    directory=['ALIGN 8','hcd_template_directory LABEL BYTE']
    for i,(blob,count)in enumerate(zip(classfiles,counts)):
        label='hcd_template_bytes'if i==0 else'hcd_template_bytes_'+str(i)
        directory += [f' QWORD OFFSET {label},{len(blob)}',f' DWORD {i},{count}',f' QWORD OFFSET hcd_template_name_{i}']
    directory += ['ALIGN 8','hcd_template_policies LABEL BYTE']
    for p in policies:
        directory += [' DWORD '+','.join(str(p[k])for k in('profile','lookup_type_id','loader_index','module_index','flags','initialize_mask','class_data_mode','class_data_type_id')),
            ' QWORD '+('OFFSET '+_symbol('boom_layout'+str(p['class_data_type_id']))if p['class_data_mode']==1 else'0'),
            ' DWORD '+','.join(str(p[k])for k in('class_flags','nullable_initializer','static_root_cells','method_count')),' QWORD 0']
    replace('.const\n','.const\n'+'\n'.join(directory)+'\n')
    extra=[];name_labels={model['nominal_internal_name']:'hcd_expected_name'}
    for i,name in enumerate(defined):
        encoded=name.encode('utf-16-le');units=[int.from_bytes(encoded[j:j+2],'little')for j in range(0,len(encoded),2)]
        fresh=name not in name_labels
        if fresh:name_labels[name]='hcd_template_name_units_'+str(i)
        words=name_labels[name]
        extra += ['ALIGN 8',f'hcd_template_name_{i} QWORD OFFSET {words}',f' DWORD {len(units)},0']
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
