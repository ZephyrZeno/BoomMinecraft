"""Resolve original array Class constants without aliasing them to Object.

This is a build-time CP binding API. Array identities/layouts already exist in
the actual parent catalogue; no game implementation or new Class is created.
"""
from pathlib import Path
import importlib.util,json
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('spread_CP_original_rules',ROOT/'scripts/derived-lambdaform-spread-source.py')
F=importlib.util.module_from_spec(s);s.loader.exec_module(F)
require=F.require

def resolver(sources,namespace,*,read):
    require(namespace.get('batch_only') and namespace['batch_groups'],'Explicit spread batch required')
    arrays={};proofs=[];catalogue=sources.summary['array_types'];rows=[]
    for line in F.A.checked(catalogue).open(encoding='utf8'):
        row=json.loads(line)
        if row.get('descriptor')==F.ARRAY:rows.append(row)
    component=sources.lookup('bootstrap','java/lang/Object')
    selected=F.ARRAYS.select(F.ARRAY,rows,component)
    require(sources.ty('bootstrap',F.ARRAY)['id']==selected['runtime_type_id'],
            'Original array catalogue and runtime metadata must agree')
    for group in namespace['batch_groups']:
        proof=read(group['definition_source'])
        require(proof['verified'] and proof['schema']==F.SCHEMA and proof['parent_build']==namespace['parent'] and
                proof['class_file']==group['Classfile'],'Exact actual-parent spread Source and original Classfile required')
        require(proof['array_catalogue']==catalogue and proof['retained_array']==selected and
                proof['original_array_catalogue_rows']==rows and proof['original_component_Class']==component,
                'CP array identity requires the whole original catalogue/component proof')
        arrays[F.ARRAY]=selected['runtime_type_id'];proofs.append(group['definition_source'])
    def resolve(name):
        if name.startswith('['):
            require(name in arrays,'Unqualified original array CP Class: '+name)
            return arrays[name]
        cls=sources.lookup('bootstrap',name)
        require(cls is not None,'Original bootstrap CP Class must resolve: '+name)
        return cls['id']
    return resolve,dict(verified=True,array_Class_bindings=arrays,original_array_catalogue=catalogue,
        original_component_Class=component,definition_sources=proofs,namespace_parent=namespace['parent'],
        original_array_identity_retained=True,array_Object_alias=False,new_array_layout=False,
        Source_APIs=[F.A.artifact(__file__),F.A.artifact(F.__file__),F.A.artifact(F.ARRAYS.__file__)])
