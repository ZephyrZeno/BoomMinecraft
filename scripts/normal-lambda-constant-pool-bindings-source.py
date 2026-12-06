"""Resolve generated Class constants through original loader/type authority.

Array Class constants are descriptors, not ordinary Classfile names. Their
existing IDs come from the locked original runtime type index; no Class or
array identity is allocated or invented by this build-time resolver.
"""
from pathlib import Path
import importlib.util

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('constant_pool_binding_original_Source',ROOT/'scripts/normal-lambda-source.py')
C=importlib.util.module_from_spec(spec);spec.loader.exec_module(C)


def resolve(sources,record,name):
    C.require(isinstance(name,str)and name,'Actual nonempty Class constant name required')
    if name==record['contract']['generated_name']:
        ident=record['type_id'];C.require(type(ident)is int and ident>=0,'Explicit generated self identity required')
        return ident,dict(kind='generated-self',name=name,type_id=ident)
    loader=record['origin']['loader']
    if name.startswith('['):
        args,result=C.P.signature('()'+name)
        C.require(not args and result==name,'Exact original array descriptor required')
        row=sources.ty(loader,name);C.require(row['kind']==3 and row['name']==name and
            sources.types.get(row['id'])==row,'Exact locked original array type row required')
        return row['id'],dict(kind='original-array',name=name,type_id=row['id'],original_type=row,
            defining_loader=row['defining_loader'],lookup_loader=loader,authority=sources.summary['runtime_metadata']['index'])
    cls=sources.lookup(loader,name);C.require(cls is not None,'Original CP Class loader resolution '+name)
    return cls['id'],dict(kind='original-Class',name=name,type_id=cls['id'],origin=cls['origin'],lookup_loader=loader)
