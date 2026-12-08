"""Derive retained reference-array bindings from actual symbolic Class usage.

This profile selects existing one-dimensional bootstrap arrays. A new generated
component, a nested array or another defining domain needs its own metadata
qualification; it is never replaced by Object[] or selected by bare name.
"""
import re


def need(value,message):
    if not value:raise ValueError(message)


def descriptors(template):
    values=[f['descriptor']for f in template['fields']]+[m['descriptor']for m in template['methods']]
    for constant in template['constants']:
        symbol=constant['used_symbol']
        if not symbol:continue
        if 'Class'in symbol:values.append(symbol['Class'])
        for kind in('Field','Method'):
            if kind in symbol:values.append(symbol[kind]['descriptor'])
    result=set()
    for value in values:
        need(isinstance(value,str),'Actual symbolic type descriptors required')
        result.update(re.findall(r'\[+L[^;]*;',value))
    for descriptor in result:
        need(descriptor.startswith('[L')and not descriptor.startswith('[['),
             'Separate nested-reference-array metadata qualification required')
        name=descriptor[2:-1]
        need(name and not any(c in name for c in'.[;()')and all(name.split('/')),
             'Normalized exact original reference component required')
    return sorted(result)


def select(descriptor,rows,component):
    need(descriptor.startswith('[L')and descriptor.endswith(';')and component['name']==descriptor[2:-1]and
         component['origin']['loader']=='bootstrap'and component['origin']['source_id']=='jdk:java.base',
         'Exact source-bound bootstrap java.base component required')
    candidates=[r for r in rows if r['descriptor']==descriptor and r['defining_loader']=='bootstrap']
    need(len(candidates)==1,'One original loader-qualified array catalogue row required');row,=candidates
    need(type(row['id'])is int and row['id']>=0 and row['stack_type']=={'MetadataReference':row['id']}and
         row['component']=={'LinkedObject':component['id']},
         'Original array runtime identity, stack type and component must agree')
    return dict(descriptor=descriptor,runtime_type_id=row['id'],component_type_id=component['id'],
        kind=2,shift=3,dimensions=1,reference_array=True,loader='bootstrap',module='java.base',
        metadata_pointer='boom_t'+str(row['id']),ordinary_LOUT=None)
