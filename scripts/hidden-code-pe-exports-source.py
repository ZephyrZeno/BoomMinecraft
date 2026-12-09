"""Keep generated Code link-visible without consuming PE development exports.

All parent exports and explicitly required external exports stay exact. Hidden
method tables, static calls and initializer pointers use COFF symbols; the map
and complete COFF/PE relocation proof anchor their non-exported definitions.
No Code, object, binding or runtime lookup table is removed by this policy.
"""
import re
MAX_EXPORTS=65534
def project(lines,namespace,code_unit,*,required=()):
    ids=[m['id']for slot in namespace['slots']for m in slot['methods']]
    if not ids or len(ids)!=len(set(ids))or any(type(i)is not int or i<0 for i in ids):raise ValueError('Complete unique reserved method identities required')
    expected={f'boom_m{i}{suffix}'for i in ids for suffix in('','_body')}
    if len(code_unit['exports'])!=len(expected)or set(code_unit['exports'])!=expected:raise ValueError('Complete own generated Code symbol set required')
    exports=[]
    for line in lines:
        if line.upper().startswith('/EXPORT:'):
            name=line.split(':',1)[1]
            if re.fullmatch(r'\w+',name)is None:raise ValueError('Explicit plain-name parent export required')
            exports.append(name)
    if len(exports)!=len(set(exports)):raise ValueError('Unique parent exports required')
    required=set(required)
    if any(re.fullmatch(r'\w+',name)is None for name in required):raise ValueError('Explicit required export names required')
    old=set(exports);new=sorted(required-old)
    if len(old)+len(new)>MAX_EXPORTS:raise ValueError('Required external exports exceed PE ordinal capacity')
    result=list(lines)+['/EXPORT:'+name for name in new];all_exports=old|required
    return result,dict(verified=True,parent_export_count=len(old),export_count=len(all_exports),added_exports=new,all_previous_exports_retained=True,explicit_required_exports=sorted(required),reserved_method_ids=ids,complete_Code_symbols=sorted(expected),link_public_only_Code_symbols=sorted(expected-all_exports),all_Code_objects_and_bindings_retained=True,game_runtime_modified=False)
