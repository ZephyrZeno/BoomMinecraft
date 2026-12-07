"""Discover Code roots exposed by a source-qualified constructor directory delta."""
from pathlib import Path
import importlib.util,re
_spec=importlib.util.spec_from_file_location('constructor_Code_roots_canonical',Path(__file__).with_name('constructor-invocation-source.py'))
C=importlib.util.module_from_spec(_spec);_spec.loader.exec_module(C)
require=C.check

def discover(model,selection,directory):
    require(directory['verified']and not directory['original_Class_or_Java_Code_selection_changed'],
        'Qualified constructor directory postpass required')
    rows=model['records'];changed=directory['changed_indices'];disabled=directory['retained_disabled_indices']
    require(changed==sorted(set(changed))and all(type(i)is int and 0<=i<len(rows)for i in changed),
        'Unique ordered original directory coordinates required')
    require(disabled==sorted(set(disabled))and all(type(i)is int and 0<=i<len(rows)for i in disabled),
        'Exact disabled-site coordinates required')
    classes=[r['class_id']for r in selection['selected_classes']]
    require(len(set(classes))==len(classes),'Unique selected Class states required')
    _,pending,_,_=C.selected_sites(model,classes,selection['selected_methods'])
    require(sorted(pending)==directory['pending_method_UIDs'],'Current canonical pending method inventory differs')
    pending=set(pending);disabled=set(disabled);roots=[];unavailable=[]
    for index in changed:
        row=rows[index];uid=row['method']
        if index in disabled or uid not in pending:continue
        require(row['available']and str(uid)not in selection['selected_methods']and 'boom_m'+str(uid)not in selection['selected_function_sha256'],
            'A constructor root must name genuinely unselected original Code')
        require(re.fullmatch('[0-9a-f]{64}',row['source_sha256']or'')is not None and
            re.fullmatch('[0-9a-f]{64}',row['code_sha256']or'')is not None,'Original Class and Code digests required')
        fact=dict(directory_index=index,UID=uid,Class=row['owner'],slot=row['slot'],name='<init>',descriptor=row['descriptor'],
            original_Class_SHA256=row['source_sha256'],original_Code_SHA256=row['code_sha256'])
        if row['target_emitted']:roots.append(fact)
        else:unavailable.append(dict(fact,reason='Original Code is not emitted by this cached compiler; backend work required'))
    require(len({r['UID']for r in roots+unavailable})==len(roots)+len(unavailable),'Unique exposed original constructor roots required')
    return dict(verified=True,original_method_roots=sorted(roots,key=lambda r:r['UID']),backend_work_required=sorted(unavailable,key=lambda r:r['UID']),
        fixed_point=not roots and not unavailable,source_only=True,Class_or_Code_selection_mutated=False,Native_executed=False)
