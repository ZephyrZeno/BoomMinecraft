"""Discover and qualify original ResourceBundle constructor cohorts, never guest Code.

The caller supplies a complete locked nominal catalog, current selection, qualified
pending model and a pinned original-Class reader. Returned requests still require
the ordinary compiler, machine/PE admission and actual-entry regression.
"""
from pathlib import Path
import hashlib
import importlib.util
import re

_spec=importlib.util.spec_from_file_location('resource_constructor_original_Class',Path(__file__).with_name('verify-translation-ir.py'))
RAW=importlib.util.module_from_spec(_spec);_spec.loader.exec_module(RAW)
PREFIXES=('sun/text/resources/','sun/util/resources/')
MODULES={'bootstrap':'jdk:java.base','platform':'jdk:jdk.localedata'}


def require(value,message):
    if not value:raise ValueError(message)


def digest(blob):return hashlib.sha256(blob).hexdigest()


def qualify(classes,selection,pending,constructors,read_original):
    """Return all eligible original no-arg superclass-only constructors in scope.

    Package membership is discovery, not Code admission. Every candidate is read
    from its original Class, its actual CP superclass call is resolved, and missing
    parent Code is pruned to a fixed point. No IDs, methods or Class states mutate.
    """
    require(callable(read_original),'Pinned original-Class reader required')
    catalog={r['id']:r for r in classes};names={(r['origin']['loader'],r['name']):r for r in classes}
    require(len(catalog)==len(names)==len(classes),'Unique nominal Class identities required')
    selected={r['class_id']for r in selection['selected_classes']}
    require(len(selected)==len(selection['selected_classes']),'Unique selected Class states required')
    require(pending.get('verified')is True and pending.get('diagnostic_only')is True
            and pending.get('provided_Java_methods')==0,'Qualified diagnostic-only pending model required')
    pending_rows={r['UID']:r for r in pending['rows']}
    require(len(pending_rows)==len(pending['rows']),'Unique pending constructor UIDs required')
    records={r['method']:r for r in constructors['records']}
    require(len(records)==len(constructors['records']),'Unique original constructor directory required')
    candidates=[]
    for uid,row in sorted(records.items()):
        cls=catalog.get(row['owner'])
        require(cls is not None,'Constructor owner absent from nominal catalog')
        if (row['owner']not in selected or not row['available']or not row['target_emitted']
                or uid not in pending_rows or str(uid)in selection['selected_methods']
                or not cls['name'].startswith(PREFIXES)):
            continue
        stop=pending_rows[uid]
        require(stop['symbol']=='boom_m'+str(uid)and stop['Class']==row['owner']
                and stop['slot']==row['slot']and stop['descriptor']==row['descriptor']
                and stop['Java_implementation_supplied']is False,
                'Exact unprovided original constructor identity required')
        require('boom_m'+str(uid)not in selection['selected_function_sha256']
                and 'boom_m'+str(uid)+'_body'not in selection['selected_function_sha256'],
                'A provided original procedure is not a missing constructor')
        require(stop['original_Class_SHA256']==row['source_sha256']==cls['origin']['sha256']
                and stop['original_Code_SHA256']==row['code_sha256']
                and re.fullmatch('[0-9a-f]{64}',row['code_sha256']or'')is not None,
                'Original Class and Code digest identities differ')
        candidates.append((uid,row,cls))
    raw_cache={}
    def original(cls):
        cid=cls['id']
        if cid not in raw_cache:
            origin=cls['origin']
            require(not origin.get('generated')and not origin.get('transformed')
                    and origin['source_id']==MODULES.get(origin['loader']),
                    'Locked java.base / jdk.localedata original Class required')
            blob=read_original(cls)
            require(isinstance(blob,bytes)and len(blob)>=8 and digest(blob)==origin['sha256']
                    and int.from_bytes(blob[6:8],'big')==origin['java_class_major'],
                    'Original Class bytes or version differ')
            raw=RAW.Source(blob)
            require(raw.name==cls['name']and raw.parent==(cls['superclass']or'')
                    and raw.access==cls['access']and raw.interfaces==cls['interfaces']
                    and len(raw.methods)==len(cls['method_ids']),
                    'Original Class declarations differ')
            raw_cache[cid]=raw
        return raw_cache[cid]
    ready={};deferred=[]
    for uid,row,cls in candidates:
        require(type(row['slot'])is int and 0<=row['slot']<len(cls['method_ids'])
                and cls['method_ids'][row['slot']]==uid,'Original declared method slot differs')
        raw=original(cls);method=raw.methods[row['slot']];code=raw.code(method)
        require(method['name']=='<init>'and method['descriptor']==row['descriptor']and code
                and digest(code['bytes'])==row['code_sha256'],'Original constructor declaration or Code differs')
        fact=dict(UID=uid,Class=cls['id'],owner=raw.name,loader=cls['origin']['loader'],
                  name=method['name'],descriptor=method['descriptor'],access=method['access'],
                  Code_length=len(code['bytes']),Code_SHA256=row['code_sha256'],
                  original_Class_SHA256=cls['origin']['sha256'],origin=cls['origin'],already_selected_Code=False)
        program=list(RAW.stream(code['bytes']))
        if (method['descriptor']!='()V'or method['access']&(8|0x100|0x400)
                or code['handlers']or len(code['bytes'])!=5
                or [op['opcode']for op in program]!=[42,183,177]):
            deferred.append(dict(original=fact,reason='Not an exact no-arg superclass-only original constructor'));continue
        call=raw.member(program[1]['operand']['Constant'])
        require(call==dict(owner=raw.parent,name='<init>',descriptor='()V',interface=False),
                'Original invokespecial must name the exact direct superclass constructor')
        parent=names.get(('bootstrap',raw.parent))
        if parent is None:
            deferred.append(dict(original=fact,reason='Superclass is outside the qualified bootstrap parent domain'));continue
        parent_raw=original(parent);targets=[pid for pid,pm in zip(parent['method_ids'],parent_raw.methods)
                                           if(pm['name'],pm['descriptor'])==('<init>','()V')]
        require(len(targets)==1,'Unique original superclass constructor required')
        ancestors=[];node=cls
        while True:
            require(node['name']not in ancestors,'Cyclic original superclass ancestry')
            ancestors.append(node['name']);node_raw=original(node)
            if not node_raw.parent:break
            node=names.get(('bootstrap',node_raw.parent))
            require(node is not None,'Complete original bootstrap ancestor declarations required')
        if 'java/util/ResourceBundle'not in ancestors:
            deferred.append(dict(original=fact,reason='Not in the original ResourceBundle inheritance family'));continue
        ready[uid]=dict(fact,original_program=program,original_super_constructor=dict(**call,UID=targets[0],ClassID=parent['id']),
                        original_ResourceBundle_ancestry=ancestors)
    changed=True
    while changed:
        changed=False
        for uid,row in list(ready.items()):
            parent=row['original_super_constructor']['UID']
            if str(parent)not in selection['selected_methods']and parent not in ready:
                deferred.append(dict(original=row,reason='Original superclass constructor is outside the supplied or already selected closure'))
                del ready[uid];changed=True
    roots=sorted(ready.values(),key=lambda r:r['UID'])
    requests=[dict(class_id=r['Class'],method_id=r['UID'],class_sha256=r['original_Class_SHA256'],
                   code_sha256=r['Code_SHA256'],name=r['name'],descriptor=r['descriptor'])for r in roots]
    return dict(verified=True,Source_only=True,discovered_candidates=len(candidates),original_method_roots=roots,
                ordinary_compiler_requests=requests,deferred_original_methods=deferred,ready_methods=len(roots),
                deferred_methods=len(deferred),original_Classes_reparsed=len(raw_cache),
                all_qualified_parent_UIDs_selected_or_in_cohort=True,Class_or_Code_selection_mutated=False,
                ordinary_compiler_and_machine_admission_still_required=True,new_Java_Code_supplied=0,
                actual_graph_installed=False,Native_executed=False,full_game_ready=False)
