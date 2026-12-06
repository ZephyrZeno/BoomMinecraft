"""Source-qualified fail stops for unresolved original static native declarations.

No native implementation, Java exception provider or return value is supplied.
The original caller and original declaration are checked independently
against Class bytes and cached compiler bindings before a category2 stop is made.
"""
from pathlib import Path
import hashlib,importlib.util,zipfile,json

ROOT=Path(__file__).resolve().parents[1]

def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

F=load('native_declaration_preserved_protocols','original-protocol-diagnostic-source.py')
H=load('native_declaration_Source_inverse','normal-lambda-initializer-source.py')
A,C,D=F.A,F.C,F.D
require=A.require


def qualify(sources,current,delta,frontiers):
    require(delta['verified_unchanged_prefix_and_explicit_additions']and frontiers,
        'Checked nonempty original native declaration cohort required')
    require(len({r['symbol']for r in frontiers})==len(frontiers)and
        all(r['kind']=='method'and r['symbol']in delta['new_diagnostic_symbols']for r in frontiers),
        'Unique newly unresolved native method symbols required')
    inputs=[];facts=[];wanted={}
    for row in frontiers:
        binding=row['binding'];uid=binding['resolved_method'];target=sources.classes[row['class_id']]
        require(not target['origin'].get('generated')and row['source_sha256']==target['origin']['sha256']and
            binding['label']==row['symbol']=='boom_m'+str(uid)and binding['kind']=='native_declaration'and
            binding['opcode']==184 and binding['implemented']is False and row.get('initialization')is None,
            'Exact original static native frontier identity required')
        require(str(uid)not in current['selected_methods']and row['symbol']not in current['selected_function_sha256']and
            all(str(uid)not in current.get(key,{})for key in A.MAPS if 'native'in key),
            'An executable or selected native method cannot be replaced by a stop')
        raw=sources.raw(target);require(uid in target['method_ids'],'Original native UID owner differs')
        method=raw.methods[target['method_ids'].index(uid)]
        require(method['access']&0x100 and method['access']&8 and not method['access']&0x400 and raw.code(method)is None,
            'Actual static native declaration with no Java Code required')
        require(row['method']['id']==uid and row['method']['name']==method['name']and
            row['method']['descriptor']==method['descriptor']==binding['descriptor']and
            row['method']['code_sha256']is None and row['method']['stage']=='declaration'and
            row['method']['assembly_emitted']is False and row['method']['assembly_unit']is None,
            'Canonical original native declaration facts required')
        caller=sources.classes[binding['caller_class']];caller_raw=sources.raw(caller)
        require(binding['caller_method']in caller['method_ids'],'Original native caller UID differs')
        cm=caller_raw.methods[caller['method_ids'].index(binding['caller_method'])];code=caller_raw.code(cm)
        require(code is not None,'Original native caller Code required');sha=hashlib.sha256(code['bytes']).hexdigest()
        selected=current['selected_methods'].get(str(binding['caller_method']))
        require(selected is None or selected==dict(class_id=caller['id'],
            name=cm['name'],descriptor=cm['descriptor'],code_sha256=sha,source_sha256=caller['origin']['sha256']),
            'Any selected original native caller Code must remain exact')
        member=caller_raw.member(binding['constant'])
        require((member['owner'],member['name'],member['descriptor'])==(target['name'],method['name'],method['descriptor']),
            'Original native call constant differs')
        pcs=[op['pc']for op in C.I.stream(code['bytes'])if op['opcode']==184 and op['operand']['Constant']==binding['constant']]
        require(pcs,'Actual original invokestatic instruction required')
        for owner in (target,caller):
            _,backing=A.original_class(sources.summary,owner);inputs+=backing;wanted[owner['id']]=owner
        facts.append(dict(symbol=row['symbol'],target=target['id'],native_UID=uid,access=method['access'],
            caller_UID=binding['caller_method'],caller_Code_SHA256=sha,PCs=pcs,binding=binding,
            native_Class_SHA256=target['origin']['sha256'],no_Java_Code=True,caller_Code_selected=selected is not None))
    cached={};remaining=set(wanted)
    for shard in sources.summary['shards']:
        if not remaining:break
        with zipfile.ZipFile(shard['zip']['path'])as archive:
            names={f'classes/{cid:06}.json':cid for cid in remaining}
            selected=sorted(set(names)&set(archive.namelist()))
            if not selected:continue
            A.checked(shard['zip']);inputs.append(shard['zip'])
            for name in selected:
                owner=json.loads(archive.read(name));cid=names[name]
                require(owner['class_id']==cid and owner['source_sha256']==wanted[cid]['origin']['sha256'],
                    'Cached original native/caller Class identity differs')
                cached[cid]=owner;remaining.remove(cid)
    require(not remaining,'Complete original native/caller compiler provenance required')
    for row,fact in zip(frontiers,facts):
        target=next((m for m in cached[fact['target']]['methods']if m['id']==fact['native_UID']),None)
        require(target is not None and all(target[k]==row['method'][k]for k in row['method']),
            'Cached original native declaration differs')
        binding=fact['binding'];caller=next((m for m in cached[binding['caller_class']]['methods']if m['id']==fact['caller_UID']),None)
        require(caller is not None and caller['code_sha256']==fact['caller_Code_SHA256']and binding in caller['bindings'],
            'Exact cached original native call binding required')
    return dict(verified=True,rows=D.rows(frontiers),original_sites=facts,inputs=inputs,
        diagnostic_only=True,provided_methods_added=0,native_implementations_added=0,
        catchable_Java_exception_added=False,full_game_ready=False)


_append,APPEND_INVERSE=H.project(F.append,[
    ("r['kind']in ('invokedynamic','unselected_method')", "r['kind']in ('invokedynamic','unselected_method','method')")],{})


def append(previous,records,qualification):
    require(qualification['verified']and qualification['diagnostic_only']and
        qualification['provided_methods_added']==qualification['native_implementations_added']==0,
        'Explicit qualified native diagnostic provenance required')
    strip=lambda row:{k:v for k,v in row.items()if k!='id'}
    actual={r['symbol']:strip(r)for r in records if r['kind']=='method'}
    require(actual=={r['symbol']:strip(r)for r in qualification['rows']},
        'Exactly qualified native declaration stops required')
    return _append(previous,records)
