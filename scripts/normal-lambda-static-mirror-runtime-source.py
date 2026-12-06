"""Static-cohort metadata with canonical non-java.base bootstrap module mirrors.

Original bootstrap classes in java.xml/java.rmi have loader0 and a nonzero
named-module ID. Preserve their actual index row; never relabel them as app
classes or java.base. The frozen app/java.base domains and Class/Code writers
remain unchanged. Each consumer supplies the exact original mirror authority.
"""
from pathlib import Path
import importlib.util,json,types,zipfile

ROOT=Path(__file__).resolve().parents[1]
def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
S=load('static_mirror_preserved_runtime','normal-lambda-static-cohort-runtime-source.py')
A=load('static_mirror_original_IO','original-source-delta.py')
F,C,B=S.F,S.C,S.B
require=F.require
PROVENANCE='original_named_bootstrap_module_mirror'


def original_mirror(authority,host):
    with zipfile.ZipFile(A.checked(authority))as archive:
        rows=[row for line in archive.open('types.jsonl')if(row:=json.loads(line))['type_id']==host]
    require(len(rows)==1,'Unique canonical original host mirror required');return rows[0]


def named_bootstrap(mirror):
    return mirror['flags']==2 and mirror['loader']==0 and type(mirror['module'])is int and mirror['module']>0


def qualified_mirror_record(g,authority):
    mirror=g['class_mirror'];proof=g.get(PROVENANCE)
    if not named_bootstrap(mirror):
        require(proof is None,'Named bootstrap proof cannot relabel an existing mirror domain')
        require((mirror['loader']==0 and mirror['module']==0)if mirror['flags']&1 else(mirror['loader']>0 and mirror['module']>0),
            'Explicit bootstrap or registered app mirror domain');return
    host=g['contract']['host'];require(authority is not None and proof is not None and proof['index']==authority,'Explicit actual mirror authority required')
    original=original_mirror(authority,host['class_id'])
    require(proof==dict(index=authority,host_type_id=host['class_id'],host_origin=host['origin'],canonical_original_mirror=original),
        'Exact original host mirror and provenance required')
    require(host['origin']['loader']=='bootstrap'and host['origin']['source_id'].startswith('jdk:')and
        host['origin']['source_id']!='jdk:java.base'and original['loader']==0 and original['flags']==0 and original['module']>0 and
        (mirror['loader'],mirror['module'],mirror['flags'])==(original['loader'],original['module'],(original['flags']&1)|2),
        'Original non-java.base bootstrap loader/module must be retained exactly')


def record(sources,contract,**kwargs):
    g,blob=S.record(sources,contract,**kwargs)
    if named_bootstrap(g['class_mirror']):
        ref=sources.summary['class_literals']['index'];host=contract['host'];original=original_mirror(ref,host['class_id'])
        require(kwargs['host_mirror']==original,'Actual canonical host mirror required before record creation')
        g[PROVENANCE]=dict(index=ref,host_type_id=host['class_id'],host_origin=host['origin'],canonical_original_mirror=original)
        qualified_mirror_record(g,ref)
    return g,blob


_old_domain="""require((mirror['loader']==0 and mirror['module']==0)if mirror['flags']&1 else(mirror['loader']>0 and mirror['module']>0),
        'Explicit bootstrap or registered app mirror domain')"""
_record,RECORD_INVERSE=F.H.project(B.normal_record,
    [(row['before'],row['after'])for row in S.NORMAL_RECORD_INVERSE['edits']]+[(_old_domain,'qualified_mirror_record(record,mirror_authority)')],
    dict(F=F,record_semantics=S.record_semantics,validate_fields=S.validate_fields,qualified_mirror_record=qualified_mirror_record))


def validator(authority):
    return types.FunctionType(_record.__code__,dict(_record.__globals__,mirror_authority=authority),_record.__name__,_record.__defaults__)


def normal_record(g,blob,cid,uid,fid,*,mirror_authority=None):
    return validator(mirror_authority)(g,blob,cid,uid,fid)


def propose(sources,namespace,selection,requests,host_mirrors,class_path):
    fn=types.FunctionType(S._propose.__code__,dict(S._propose.__globals__,RECORD=types.SimpleNamespace(record=record)),S._propose.__name__,S._propose.__defaults__)
    result=fn(sources,namespace,selection,requests,host_mirrors,class_path);cid,uid,fid=(namespace[k]for k in('type_capacity','method_capacity','field_capacity'));validate=validator(sources.summary['class_literals']['index'])
    for g in result['records']:
        F.verify_contract(sources,g['contract']);validate(g,result['class_bytes'][cid],cid,uid,fid);cid+=1;uid+=3;fid+=len(g['layout']['fields'])
    require((cid,uid,fid)==tuple(result['proposed_capacities'][k]for k in('type_capacity','method_capacity','field_capacity')),'Complete actual static-cohort identity tail')
    return result


def namespace(*args):
    prefix=args[5];summary=json.loads(A.checked(prefix['base']['batch_summary']).read_bytes());validate=validator(summary['class_literals']['index'])
    fn=types.FunctionType(S._namespace.__code__,dict(S._namespace.__globals__,normal_record=validate),S._namespace.__name__,S._namespace.__defaults__)
    result=fn(*args);fields=[f for g in result['new_normal_additions']for f in g['layout']['fields']]
    return dict(result,new_capture_fields=len(fields),new_reference_fields=sum(f['reference']for f in fields),new_scalar_fields=sum(not f['reference']for f in fields))


def project_units(summary,*args,**kwargs):
    validate=validator(summary['class_literals']['index'])
    fn=types.FunctionType(S.project_units.__code__,dict(S.project_units.__globals__,normal_record=validate),S.project_units.__name__,S.project_units.__defaults__)
    return fn(summary,*args,**kwargs)


def members(sources,records,namespace,assemblies,type_ids,nestmate_proof):
    fn=types.FunctionType(S.members.__code__,dict(S.members.__globals__,normal_record=validator(sources.summary['class_literals']['index'])),S.members.__name__,S.members.__defaults__)
    return fn(sources,records,namespace,assemblies,type_ids,nestmate_proof)


render=S.render
V=S.V
