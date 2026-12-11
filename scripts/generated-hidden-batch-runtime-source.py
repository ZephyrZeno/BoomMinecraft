"""Project one metadata transition for several independently qualified MH Classes.

The retained producer's complete before/after ASM reconstruction stays intact.
Its only single-Class runtime dependency is the ClassFlags row; all prototypes
must have identical actual flags. Code, fields and frames are checked per source.
"""
from pathlib import Path
import copy
import importlib.util

ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


B=load('hidden_batch_runtime_contract',ROOT/'scripts/generated-hidden-batch-source.py')
F=B.F
BASE=load('hidden_batch_runtime_retained',ROOT/'scripts/derived-hidden-after-named-runtime-source.py')
FLAGS=load('hidden_batch_runtime_flags',ROOT/'scripts/class-flags-source.py')
require=F.require


def validate(sources,old,namespace):
    require(namespace.get('batch_only') and namespace.get('actual_parent_namespace_unchanged') and namespace['batch_groups'],'Explicit nonempty proposal batch required')
    groups=namespace['batch_groups'];locals_=[];classes={};inputs=[]
    for group in groups:
        prep=F.N.read(group['preparation']);local=F.N.read(group['local_namespace']);proof=F.N.read(prep['definition_source'])
        require(prep['actual_parent']==namespace['parent'] and prep['namespace']==group['local_namespace'] and prep['definition_source']==group['definition_source'],
                'Exact actual-parent preparation and local reservation required')
        require(F.qualify(sources,namespace['parent'],prep['capture'])==proof,'Complete original per-Class source qualification required')
        require(F.reserve(sources,namespace['parent'],namespace['old_namespace'],prep['capture'],prep['definition_source'],prep['metadata_view'],capacity=len(local['slots']))==local,
                'Whole independent actual-base reservation must replay')
        blob=F.N.checked(group['Classfile']).read_bytes();raw=F.C.I.Source(blob);owner,frames=F.F.original_methods(blob)
        require(owner==raw.name=='java/lang/invoke/LambdaForm$MH' and len(raw.methods)==2,'Exact original MH static-entry declaration required')
        classes[group['Classfile']['digest']['sha256']]=(blob,raw,frames)
        locals_.append(local);inputs += [group[k]for k in ('preparation','local_namespace','Classfile','capture','definition_source','namespace')]
    expected,projected=B.combine(old,locals_);expected['batch_groups']=groups;expected['base_prefix']=old['base_prefix']
    require(expected==namespace,'Whole combined namespace must match the immutable local projections')
    previous=namespace['old_namespace']
    for group,wanted in zip(groups,projected):
        wanted['old_namespace']=previous;require(F.N.read(group['namespace'])==wanted,'Whole rebased per-Class proposal required');previous=group['namespace']
    flags=[FLAGS.original(blob)for blob,_,_ in classes.values()]
    require(flags and all(row==flags[0]for row in flags),'Shared ClassFlags metadata prototype must be byte-semantically identical')
    for ref in inputs:F.A.checked(ref)
    return classes,inputs


_project,PRODUCER_SOURCE_INVERSE=F.H.project(BASE.project_units,[
    ("F=load('derived-lambdaform-reference-projection-source')","F=load('derived-lambdaform-reference-typed-source')"),
    ("namespace['templates'][:-1]==old['templates']","namespace['templates'][:len(old['templates'])]==old['templates'] and len(namespace['templates'])==len(old['templates'])+len(namespace['batch_groups'])"),
    ("proof=F.N.read(namespace['definition_source']);need(proof==F.qualify(sources,namespace['parent'],namespace['capture']),'Complete original projection definition source required')",
     "class_by_source,batch_inputs=validate_batch(sources,old,namespace)"),
    ("blob=D.checked(namespace['class_file']).read_bytes();raw=D.R.module('verify-translation-ir').Source(blob)",
     "blob,raw,_=class_by_source[namespace['slots'][0]['source_sha256']]"),
    ("for i,slot in enumerate(namespace['slots']):\n        D._slot_shape",
     "for i,slot in enumerate(namespace['slots']):\n        slot_blob,slot_raw,slot_frames=class_by_source[slot['source_sha256']]\n        D._slot_shape"),
    ("slot['source_sha256']==hashlib.sha256(blob).hexdigest()","slot['source_sha256']==hashlib.sha256(slot_blob).hexdigest()"),
    ("slot['runtime_class_name']==raw.name.replace('/','.')","slot['runtime_class_name']==slot_raw.name.replace('/','.')"),
    ("slot['static_field'][key]==raw.fields[0][key]","slot['static_field'][key]==slot_raw.fields[0][key]"),
    ("zip(slot['methods'],raw.methods,frames)","zip(slot['methods'],slot_raw.methods,slot_frames)"),
    ("code=raw.code(method);need(code is not None","code=slot_raw.code(method);need(code is not None"),
],dict(validate_batch=validate))


def project_units(sources,summary,prefix,old,namespace,current_units,*,progress=None):
    plans,model=_project(sources,summary,prefix,old,namespace,current_units,progress=progress)
    # The retained body uses a common flags prototype, not a common Code hash.
    model['original_Class_sha256']=None
    model.update(original_Classfiles=[g['Classfile']for g in namespace['batch_groups']],
                 independently_qualified_templates=len(namespace['batch_groups']),
                 shared_ClassFlags_only=True,all_Code_and_frames_qualified_per_Class=True,
                 batch_producer_Source_inverse=PRODUCER_SOURCE_INVERSE)
    model['Source_APIs'] += [F.A.artifact(p)for p in [__file__,B.__file__,FLAGS.__file__]]
    model['Source_APIs'] += [g[k]for g in namespace['batch_groups']for k in ('preparation','local_namespace','Classfile','capture','definition_source','namespace')]
    return plans,model
