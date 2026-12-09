"""Project source-qualified normal Lambda query rows at an ordinary type tail.

The Classfile query producer is shared with ordinary named Classes, but the
normal Lambda ledger and original hidden-nestmate access domain stay distinct.
No original host's annotation, lexical or direct-interface rows are aliased.
"""
from pathlib import Path
import importlib.util


def load(name):
    spec=importlib.util.spec_from_file_location('normal_query_'+name,Path(__file__).with_name(name+'.py'))
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


S=load('normal-lambda-after-named-runtime-source')
Q=load('named-generated-class-queries-source')
_project,SOURCE_INVERSE=S.F.H.project(Q.project_units,[
    ("g,=namespace['named_additions'];I=R.module('verify-translation-ir');raw=I.Source(R.checked(g['class_file']).read_bytes())",
     "g,=namespace['new_normal_additions'];g=dict(g,raw_class_name=g['contract']['generated_name']);I=R.module('verify-translation-ir');raw=I.Source(R.checked(g['class_file']).read_bytes())")],{})


def project_units(namespace,normal_proof,authority,current_units):
    g,=namespace['new_normal_additions']
    S.validator(authority)(g,S.A.checked(g['class_file']).read_bytes(),namespace['old_type_capacity'],
        namespace['old_method_capacity'],namespace['old_field_capacity'])
    fact=normal_proof['per_record'][str(g['type_id'])]
    S.require(fact['host_type_id']==g['contract']['host']['class_id'] and
              fact['interface_type_id']==g['contract']['interface']['class_id'],
              'Same original Lambda host and direct interface proof required')
    desc='L'+g['contract']['interface']['name']+';'
    plans,model=_project(namespace,{desc:fact['interface_type_id']},current_units)
    model.update(normal_Lambda_Class=True,normal_record_source_verified=True,Source_inverse=SOURCE_INVERSE,
        class_nest_identity_from_new_MHRM_self_row=False,
        original_hidden_nestmate_host=g['contract']['host']['class_id'],
        hidden_nestmate_member_domain_separately_required=True)
    return plans,model
