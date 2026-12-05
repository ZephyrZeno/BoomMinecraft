"""Independent complete kind2 keys for original static linkToStatic calls.

The legacy mode3 Site64 frontend remains independent. These immutable keys
query already published records; they create neither RMNs nor cache records.
"""
import importlib.util
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
S=load('static_key_original_special','method-handle-link-special-source.py')
H=load('static_key_source_projection','normal-lambda-initializer-source.py')
HANDLER=S.HANDLER
SCHEMA='source_bound_link_static_signature_v1'
require,symbol=S.require,S.symbol

validate_model,VALIDATOR_SOURCE_INVERSE=H.project(S.validate_model,[
    ("model['name'] == 'linkToSpecial'","model['name'] == 'linkToStatic'"),
    ("model['signature_kind'] == 3","model['signature_kind'] == 2"),
    ("model['first_user_is_existing_receiver'] is True","model['first_user_is_existing_receiver'] is False"),
    ("2 <= len(full) <= 32 and full[0] == ids['Object'] and full[-1] == ids['MemberName']","1 <= len(full) <= 32 and full[-1] == ids['MemberName']"),
    ("(ids['Object'], ids['I'])","(ids['Object'], ids['I'], ids.get('J'), ids.get('F'), ids.get('D'))"),
    ('len(raw),3,len(full),len(full)','len(raw),2,len(full),sum(2 if i in (ids.get("J"), ids.get("D")) else 1 for i in full)'),
    ('Source-bound static Special contract required','Source-bound static key contract required')],dict(SCHEMA=SCHEMA))

project_site,PROJECTOR_SOURCE_INVERSE=H.project(S.project_site,[
    ("model['name'] == 'linkToSpecial'","model['name'] == 'linkToStatic'"),
    ("model['intrinsic_kind'] == 3","model['intrinsic_kind'] == 2"),
    ("len(full) >= 2 and full[0] == ids['Object'] and full[-1] == ids['MemberName']","full and full[-1] == ids['MemberName']"),
    ("(ids['Object'], ids['I'])","(ids['Object'], ids['I'], ids['J'], ids['F'], ids['D'])"),
    ("('Object', 'I', 'V', 'MemberName')","('Object', 'I', 'J', 'F', 'D', 'V', 'MemberName')"),
    ('source_opcode=184, signature_kind=3','source_opcode=184, signature_kind=2'),
    ('first_user_is_existing_receiver=True','first_user_is_existing_receiver=False'),
    ('Only original static signature-polymorphic linkToSpecial is supported','Only original static signature-polymorphic linkToStatic is supported'),
    ('Exact Object receiver and trailing MemberName control required','Original trailing MemberName control required'),
    ('Special seam supports exact Object/int user slots to Object, int or void','Static key seam supports exact Object/int/long/float/double user slots to Object, int or void')],dict(SCHEMA=SCHEMA,validate_model=validate_model))

key_assembly,KEY_SOURCE_INVERSE=H.project(S.key_assembly,[],dict(validate_model=validate_model))
wrapper_assembly,WRAPPER_SOURCE_INVERSE=H.project(S.wrapper_assembly,[],dict(validate_model=validate_model))
batch_assembly,BATCH_SOURCE_INVERSE=H.project(S.batch_assembly,[],dict(key_assembly=key_assembly,wrapper_assembly=wrapper_assembly))
