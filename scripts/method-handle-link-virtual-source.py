"""Source-bound kind1 keys for original static linkToVirtual instructions.

The full key is consumed by the existing assembly signature bridge. This
build-time projection publishes neither an RMN nor an ordinary Code0 body.
"""
import importlib.util
from pathlib import Path


ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
S=load('virtual_key_original_special','method-handle-link-special-source.py')
H=load('virtual_key_source_projection','normal-lambda-initializer-source.py')
HANDLER=S.HANDLER
SCHEMA='source_bound_link_virtual_signature_v1'
require,symbol=S.require,S.symbol

validate_model,VALIDATOR_SOURCE_INVERSE=H.project(S.validate_model,[
    ("model['name'] == 'linkToSpecial'","model['name'] == 'linkToVirtual'"),
    ("model['signature_kind'] == 3","model['signature_kind'] == 1"),
    ('len(raw),3,len(full)','len(raw),1,len(full)'),
    ('Source-bound static Special contract required','Source-bound static Virtual contract required')],dict(SCHEMA=SCHEMA))

project_site,PROJECTOR_SOURCE_INVERSE=H.project(S.project_site,[
    ("model['name'] == 'linkToSpecial'","model['name'] == 'linkToVirtual'"),
    ("model['intrinsic_kind'] == 3","model['intrinsic_kind'] == 1"),
    ('source_opcode=184, signature_kind=3','source_opcode=184, signature_kind=1'),
    ('Only original static signature-polymorphic linkToSpecial is supported','Only original static signature-polymorphic linkToVirtual is supported'),
    ('Special seam supports exact Object/int user slots to Object, int or void','Virtual seam supports exact Object/int user slots to Object, int or void')],dict(SCHEMA=SCHEMA,validate_model=validate_model))

key_assembly,KEY_SOURCE_INVERSE=H.project(S.key_assembly,[],dict(validate_model=validate_model))
wrapper_assembly,WRAPPER_SOURCE_INVERSE=H.project(S.wrapper_assembly,[],dict(validate_model=validate_model))
batch_assembly,BATCH_SOURCE_INVERSE=H.project(S.batch_assembly,[],dict(key_assembly=key_assembly,wrapper_assembly=wrapper_assembly))
