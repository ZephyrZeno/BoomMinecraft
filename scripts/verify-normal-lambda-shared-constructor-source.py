"""Independent Class-opcode semantics for the finite shared constructor rule."""
import importlib.util
import inspect
from pathlib import Path
import sys

sp=importlib.util.spec_from_file_location('ctor699_Source',Path(__file__).with_name('normal-lambda-shared-constructor-source.py'))
X=importlib.util.module_from_spec(sp);sys.modules[sp.name]=X;sp.loader.exec_module(X)
sp=importlib.util.spec_from_file_location('ctor699_old_verifier',X.ROOT/'scripts/verify-normal-lambda-shared-cp-source.py')
V=importlib.util.module_from_spec(sp);sys.modules[sp.name]=V;sp.loader.exec_module(V)
text=inspect.getsource(V.semantics);start=text.index('    sam=[]\n');end=text.index('    S.check([steps(',start)
before=text[start:end]
after="""    impl=contract['implementation'];opcode=183
    returned,wanted=contract['implementation_result'],contract['instantiated_result']
    sam=[(187,impl['owner']),(89,),(183,impl['owner'],'<init>','()V',False,None),(176,)]
"""
_semantics=X.project(V.semantics,[(before,after)],V.__dict__)


def semantics(blob,contract,record=None):
    if contract['rule']!=X.RULE:return V.semantics(blob,contract,record)
    X.contract_shape(contract)
    return _semantics(blob,contract,record)


def verify_record(sources,record,selection=None):
    plan=record['contract'];origin=X.verify_instruction_origin(sources,plan,record['origin']['generated'])
    blob=V.S.checked(record['class_file']).read_bytes()
    return dict(verified=True,source_occurrences=origin,generated_Class=semantics(blob,plan,record),
        selected_original_callers=X.selected_callers(sources,plan,selection)if selection else None,
        native_or_runtime_admission=False)
