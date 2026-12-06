"""Qualify original invokedynamic stops from selected and cached preflight callers.

An unselected caller is explicit Source-only provenance. It is not added to the
executable Java selection. The original Class, instruction and cached binding
checks are retained; selected callers must still match their exact Code digest.
"""
from pathlib import Path
import importlib.util

ROOT=Path(__file__).resolve().parents[1]

def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

F=load('preflight_protocol_preserved_Source','original-protocol-diagnostic-source.py')
H=load('preflight_protocol_Source_inverse','normal-lambda-initializer-source.py')
_before="""require(current['selected_methods'].get(str(uid))==dict(class_id=host['id'],name=method['name'],descriptor=method['descriptor'],
            code_sha256=sha,source_sha256=host['origin']['sha256']),'Selected original protocol caller/Code differs')"""
_after="""selected=current['selected_methods'].get(str(uid))
        require(selected is None or selected==dict(class_id=host['id'],name=method['name'],descriptor=method['descriptor'],
            code_sha256=sha,source_sha256=host['origin']['sha256']),'Any selected original protocol caller/Code must remain exact')"""
_qualify,SOURCE_INVERSE=H.project(F.qualify,[(_before,_after)],{})


def qualify(sources,current,delta,frontiers):
    result=_qualify(sources,current,delta,frontiers)
    facts=[dict(row,caller_Code_selected=str(row['caller_UID'])in current['selected_methods'])for row in result['original_sites']]
    return dict(result,verified=True,original_sites=facts,cached_preflight_only_callers=sorted({r['caller_UID']for r in facts if not r['caller_Code_selected']}),
        provided_methods_added=0,caller_selection_changed=False,Source_only=True,
        inputs=result['inputs']+[F.A.artifact(__file__),F.A.artifact(F.__file__),F.A.artifact(H.__file__)])
