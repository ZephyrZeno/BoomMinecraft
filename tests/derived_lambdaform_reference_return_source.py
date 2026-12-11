"""Replay the actual original reference-return declaration and mixed ledger."""
from pathlib import Path
import copy
import importlib.util
import json

ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('reference_return_Source',ROOT/'scripts/derived-lambdaform-reference-typed-source.py')
F=importlib.util.module_from_spec(s);s.loader.exec_module(F)


def run(args):
    prep_ref=F.A.artifact(args.preparation);prep=F.N.read(prep_ref)
    ns=F.N.read(prep['namespace']);old=F.N.read(ns['old_namespace']);proof=F.N.read(prep['definition_source'])
    raw=F.C.I.Source(F.N.checked(proof['class_file']).read_bytes());shape=F.entry_shape(raw)
    assert shape==proof['entry_shape'] and shape['entry_result_descriptor']==F.OBJECT
    assert all(t==F.OBJECT for t in shape['parameter_descriptors'])
    assert shape['program'][-1]['opcode']==176
    cases=['complete original Object-return declaration and dataflow']
    assert len(shape['ordered_call_expressions'])==len(shape['invoke_PCs'])
    cases.append('all original call occurrences and evaluation order retained')
    class CodeView:
        def __init__(self,body=None,patch=None):self.body,self.patch=body,patch or {}
        def __getattr__(self,key):return getattr(raw,key)
        def code(self,method):
            code=copy.deepcopy(raw.code(method))
            if method is raw.methods[0]:
                if self.body is not None:code['bytes']=self.body
                code.update(self.patch)
            return code
    code=raw.code(raw.methods[0])['bytes']
    for label,view in [
        ('Object result changed to void',CodeView(code[:-1]+bytes([177]))),
        ('Object result changed to int',CodeView(code[:-1]+bytes([172]))),
        ('unqualified branch',CodeView(bytes([167,0,3]))),
        ('missing result',CodeView(bytes([176]))),
        ('insufficient locals',CodeView(patch=dict(max_locals=0))),
        ('insufficient stack',CodeView(patch=dict(max_stack=0))),
        ('unqualified handler',CodeView(patch=dict(handlers=[dict(start=0,end=1,target=1,catch_type=None)]))),
    ]:
        try:F.entry_shape(view)
        except ValueError:cases.append(label+' rejected')
        else:raise AssertionError('Accepted '+label)
    prefix=F.N.read(ns['base_prefix'])
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        assert F.qualify(sources,prep['actual_parent'],prep['capture'])==proof
        assert F.reserve(sources,prep['actual_parent'],ns['old_namespace'],prep['capture'],prep['definition_source'],prep['metadata_view'],capacity=len(ns['slots']))==ns
    cases.append('whole source qualification and reservation replayed')
    assert ns['all_named_additions']==old['all_named_additions'] and ns['all_normal_additions']==old['all_normal_additions']
    assert ns['all_slots']==old['all_slots']+ns['slots'] and ns['templates'][:-1]==old['templates']
    cases.append('all prior named and hidden identities preserved')
    assert prep['compiler_gate']['verified'] and prep['analyze_exit_code']==0 and prep['analyze_CreateNoWindow']
    cases.append('current self-authored analyzer and compiler freshness gate passed')
    inputs=[F.A.artifact(__file__),F.A.artifact(F.__file__),prep_ref,prep['namespace'],prep['definition_source'],prep['capture'],prep['metadata_view'],ns['old_namespace'],*proof['inputs']]
    for reference in inputs:F.A.checked(reference)
    out=Path(args.output);out.mkdir()
    file=out/'verification.json';file.write_text(json.dumps(dict(verified=True,case_count=len(cases),cases=cases,inputs=inputs,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,cases=len(cases),receipt=F.A.artifact(file))),flush=True)
