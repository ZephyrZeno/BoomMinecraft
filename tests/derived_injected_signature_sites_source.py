"""Check real compiler output and reject semantic corruption without running it."""
from pathlib import Path
import argparse
import copy
import importlib.util
import json

ROOT = Path(__file__).resolve().parents[1]


def run(args):
    spec = importlib.util.spec_from_file_location('injected_sites_under_test', ROOT / 'scripts/derived-injected-signature-sites-source.py')
    api = importlib.util.module_from_spec(spec); spec.loader.exec_module(api)
    ref, checked = api.A.artifact, api.A.checked
    inputs = [ref(p) for p in (args.namespace, args.carrier, args.assembly, args.bspc)]
    nsref, cr, ar, br = inputs
    namespace, carrier, bspc = [json.loads(checked(r).read_bytes()) for r in (nsref, cr, br)]
    asm = checked(ar).read_text(encoding='utf8'); sorts = checked(bspc['type_sort_table']).read_bytes()
    types = {'Ljava/lang/Object;': args.object_type, 'Ljava/lang/invoke/MethodHandle;': args.handle_type,
             '[Ljava/lang/Object;': args.array_type}
    validate = lambda c, a, t: api.validate(namespace, c, a, bspc, sorts, t, namespace_ref=nsref)
    result = validate(carrier, asm, types)
    mutations = [
        ('invokeBasic_mode', lambda c: c['slots'][0]['call_sites'][0].update(mode=2)),
        ('wrong_caller', lambda c: c['slots'][0]['call_sites'][0].update(caller_type_id=0)),
        ('wrong_CP', lambda c: c['slots'][0]['call_sites'][0].update(constant=65535)),
        ('wrong_PC', lambda c: c['slots'][0]['call_sites'][0]['occurrences'][0].update(PC=0)),
        ('wrong_descriptor', lambda c: c['slots'][0]['call_sites'][0].update(invocation_descriptor='()V')),
        ('erased_array', lambda c: c['slots'][0]['call_sites'][0]['user_parameter_type_ids'].__setitem__(0,args.object_type)),
        ('missing_receiver', lambda c: c['slots'][0]['call_sites'][0].update(raw_parameter_type_ids=[args.array_type])),
        ('wrong_return', lambda c: c['slots'][0]['call_sites'][0].update(return_type_id=args.array_type)),
        ('wrong_entry', lambda c: c['slots'][0]['call_sites'][0].update(entry_point='boom_mhn_invoke_basic_external')),
        ('wrong_Code', lambda c: c['slots'][0]['methods'][0].update(code_sha256='0'*64)),
        ('aliased_Class', lambda c: c['slots'][1]['definition'].update(runtime_type_id=c['slots'][0]['definition']['runtime_type_id'])),
        ('missing_site', lambda c: c['slots'][0]['call_sites'].pop()),
        ('wrong_array_component', lambda c: c['slots'][0]['retained_arrays'][0].update(component_type_id=args.handle_type)),
        ('missing_Class', lambda c: c['slots'].pop()),
    ]
    rejected = []
    def refusal(name, candidate, source, ids):
        try: validate(candidate, source, ids)
        except ValueError as error: rejected.append(dict(case=name,reason=str(error)))
        else: raise AssertionError('Semantic corruption accepted: '+name)
    for name, mutate in mutations:
        candidate=copy.deepcopy(carrier); mutate(candidate); refusal(name,candidate,asm,types)
    first=carrier['slots'][0]['call_sites'][0];cid=first['caller_type_id'];cp=first['constant']
    old=f'boom_derived_sigpoly_site_{cid}_{cp} DWORD 04953484Dh,1,64,1'
    assert asm.count(old)==1
    refusal('assembly_mode',carrier,asm.replace(old,old[:-1]+'2'),types)
    refusal('array_type_alias',carrier,asm,dict(types,**{'[Ljava/lang/Object;':args.object_type}))
    assert validate(carrier,asm,types)==result
    for item in inputs: checked(item)
    out=args.output.resolve(); assert out.is_relative_to(ROOT/'.boom') and not out.exists();out.mkdir()
    receipt=dict(verified=True,positive=result,rejected=rejected,semantic_refusals=len(rejected),
                 inputs=inputs+[ref(__file__),ref(api.__file__),bspc['type_sort_table']],inputs_before_after_equal=True,
                 Native_executed=False,full_game_ready=False)
    (out/'verification.json').write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,sites=result['sites'],refusals=len(rejected),receipt=ref(out/'verification.json'))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('namespace','carrier','assembly','bspc','output'):parser.add_argument('--'+name,type=Path,required=True)
    for name in('object-type','handle-type','array-type'):parser.add_argument('--'+name,type=int,required=True)
    run(parser.parse_args())
