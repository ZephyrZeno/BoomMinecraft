"""Replay locked real hidden-Class support models; no assembly or guest run.

The explicit case manifest supplies namespace/compiler-model/expected-ASM refs.
The final DMH Void witness also verifies narrow rejection boundaries. No local
historical version, captured Classfile, or ignored helper is a code dependency.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import traceback
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]


def artifact(path):
    path = Path(path).resolve(strict=True)
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=digest))


def checked(ref):
    if artifact(ref['path']) != ref:
        raise ValueError('Locked input changed: ' + ref['path'])
    return Path(ref['path'])


def run_cases(api, cases, epoch, token):
    results, inputs, void_witness = [], [], None
    for case in cases:
        namespace_path = checked(case['namespace'])
        model_path = checked(case['compiler_model'])
        namespace = json.loads(namespace_path.read_bytes())
        model = json.loads(model_path.read_bytes())
        function = (api.definition_assembly_dmh if case['profile'] == 'lambdaform-dmh-static'
                    else api.definition_assembly if case['profile'] == 'lambdaform-mh' else None)
        if function is None:
            raise ValueError('Unknown explicit compilation profile')
        output = function(namespace, model, epoch, token, case['root_symbol'])
        inputs.extend([case['namespace'], case['compiler_model']])
        if 'expected' in case:
            expected_path = checked(case['expected'])
            if output.encode() != expected_path.read_bytes():
                raise ValueError('Complete previous support ASM differs: ' + case['name'])
            inputs.append(case['expected'])
        reordered = copy.deepcopy(model)
        reordered['slots'].reverse()
        for slot in reordered['slots']:
            slot['methods'].reverse()
        if function(namespace, reordered, epoch, token, case['root_symbol']) != output:
            raise ValueError('Compiler record order changed support output')
        results.append(dict(case=case['name'], verified=True, complete_expected_ASM_equal='expected' in case,
                            compiler_record_reordering_equal=True,
                            generated_sha256=hashlib.sha256(output.encode()).hexdigest()))
        if case['profile'] == 'lambdaform-dmh-static' and any(
                site['invocation_descriptor'].endswith(')V')
                for slot in model['slots'] for site in slot['call_sites']):
            void_witness = namespace, model, case['root_symbol']
    if void_witness is None:
        raise ValueError('An actual compiled DMH Void witness is required')
    namespace, model, roots = void_witness
    first_site = model['slots'][0]['call_sites'][0]
    if first_site['return_type_id'] != 109944 or 109940 not in first_site['user_parameter_type_ids']:
        raise ValueError('Void witness must preserve its exact I parameter and V result')

    def rejected(name, mutate, legacy=False):
        copied_namespace, copied_model = copy.deepcopy(namespace), copy.deepcopy(model)
        mutate(copied_namespace, copied_model)
        try:
            (api.definition_assembly if legacy else api.definition_assembly_dmh)(
                copied_namespace, copied_model, epoch, token, roots)
        except (ValueError, KeyError) as error:
            results.append(dict(case=name, verified=True, rejected=True, reason=str(error)))
            return
        raise ValueError('Out-of-domain support input was accepted: ' + name)

    rejected('legacy_MH_entrypoint_rejects_DMH_Void', lambda n, m: None, True)
    rejected('Void_descriptor_cannot_use_Object_return_ID',
             lambda n, m: m['slots'][0]['call_sites'][0].update(return_type_id=4591))
    rejected('Void_descriptor_cannot_use_I_return_ID',
             lambda n, m: m['slots'][0]['call_sites'][0].update(return_type_id=109940))
    rejected('mode2_cannot_replace_static_mode3',
             lambda n, m: m['slots'][0]['call_sites'][0].update(mode=2))
    rejected('invokevirtual_cannot_replace_invokestatic',
             lambda n, m: m['slots'][0]['call_sites'][0].update(source_opcode=182))

    def erase_i(n, m):
        site = m['slots'][0]['call_sites'][0]
        site['user_parameter_type_ids'] = [4591 if value == 109940 else value
                                          for value in site['user_parameter_type_ids']]
    rejected('exact_I_cannot_be_erased_to_Object', erase_i)

    def include_tail(n, m):
        site = m['slots'][0]['call_sites'][0]
        site['user_parameter_type_ids'].append(4939)
        site['user_argument_count'] += 1
    rejected('terminal_MemberName_is_not_a_user_argument', include_tail)
    rejected('float_parameter_is_outside_the_profile', lambda n, m:
             m['slots'][0]['call_sites'][0].update(invocation_descriptor=
                 m['slots'][0]['call_sites'][0]['invocation_descriptor'].replace(';I', ';F', 1)))
    rejected('integer_result_is_outside_the_profile', lambda n, m:
             m['slots'][0]['call_sites'][0].update(invocation_descriptor=
                 m['slots'][0]['call_sites'][0]['invocation_descriptor'][:-1] + 'I',
                 return_type_id=109940))
    rejected('wrong_static_provider_is_not_authorized', lambda n, m:
             m['slots'][0]['call_sites'][0].update(entry_point='boom_wrong_static_provider'))
    return results, inputs


def main(args):
    args.output.mkdir(parents=True, exist_ok=False)
    try:
        spec = importlib.util.spec_from_file_location('derived_hidden_support_tested', args.api)
        api = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(api)
        manifest = json.loads(args.cases.read_bytes())
        results, inputs = run_cases(api, manifest['cases'], args.epoch, args.token)
        inputs += [artifact(__file__), artifact(args.api), artifact(args.cases)]
        if any(artifact(ref['path']) != ref for ref in inputs):
            raise ValueError('Direct inputs changed during replay')
        result = dict(verified=True, cases=results, case_count=len(results), inputs=inputs,
                      inputs_before_after_equal=True, assembly_or_native_or_VM_run=False,
                      scope='Pure support source replay and rejection boundaries; no execution admission')
        (args.output / 'verification.json').write_text(json.dumps(result, indent=2) + '\n',
                                                      encoding='utf8', newline='\n')
        print(json.dumps(artifact(args.output / 'verification.json')), flush=True)
    except BaseException as error:
        (args.output / 'first-failure.json').write_text(json.dumps(dict(
            error=repr(error), traceback=traceback.format_exc()), indent=2) + '\n',
            encoding='utf8', newline='\n')
        raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--api', type=Path, default=ROOT / 'scripts/derived-hidden-support-source.py')
    parser.add_argument('--cases', type=Path, required=True)
    parser.add_argument('--epoch', type=lambda value: int(value, 0), required=True)
    parser.add_argument('--token', type=lambda value: int(value, 0), required=True)
    parser.add_argument('--output', type=Path, required=True)
    main(parser.parse_args())
