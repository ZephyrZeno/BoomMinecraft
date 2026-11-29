"""Reuse one explicitly certified semantic result after two fresh file boundaries.

This algorithm does not re-execute the certified semantic prefix. A caller must
pin the certificate, result, call context, and this new validator's source/API.
Only a complete, previously captured successful prefix is eligible. The return
is (plain4dict, audit); UUID/counters belong to audit, never canonical records.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
import tomllib
from pathlib import Path

ALGORITHM = 'fresh-hash-validated-semantic-result-reuse-v1'
STAGE_API_SHA256 = 'f4f28bd0f6e2be7a377c8a648e8378d11fe8c28eff35a32373ee37c7f9d05a75'
RESULT_KEYS = {'records', 'config', 'state', 'seal'}
CONTEXT_KEYS = {'scope', 'parent', 'parent_proof', 'source_epoch', 'parameters', 'semantic_algorithm_inputs'}


def require(value, message):
    if not value:
        raise ValueError(message)


def plain(value):
    # Roundtrip rejects live functions/objects and non-JSON key/value shapes.
    encoded = json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True)
    result = json.loads(encoded)
    require(type(result) is type(value) and result == value, 'Only plain JSON input/result values admitted')
    return result


def ref_key(ref):
    require(isinstance(ref, dict) and isinstance(ref.get('path'), str) and
            Path(ref['path']).is_absolute() and isinstance(ref.get('digest'), dict), 'Explicit absolute artifact required')
    return str(Path(ref['path']).resolve()).casefold()


def checked_json(ref):
    data = Path(ref['path']).read_bytes()
    actual = dict(size=len(data), sha256=hashlib.sha256(data).hexdigest())
    if 'sha1' in ref['digest']:
        actual['sha1'] = hashlib.sha1(data).hexdigest()
    require(all(actual.get(key) == value for key, value in ref['digest'].items()), 'Pinned JSON artifact differs')
    return json.loads(data)


def aliases_now(references):
    aliases = {}
    for ref in references:
        ref_key(ref)
        path = ref['path']
        aliases[path] = str(Path(path).resolve()).casefold()
    return aliases


def reuse_result(*, certificate_ref, expected_result_ref, expected_context, helper_source_ref, stage_API_ref):
    expected_context = plain(expected_context)
    require(isinstance(expected_context, dict) and set(expected_context) == CONTEXT_KEYS and
            isinstance(expected_context['source_epoch'], str) and bool(expected_context['source_epoch'].strip()),
            'Exact parent/epoch/parameter/algorithm context required')
    require(ref_key(helper_source_ref) == str(Path(__file__).resolve()).casefold(), 'Exact reuse helper source pin required')
    # A bounded bootstrap JSON read discovers the closure. It is not accepted
    # as a prior file fact; certificate and all discovered files are then actual
    # inputs at both fresh InputStage boundaries. Sources are executed only
    # after their own supplied hash is checked.
    certificate = checked_json(certificate_ref)
    require(certificate['schema'] == 1 and certificate['algorithm'] == ALGORITHM and
            certificate['context'] == expected_context and certificate['result'] == expected_result_ref,
            'Certificate/result/context/epoch identity mismatch')
    capture = certificate['capture']
    require(capture['outcome'] == 'success' and capture['closed'] is True and
            capture['complete_raw_declarations'] is True and capture['complete_observed_file_closure'] is True and
            capture['full_original_aliases_exported_at_close'] is True and
            capture['complete_original_artifact_call_paths'] is True and
            capture['all_non_file_semantic_inputs_bound'] is True and
            capture['result_shape'] == sorted(RESULT_KEYS) and
            capture['semantic_result_reused_without_prefix_reexecution'] is True,
            'Certificate lacks complete successful semantic capture facts')
    raw = certificate['raw_references']
    closure = certificate['closure_files']
    require(isinstance(raw, list) and isinstance(closure, list) and bool(closure), 'Complete explicit input closure required')
    closure_keys = [ref_key(ref) for ref in closure]
    require(len(closure_keys) == len(set(closure_keys)) and capture['unique_files'] == len(closure_keys) and
            capture['raw_declarations'] == len(raw) and set(map(ref_key, raw)) <= set(closure_keys),
            'Captured declaration/closure coverage or count mismatch')
    semantic = expected_context['semantic_algorithm_inputs']
    require(isinstance(semantic, list) and semantic and set(map(ref_key, semantic)) <= set(closure_keys),
            'Every semantic source/algorithm pin must belong to captured closure')
    semantic_call_refs = [expected_context['parent'], expected_context['parent_proof']]
    require(set(map(ref_key, semantic_call_refs)) <= set(closure_keys), 'Actual parent and full proof must be captured inputs')
    original_calls = certificate['original_artifact_call_paths']
    require(isinstance(original_calls, list) and capture['artifact_calls'] == len(original_calls),
            'Every original artifact-call spelling must be explicitly captured')
    closure_by_key = {ref_key(ref): ref for ref in closure}
    call_refs = []
    for path in original_calls:
        require(isinstance(path, str) and Path(path).is_absolute(), 'Original artifact path must be absolute')
        key = str(Path(path).resolve()).casefold()
        require(key in closure_by_key, 'Original artifact call escapes captured input closure')
        call_refs.append(dict(path=path, digest=copy.deepcopy(closure_by_key[key]['digest'])))
    observed = raw + closure + call_refs
    require(certificate['aliases'] == aliases_now(observed), 'Captured alias/canonical resolution changed')
    algorithm_inputs = [helper_source_ref, stage_API_ref, certificate_ref, expected_result_ref,
                        capture['validation'], capture['closed_observation']]
    require(stage_API_ref['digest']['sha256'] == STAGE_API_SHA256,
            'This reuse algorithm only invokes the explicitly published stage-inputs API version')
    references = algorithm_inputs + semantic_call_refs + semantic + observed
    # Verify the loader inputs explicitly before importing any new algorithm.
    for ref in (helper_source_ref, stage_API_ref):
        data = Path(ref['path']).read_bytes()
        require(len(data) == ref['digest']['size'] and hashlib.sha256(data).hexdigest() == ref['digest']['sha256'],
                'New reuse algorithm source/API pin changed')
        if 'sha1' in ref['digest']:
            require(hashlib.sha1(data).hexdigest() == ref['digest']['sha1'], 'New reuse algorithm SHA1 changed')
    spec = importlib.util.spec_from_file_location('explicit_stage_inputs_for_result_reuse', stage_API_ref['path'])
    stage_API = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(stage_API)
    stage = stage_API.InputStage(references, source_epoch=expected_context['source_epoch'])
    with stage:
        require(checked_json(certificate_ref) == certificate, 'Certificate changed after discovery')
        require(certificate['aliases'] == aliases_now(observed), 'Alias changed at first fresh boundary')
        result = plain(checked_json(expected_result_ref))
        require(isinstance(result, dict) and set(result) == RESULT_KEYS and isinstance(result['records'], list) and
                all(isinstance(result[key], dict) for key in ('config', 'state', 'seal')), 'Plain parent result shape differs')
        closure_by_key = {ref_key(ref): ref for ref in closure}
        for record in result['records']:
            key = ref_key(record)
            require(key in closure_by_key and all(record['digest'].get(d) == closure_by_key[key]['digest'].get(d)
                    for d in ('size', 'sha256')), 'Result record is outside the certified actual input closure')
        result = copy.deepcopy(result)
        require(certificate['aliases'] == aliases_now(observed), 'Alias changed before final fresh boundary')
    require(certificate['aliases'] == aliases_now(observed), 'Alias changed at final fresh boundary')
    audit = dict(algorithm=ALGORITHM, verified_fresh_hash_result_reuse=True,
                 original_semantic_prefix_executed=False, reused_unchanged_validated_semantic_result=True,
                 context=expected_context, certificate=certificate_ref, result=expected_result_ref,
                 algorithm_inputs=algorithm_inputs, input_stage=stage.observation(),
                 bootstrap_JSON_and_algorithm_source_reads_are_additional_to_stage_hashes=True,
                 observation_is_a_separate_output_not_canonical_input=True)
    return result, audit


def installed_root():
    """Locate this installed repository; the CLI has no root override."""
    for path in Path(__file__).resolve().parents:
        cargo=path/'Cargo.toml'
        if cargo.is_file() and (path/'scripts/stage-inputs.py').is_file() and (path/'native/runtime/classes.asm').is_file():
            with cargo.open('rb') as stream:
                if tomllib.load(stream).get('package',{}).get('name')=='boom-minecraft':
                    return path
    raise ValueError('Installed Boom project root not found')


def output_target(value):
    target=Path(value).resolve();root=installed_root()
    require(any(target.is_relative_to(root/name) for name in ('.boom','target','dist')),
            'Output must stay in this installed project .boom, target or dist')
    require(not target.exists(), 'Output must be create-new')
    return target


def artifact(path):
    path=Path(path).resolve()
    with path.open('rb') as stream:
        digest=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=digest))


def main(args):
    # Reject output locations before reading the request, certificate or data.
    output=output_target(args.output)
    request_ref=artifact(args.request)
    require(request_ref['digest']['sha256']==args.request_sha256,'Explicit request SHA256 differs')
    request=checked_json(request_ref)
    require(isinstance(request,dict) and set(request)=={
        'certificate_ref','expected_result_ref','expected_context','helper_source_ref','stage_API_ref'},
        'Request must supply every explicit reuse API argument')
    result,audit=reuse_result(**request)
    # The request is a separate CLI control input. Its actual digest is freshly
    # checked again, in addition to the pure API's two full-input boundaries.
    require(artifact(args.request)==request_ref and checked_json(request_ref)==request,
            'CLI request changed while validated result reuse ran')
    audit=dict(audit,CLI_request=request_ref,CLI_request_before_after_fresh_SHA256_verified=True)
    audit['algorithm_inputs']=audit['algorithm_inputs']+[request_ref]
    output.mkdir(parents=True,exist_ok=False)
    for name,value in (('parent-result.json',result),('reuse-audit.json',audit)):
        with (output/name).open('x',encoding='utf-8',newline='\n') as stream:
            json.dump(value,stream,indent=2);stream.write('\n')
    print(json.dumps(dict(result=artifact(output/'parent-result.json'),audit=artifact(output/'reuse-audit.json'),
        original_semantic_prefix_executed=False,reused_unchanged_validated_semantic_result=True)),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--request',type=Path,required=True)
    parser.add_argument('--request-sha256',required=True)
    parser.add_argument('--output',type=Path,required=True)
    main(parser.parse_args())
