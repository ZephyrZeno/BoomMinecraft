"""Replay original-JAR Manifest data and reject invalid Source bindings.

No assembler, runtime DLL, Java constructor, JVM or game is executed.
"""
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import sys
import zipfile

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]


def need(value,message):
    if not value:raise AssertionError(message)


def run(args):
    spec=importlib.util.spec_from_file_location('manifest_Source_under_test',ROOT/'scripts/class-archive-manifest-source.py')
    M=importlib.util.module_from_spec(spec);spec.loader.exec_module(M)
    out=args.output.resolve()
    need(out.is_relative_to(ROOT/'.boom')and not out.exists(),'Fresh ignored Source test output')
    out.mkdir(parents=True)
    refs=[M.artifact(__file__),M.artifact(M.__file__),M.artifact(args.source_verification),
        M.artifact(args.default_core_source),M.artifact(args.legacy_core_source)]
    proof,model=M.validate(args.source_verification)
    core,core_model=M.validate(args.default_core_source)
    legacy=M.read(M.artifact(args.legacy_core_source))
    raw=M.checked(proof['manifest']).read_bytes()
    with zipfile.ZipFile(model['source_archive']['path'])as archive:
        need(raw==archive.read('META-INF/MANIFEST.MF'),'Whole original JAR Manifest bytes')
    need(model['archive_origin']['locked_entry']['role']in ('library','server-game')
        and not model['runtime_admitted']and not model['actual_Class_or_package_definition_executed'],
        'Actual locked archive role and Source-only scope')
    need(model['Source_epoch']==core_model['Source_epoch']and model['constructors']==core_model['constructors']
        and model['observable_getters']==core_model['observable_getters'],'One unchanged original Java parser cohort')
    need(proof['symbols']['service']==core['symbols']['service']
        and proof['symbols']['pool']!=core['symbols']['pool']and proof['symbols']['bytes']!=core['symbols']['bytes'],
        'Distinct origin data symbols share the exact generic factory')
    need(M.checked(proof['outputs']['service_assembly']).read_bytes()==M.checked(legacy['outputs']['service_assembly']).read_bytes(),
        'Generic service is byte-identical to the frozen original Core service')
    for name in ('model','data_assembly','service_assembly'):
        need(M.checked(core['outputs'][name]).read_bytes()==M.checked(legacy['outputs'][name]).read_bytes(),
            'Default Core whole output unchanged: '+name)
    need(M.checked(core['manifest']).read_bytes()==M.checked(legacy['manifest']).read_bytes(),
        'Default Core original Manifest unchanged')
    data=M.checked(proof['outputs']['data_assembly']).read_text()
    emitted=bytes(int(value)for line in data.splitlines()if line.startswith(' BYTE ')for value in line.strip()[5:].split(','))
    need(emitted==raw,'Independent emitted BYTE stream equals the original Manifest')
    cases=[dict(name='original_JAR_complete_Source_and_TU_replay',passed=True),
        dict(name='original_constructor_cohort_and_generic_service_unchanged',passed=True),
        dict(name='default_Core_all_outputs_unchanged',passed=True),
        dict(name='distinct_origin_pool_and_original_BYTE_stream',passed=True)]
    def reject(name,action):
        try:action()
        except ValueError as error:cases.append(dict(name=name,rejected=True,reason=str(error)))
        else:raise AssertionError('Invalid Manifest Source accepted: '+name)
    lock=M.read(proof['inputs']['server_lock'])
    original=model['source_archive']['path']
    selected=model['archive_origin']['locked_entry']['id']
    bad=copy.deepcopy(lock)
    next(row for row in bad['files']if row['id']==selected)['role']='asset'
    reject('wrong_original_lock_role',lambda:M.locked_archive(bad,original))
    bad=copy.deepcopy(lock);bad['classpath'].remove(selected)
    reject('not_in_original_classpath',lambda:M.locked_archive(bad,original))
    bad=copy.deepcopy(lock)
    next(row for row in bad['files']if row['id']==selected)['digest']['sha256']='0'*64
    reject('wrong_locked_original_JAR_digest',lambda:M.locked_archive(bad,original))
    other=out/'unlisted-byte-identical.jar';other.write_bytes(Path(original).read_bytes())
    reject('byte_identical_unlisted_path',lambda:M.locked_archive(lock,other))
    params=proof['parameters'];inputs=proof['inputs']
    def project(**extra):
        values=dict(definition_source=inputs['definition_Source']['path'],pd_model=inputs['PD_Source_model']['path'],
            domain_index=params['domain_index'],jdk_root=params['jdk_root'],code_receipt=inputs['actual_Code_receipt']['path'],
            symbol_prefix=params['symbol_prefix'],original_jar=params['original_jar'])
        values.update(extra)
        return M.project(**values)
    reject('wrong_origin_PD_domain',lambda:project(domain_index=params['domain_index']^1))
    reject('invalid_symbol_prefix',lambda:project(symbol_prefix='invalid prefix'))
    bad_model=copy.deepcopy(model);bad_model['constructors']['stream']['entry']='boom_fake_manifest_constructor'
    bad=copy.deepcopy(proof)
    bad['outputs']['model']=M.save(out/'changed-constructor-model.json',bad_model)
    bad['outputs']['data_assembly']=M.save(out/'changed-constructor-data.asm',M.data_assembly(bad_model,raw))
    changed=M.save(out/'changed-constructor-proof.json',bad)
    reject('changed_constructor_with_recomputed_model_and_data_digests',lambda:M.validate(changed['path']))
    bad=copy.deepcopy(proof);modified=bytearray(raw);modified[-1]^=1
    bad['manifest']=M.save(out/'changed-manifest.bin',bytes(modified))
    changed=M.save(out/'changed-manifest-proof.json',bad)
    reject('changed_original_Manifest_with_recomputed_digest',lambda:M.validate(changed['path']))
    facts=M.archive_properties(['META-INF/A.SF','META-INF/A.RSA','META-INF/SIG-X.ABC',
        'META-INF/sub/IGNORED.SF','META-INF/versions/9/X.class','META-INF/versions/08/Y.class'],
        dict(main_attributes={'multi-release':'TrUe'}))
    need(facts['signature_related_entries']==['META-INF/A.RSA','META-INF/A.SF','META-INF/SIG-X.ABC']
        and facts['multi_release']and facts['versioned_Class_entries']==['META-INF/versions/9/X.class']
        and not facts['signature_validation_executed']and not facts['multi_release_Class_selection_admitted'],
        'Signature/MR facts do not grant signature validation or Class selection')
    cases.append(dict(name='signature_and_MR_Source_flags',passed=True))
    for value in refs:M.checked(value)
    return M.save(out/'verification.json',dict(schema='class_archive_manifest_Source_tests_v1',verified=True,
        inputs=refs,inputs_before_after_equal=True,cases=cases,positive_cases=sum(c.get('passed',False)for c in cases),
        rejected_cases=sum(c.get('rejected',False)for c in cases),
        original_manifest=proof['manifest'],symbols=model['symbols'],domain_index=model['domain_index'],
        generic_factory_service_byte_equal=True,Core_default_outputs_byte_equal=True,
        ML_LINK_Native_JVM_GPU_Git_executed=False,full_game_ready=False))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source-verification',type=Path,required=True)
    p.add_argument('--default-core-source',type=Path,required=True)
    p.add_argument('--legacy-core-source',type=Path,default=ROOT/'.boom/class-archive-manifest-v716-a/source-a/verification.json')
    p.add_argument('--output',type=Path,required=True)
    print(json.dumps(run(p.parse_args())),flush=True)
