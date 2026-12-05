"""Reject receiver, kind, mode3 and complete-packet confusion in actual kind2 keys."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('static_key_Source_contract',ROOT/'scripts/method-handle-link-static-key-source.py');K=importlib.util.module_from_spec(spec);spec.loader.exec_module(K)
def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))
def run(args):
    carrierref=artifact(args.carrier);carrier=json.loads(args.carrier.read_bytes());inputs=[carrierref,artifact(__file__),artifact(K.__file__),artifact(K.S.__file__),artifact(K.H.__file__)];models=[slot['call_sites'][0]['key_model']for slot in carrier['slots']];assert len(models)==8
    for model in models:
        raw=K.validate_model(model);assert model['signature_kind']==2 and not model['first_user_is_existing_receiver']and not model['implicit_MethodHandle_receiver']and model['original_native_declaration']['UID']==46748 and model['original_native_declaration']['Code']is None
        assert raw.hex()==model['canonical_BSGN_hex']
    sample=models[0];refusals=[]
    for name,field,value in[
        ('virtual kind','signature_kind',1),('special kind','signature_kind',3),('special name','name','linkToSpecial'),
        ('implicit MethodHandle','implicit_MethodHandle_receiver',True),('existing receiver','first_user_is_existing_receiver',True),
        ('missing control','original_trailing_MemberName_is_control',False),('mode3 schema','schema','source_bound_link_static_mode3_v1'),
        ('mode3 domain','domain','static_member_control_frontend'),('mode3 handler','handler','boom_mhn_link_static_external'),
        ('user count','user_argument_count',sample['user_argument_count']+1),('raw count','raw_argument_count',sample['raw_argument_count']+1),
        ('stale capacity','type_capacity',sample['type_capacity']-1),('foreign epoch','source_epoch',sample['source_epoch']^1),
        ('foreign namespace','namespace_token',sample['namespace_token']^1),('forged digest','canonical_BSGN_SHA256','0'*64),
        ('missing full packet','canonical_BSGN_hex',sample['canonical_BSGN_hex'][:-2])]:
        bad=copy.deepcopy(sample);bad[field]=value
        try:K.validate_model(bad)
        except(ValueError,AssertionError):refusals.append(name)
        else:raise AssertionError('Accepted wrong static key: '+name)
    if 'J'in sample['canonical_type_ids']and sample['canonical_type_ids']['J']in sample['full_parameter_type_IDs']:
        import struct
        bad=copy.deepcopy(sample);raw=bytearray.fromhex(bad['canonical_BSGN_hex']);struct.pack_into('<I',raw,24,len(bad['full_parameter_type_IDs']));bad['canonical_BSGN_hex']=raw.hex();bad['canonical_BSGN_SHA256']=hashlib.sha256(raw).hexdigest()
        try:K.validate_model(bad)
        except(ValueError,AssertionError):refusals.append('category2 Java slot count replaced by raw argument count')
        else:raise AssertionError('Accepted incomplete category2 slot count')
    if sample['canonical_type_ids'].get('F')in sample['full_parameter_type_IDs']:
        import struct
        bad=copy.deepcopy(sample);raw=bytearray.fromhex(bad['canonical_BSGN_hex']);struct.pack_into('<I',raw,24,len(bad['full_parameter_type_IDs'])+1);bad['canonical_BSGN_hex']=raw.hex();bad['canonical_BSGN_SHA256']=hashlib.sha256(raw).hexdigest()
        try:K.validate_model(bad)
        except(ValueError,AssertionError):refusals.append('float incorrectly counted as category2 Java slots')
        else:raise AssertionError('Accepted incorrect float Java slot count')
    for ref in inputs:assert artifact(ref['path'])==ref
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);path=out/'verification.json';path.write_text(json.dumps(dict(verified=True,carrier=carrierref,keys=8,refusals=refusals,inputs=inputs,inputs_before_after_equal=True,Native_or_JVM_or_Game_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,keys=8,refusals=len(refusals),verification=artifact(path))),flush=True)
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--carrier',type=Path,required=True);parser.add_argument('--output',type=Path,required=True);run(parser.parse_args())
