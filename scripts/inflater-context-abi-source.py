"""Adapt source-bound Inflater registration and service Context32 guards.

Keep the original kernels intact. Decode algorithms, field maps, decoder state,
native leases, errors, dictionary boundaries and publication remain exact.
"""
from pathlib import Path
import importlib.util,re
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('inflater_context_source_IO',ROOT/'scripts/original-source-delta.py')
A=importlib.util.module_from_spec(spec);spec.loader.exec_module(A)
SPECS={'ids':('inflater_ids.asm.inc','boom_inflater_ids_register',3),
       'service':('inflater_rw_service.asm.inc','boom_provider_inflater_service',1)}


def project(previous,family):
    A.require(family in SPECS,'Qualified Inflater Context family required');filename,service,count=SPECS[family];kernel=ROOT/'native/providers'/filename;before=kernel.read_text(encoding='utf8')
    A.require(previous.count(before)==1,'One complete original Inflater kernel required')
    proc=re.findall(r'^'+service+r' PROC[^\n]*\n.*?^'+service+r' ENDP$',before,re.M|re.S);old,new=' cmp QWORD PTR [rbx+24],0\n',' cmp QWORD PTR [rbx+16],0\n'
    A.require(len(proc)==1 and before.count(old)==proc[0].count(old)==count,'Exact Context predicate inventory inside qualified Inflater service')
    after=before.replace(old,new);current=previous.replace(before,after,1)
    proof=dict(verified=True,profile='Inflater-current-Context32-opaque-v1',family=family,kernel=A.artifact(kernel),service=service,
        legacy_kernel=before,projected_kernel=after,guards=count,Context_pending_offset=16,Context_opaque_offset=24,
        opaque_metadata_preserved=True,registration_decoder_ownership_and_error_paths_unchanged=True,
        Native_executed=False,full_game_ready=False)
    A.require(restore(current,proof)==previous,'Whole legacy Inflater source inverse required');return current,proof


def restore(current,proof):
    A.require(proof.get('verified')and proof.get('profile')=='Inflater-current-Context32-opaque-v1'and proof.get('family')in SPECS,'Exact Inflater Context profile required')
    filename,service,count=SPECS[proof['family']];kernel=ROOT/'native/providers'/filename
    A.require(proof['service']==service and A.artifact(kernel)==proof['kernel'],'Unchanged original Inflater kernel and service required')
    before=kernel.read_text(encoding='utf8');old,new=' cmp QWORD PTR [rbx+24],0\n',' cmp QWORD PTR [rbx+16],0\n'
    A.require(proof['guards']==count and before==proof['legacy_kernel']and before.count(old)==count,'Exact original Inflater guard inventory')
    after=before.replace(old,new)
    A.require(after==proof['projected_kernel']and current.count(after)==1 and(proof['Context_pending_offset'],proof['Context_opaque_offset'])==(16,24),'Complete projected Inflater kernel and current Context32 layout required')
    return current.replace(after,before,1)
