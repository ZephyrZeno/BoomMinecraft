"""Project the legacy RAF service onto the current Context32 contract.

The fourth QWORD is caller-owned opaque execution metadata, not an exception
predicate. The legacy snapshots stay intact for historical reproduction.
Only seven service guards change; the FIS/FD prefix, ownership, IO calls,
registered roots, wrappers and drain implementation remain exact.
"""
from pathlib import Path
import importlib.util,re

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('raf_context_source_IO',ROOT/'scripts/original-source-delta.py')
A=importlib.util.module_from_spec(spec);spec.loader.exec_module(A)
KERNEL=ROOT/'native/providers/raf_io_shared.asm.inc'
SERVICE='boom_provider_random_access_file_service'
GUARDS=7


def project(previous):
    before=KERNEL.read_text(encoding='utf8')
    A.require(previous.count(before)==1,'One complete original RAF shared kernel required')
    proc=re.findall(r'^'+SERVICE+r' PROC[^\n]*\n.*?^'+SERVICE+r' ENDP$',before,re.M|re.S)
    old,new=' cmp QWORD PTR [rbx+24],0\n',' cmp QWORD PTR [rbx+16],0\n'
    A.require(len(proc)==1 and before.count(old)==proc[0].count(old)==GUARDS,
              'Exactly seven Context predicates inside the RAF service')
    after=before.replace(old,new);current=previous.replace(before,after,1)
    proof=dict(verified=True,profile='RAF-current-Context32-opaque-v1',kernel=A.artifact(KERNEL),
        service=SERVICE,legacy_kernel=before,projected_kernel=after,guards=GUARDS,
        Context_pending_offset=16,Context_opaque_offset=24,opaque_metadata_preserved=True,
        FIS_and_FileDescriptor_prefix_unchanged=True,IO_and_ownership_calls_unchanged=True,
        roots_native_frames_and_drain_unchanged=True,Native_executed=False,full_game_ready=False)
    A.require(restore(current,proof)==previous,'Whole legacy RAF source inverse required')
    return current,proof


def restore(current,proof):
    A.require(proof.get('verified')and proof.get('profile')=='RAF-current-Context32-opaque-v1'and
              proof.get('service')==SERVICE,'Exact RAF Context profile required')
    A.require(A.artifact(KERNEL)==proof['kernel'],'Unchanged original RAF kernel required')
    before=KERNEL.read_text(encoding='utf8');old,new=' cmp QWORD PTR [rbx+24],0\n',' cmp QWORD PTR [rbx+16],0\n'
    A.require(proof['guards']==GUARDS and before==proof['legacy_kernel']and before.count(old)==GUARDS,
              'Exact original RAF guard inventory')
    after=before.replace(old,new)
    A.require(after==proof['projected_kernel']and current.count(after)==1 and
              (proof['Context_pending_offset'],proof['Context_opaque_offset'])==(16,24),
              'Complete projected kernel and current Context32 layout required')
    return current.replace(after,before,1)
