"""Join one owned policy6 bootstrap definition to its actual NULL PD input.

This never changes the generic nonnull-only Access binder or PD reader. The
private publisher must check its real definition token before binding a domain.
"""
import hashlib
import re


def require(value, message):
    if not value:
        raise ValueError(message)


def procedure(source, name):
    matches = list(re.finditer(r'(?m)^'+re.escape(name)+r' PROC[^\n]*\n', source))
    require(len(matches) == 1, 'One admitted native helper required: '+name)
    start = matches[0].start()
    end = source.index(name+' ENDP', matches[0].end())+len(name+' ENDP')
    return source[start:end]


def project(previous, protection_domain_source, access_source, fragment):
    require(previous.endswith('END\n') and ' cmp DWORD PTR [r12+16],6\n' in previous,
            'Complete independent policy6 definition service required')
    require('PUBLIC ' not in fragment and not re.search(r'(?m)^END\s*$', fragment)
            and 'cdb_bind_generated_bootstrap_null PROC PRIVATE FRAME\n' in fragment,
            'One private generated-domain native fragment required')
    helpers = [procedure(protection_domain_source, 'cpd_pool_valid').replace('cpd_', 'cdbpd_')]
    require('cmp DWORD PTR [rcx+4],3' in helpers[0], 'Admitted ABI3 alias-aware Access validator required')
    for name in ['nac_acquire_exclusive', 'nac_release_exclusive']:
        helpers.append(procedure(access_source, name).replace('nac_', 'cdbpd_'))
    before = (' mov rcx,rbx\n lea rdx,[rsp+144]\n mov r8,QWORD PTR [rsi+64]\n'
              ' xor r9d,r9d\n call boom_class_protection_domain_service\n')
    hook = (' cmp DWORD PTR [r12+16],6\n jne cdb_t_PD_ready\n'
            ' mov rcx,rsi\n mov rdx,r12\n lea r8,[rsp+32]\n mov r9,rdi\n'
            ' call cdb_bind_generated_bootstrap_null\n test eax,eax\n jz cdb_t_PD_ready\n'
            ' cmp eax,20\n je cdb_t_gap\n jmp cdb_t_bad\ncdb_t_PD_ready:\n')
    imports = 'EXTERN AcquireSRWLockExclusive:PROC\nEXTERN ReleaseSRWLockExclusive:PROC\n'
    require(previous.count(before) == 1 and previous.count('OPTION CASEMAP:NONE\n') == 1,
            'Exact existing post-reservation, pre-PD-reader seam required')
    require('EXTERN AcquireSRWLockExclusive:PROC' not in previous, 'Prior direct Core locking differs')
    addition = '\n\n'.join(helpers)+'\n\n'+fragment+'\n'
    result = previous.replace('OPTION CASEMAP:NONE\n', 'OPTION CASEMAP:NONE\n'+imports, 1)
    result = result.replace(before, hook+before, 1).removesuffix('END\n')+addition+'END\n'
    proof = dict(verified=True, previous_SHA256=hashlib.sha256(previous.encode()).hexdigest(),
                 projected_SHA256=hashlib.sha256(result.encode()).hexdigest(),
                 before=before, hook=hook, imports=imports, addition=addition,
                 existing_policy4_and_other_definitions_unchanged=True,
                 generic_Access_binder_and_Class_PD_reader_unchanged=True,
                 publisher_is_private=True, Source_state_seeded=False)
    require(restore(result, proof) == previous, 'Whole definition Source inverse required')
    return result, proof


def restore(source, proof):
    require(source.count(proof['addition']) == 1 and source.count(proof['hook']) == 1
            and source.count(proof['imports']) == 1, 'Exact owned-definition projection sites required')
    result = source.replace(proof['addition'], '', 1).replace(proof['hook'], '', 1).replace(proof['imports'], '', 1)
    require(hashlib.sha256(result.encode()).hexdigest() == proof['previous_SHA256'], 'Previous native definition Source differs')
    return result
