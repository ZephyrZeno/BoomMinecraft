"""Pure source renderer for source-bound startup-only PD publication.

Inputs must be the admitted ABI3 Access source and the matching source/graph's
PDOM plan/root bank. This library does not establish their source provenance or
register roots. The enclosing entry owns startup/explicit GC, admits no app
execution before READY, and calls admit_main before the Main Class initializer.
The legacy Access binder and original PDOM engine are never rewritten in place.
"""
from pathlib import Path
import hashlib
import re

ROOT = Path(__file__).resolve().parents[1]


def _one(text, before, after, edits, purpose):
    if text.count(before) != 1:
        raise ValueError('Exact source anchor differs: ' + purpose)
    edits.append(dict(original=before, replacement=after, purpose=purpose))
    return text.replace(before, after, 1)


def render(access_source, original_engine=None, startup_kernel=None):
    if original_engine is None:
        original_engine = (ROOT / 'native/providers/normal_protection_domains.asm.inc').read_text(encoding='utf-8')
    if startup_kernel is None:
        startup_kernel = (ROOT / 'native/providers/startup_protection_domains.asm.inc').read_text(encoding='utf-8')
    helpers, facts = [], []
    for name in ('nac_acquire_exclusive', 'nac_release_exclusive', 'nac_pool_valid',
                 'nac_domain_type', 'nac_owned', 'nac_object_type'):
        match = re.search(r'(?m)^' + name + r' PROC[^\n]*\n', access_source)
        if match is None:
            raise ValueError('Missing original ABI3 helper ' + name)
        end = access_source.index(name + ' ENDP', match.end()) + len(name + ' ENDP')
        before = access_source[match.start():end]
        after = re.sub(r'\bnac_', 'spd_', before)
        if re.sub(r'\bspd_', 'nac_', after) != before:
            raise ValueError('Helper complete source inverse differs')
        helpers.append(after)
        facts.append(dict(original_name=name, source_sha256=hashlib.sha256(before.encode()).hexdigest(),
                          original=before, replacement=after, exact_inverse=True))
    valid = next(f['original'] for f in facts if f['original_name'] == 'nac_pool_valid')
    if 'cmp DWORD PTR [rcx+4],3\n' not in valid or 'cmp QWORD PTR [rcx+168],0\n    je nac_pool_bad' not in valid:
        raise ValueError('Actual ABI3 Access validator/alias slot required')
    engine, edits = original_engine, []
    engine = _one(engine, 'EXTERN boom_provider_access_bind_domain:PROC\n', '; New engine uses the separate startup publisher, not the legacy binder.\n', edits, 'new publisher only; legacy binder unchanged')
    engine = _one(engine, 'PUBLIC boom_normal_protection_domains_initialize\n', '; Original public engine remains in its original object.\n', edits, 'new private engine implementation')
    for ending in (' PROC FRAME', ' ENDP'):
        engine = _one(engine, 'boom_normal_protection_domains_initialize' + ending,
                      'boom_startup_protection_domains_initialize_impl' + (' PROC PRIVATE FRAME' if ending == ' PROC FRAME' else ending),
                      edits, 'separate engine symbol ' + ending)
    engine = _one(engine, '    mov rdi,r8\n', '    mov rdi,r8\n    mov QWORD PTR [rsp+80],r9\n', edits, 'retain gate in unused original stack slot')
    engine = _one(engine, '    mov DWORD PTR [rdi+12],5\n',
        '    mov rcx,QWORD PTR [rsp+80]\n    call boom_startup_pd_begin_publish\n    test eax,eax\n    jnz pdom_result\n    mov DWORD PTR [rdi+12],5\n',
        edits, 'only after all original callbacks returned/rooted, enter publish phase')
    engine = _one(engine, '    mov rcx,QWORD PTR [rsi+48]\n    call boom_provider_access_bind_domain\n',
        '    mov rcx,QWORD PTR [rsp+80]\n    mov edx,r15d\n    call boom_startup_pd_publish\n', edits, 'exact source-plan binding index to startup publisher')
    inverse = engine
    for edit in reversed(edits):
        if inverse.count(edit['replacement']) != 1:
            raise ValueError('Ambiguous engine inverse')
        inverse = inverse.replace(edit['replacement'], edit['original'], 1)
    if inverse != original_engine:
        raise ValueError('Complete original engine source inverse differs')
    body = 'OPTION CASEMAP:NONE\n.code\n' + '\n\n'.join(helpers) + '\n' + startup_kernel + '\n' + engine + '\nEND\n'
    imports = sorted(set(re.findall(r'(?m)^EXTERN (\w+):PROC$', body)))
    exports = sorted(set(re.findall(r'(?m)^PUBLIC (\w+)$', body)))
    return body, dict(scope='new startup owner/publisher; old engine/helper exact source inverse',
        original_engine_sha256=hashlib.sha256(original_engine.encode()).hexdigest(),
        startup_kernel_sha256=hashlib.sha256(startup_kernel.encode()).hexdigest(), helpers=facts,
        engine_edits=edits, full_original_engine_inverse=True, imports=imports, exports=exports,
        legacy_quiescent_binder_or_engine_modified=False)


def gate_source(*, symbol, access_pool, plan, roots, heap_cell, context, status,
                domains, bindings, return_root_cells, trace_pool):
    names = (symbol, access_pool, plan, roots, heap_cell, context, status, trace_pool)
    if not all(isinstance(n, str) and re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', n) for n in names):
        raise ValueError('Exact assembler symbol arguments required')
    if not (0 < domains <= 65536 and 0 < bindings <= 1048576 and return_root_cells == domains):
        raise ValueError('Gate source counts out of supported bounds')
    if symbol in names[1:]:
        raise ValueError('Gate cannot alias its input symbols')
    imports = sorted(set(names[1:]))
    text = 'OPTION CASEMAP:NONE\n' + ''.join('EXTERN ' + n + ':BYTE\n' for n in imports)
    text += f'.data\nALIGN 8\nPUBLIC {symbol}\n{symbol} DWORD 047534450h,1,128,0\n DWORD 0,0\n'
    text += f' QWORD OFFSET {access_pool},OFFSET {plan},OFFSET {roots},OFFSET {heap_cell},OFFSET {context},OFFSET {status}\n'
    text += f' DWORD {domains},{bindings},{return_root_cells},0\n QWORD 0,OFFSET {trace_pool}\n DWORD 0,0\n QWORD 0,0\nEND\n'
    return text
