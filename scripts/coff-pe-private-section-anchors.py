"""Propagate public/internal COFF anchors before private-section pattern search.

The mature materializer already propagates these same relocations after its
unwind pass. This reversible source view also runs that step before searching
for byte patterns, so small private constants can be located by named code.
All original byte, relocation, BSS, permissions and unwind checks are retained.
"""
import ast
import hashlib
import inspect


BOUNDARY="""        for sid,section in active.items():
            if sid not in bases and section['name']in('.text','.text$mn','.rdata'):
                bases[sid]=locate_native_section(image,coff,section,bases,known or {},seeds or {})
"""
PREPASS="""        # A public code anchor can locate even an eight-byte private const
        # through its internal relocation before pattern search is attempted.
        for _ in range(len(active)+1):
            progress=False
            for sid,section in active.items():
                if sid not in bases or section['name']in('.pdata','.bss'):continue
                for off,kind,width,symbol in coff.relocations(section):
                    if symbol[2]>0 and symbol[2]in active and symbol[2]not in bases:
                        bases[symbol[2]]=target(image,coff,section,bases[sid],off,kind,width)-symbol[1]
                        progress=True
            if not progress:break
"""


def project(function):
    original=inspect.getsource(function)
    if original.count(BOUNDARY)!=1 or PREPASS in original:
        raise ValueError('Exact mature private-section placement boundary required')
    changed=original.replace(BOUNDARY,PREPASS+BOUNDARY,1)
    restored=changed.replace(PREPASS+BOUNDARY,BOUNDARY,1)
    if restored!=original or ast.dump(ast.parse(restored))!=ast.dump(ast.parse(original)):
        raise ValueError('Complete materializer source/AST inverse required')
    scope=dict(function.__globals__)
    exec(compile(changed,inspect.getsourcefile(function)+'<internal-anchor-view>','exec'),scope)
    return scope[function.__name__],dict(verified=True,whole_Source_and_AST_inverse=True,
        original_function_sha256=hashlib.sha256(original.encode()).hexdigest(),
        projected_function_sha256=hashlib.sha256(changed.encode()).hexdigest(),
        edit=dict(before=BOUNDARY,after=PREPASS+BOUNDARY),
        original_full_bytes_relocations_BSS_permissions_and_unwind_checks_unchanged=True)
