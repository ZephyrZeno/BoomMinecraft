"""Reconstruct a verified MethodHandle directory from its ordered Java batch history.

Validate all prior entry/body pairs against the installed selection in a single
projection. Preserve the actual order of each batch's added imports and compare
every intermediate source digest with its separately pinned assembly record.
"""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


spec = spec_from_file_location('method_readiness', Path(__file__).with_name('original-method-readiness-source.py'))
R = module_from_spec(spec)
spec.loader.exec_module(R)
require = R.need


def rebuild(source, model, selection, originals, procedures, history, *, installed_sha256):
    """Return the exact installed text and model, without modifying the base or promoting further rows."""
    require(history, 'Expected at least one previous method batch')
    _, final, combined = R.project(source, model, selection, originals, procedures)
    pending = {edit['index']: edit for edit in combined['promoted']}
    imports = set(combined['added_imports'].splitlines(keepends=True))
    rows = list(model['rows'])
    counts = model['row_counts']
    prefix = combined['prefix']
    digest = combined['previous_SHA256']
    for batch in history:
        proof = batch['inverse']
        require(batch['verified'] and batch['unit']['complete_COFF_equal']
                and proof['verified'] and proof['all_unpromoted_rows_and_prefix_exact']
                and proof['previous_SHA256'] == digest and proof['prefix'] == prefix
                and proof['old_row_counts'] == counts, 'Readiness history has a different parent')
        added = []
        last = -1
        for edit in proof['promoted']:
            index = edit['index']
            require(type(index) is int and index > last and index in pending and edit == pending[index],
                    'Unordered, repeated or different method promotion')
            del pending[index]
            last = index
            rows[index] = final['rows'][index]
            declaration = f"EXTERN boom_m{edit['UID']}:PROC\n"
            if declaration in imports:
                added.append(declaration)
                imports.remove(declaration)
        require(last >= 0 and proof['added_imports'] == ''.join(sorted(added)),
                'Empty method batch or different dependency imports')
        prefix = proof['added_imports'] + prefix
        counts = proof['row_counts']
        # The canonical renderer checks the complete ABI, row order and counts.
        rendered, _ = R.M.render(dict(final, rows=rows, row_counts=counts))
        text = prefix + rendered[rendered.index('.const\n'):]
        digest = R.sha(text)
        require(digest == proof['candidate_SHA256'] == batch['unit']['projected_sha256'],
                'Reconstructed batch differs from its assembler input')
    require(not pending and not imports and rows == final['rows'] and digest == installed_sha256,
            'Incomplete history or different installed directory')
    return text, final
