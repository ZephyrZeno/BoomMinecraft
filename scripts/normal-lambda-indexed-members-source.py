"""Reuse one complete immutable catalogue inspection across many original hosts.

All catalogue headers, row counts, spans and hashes are checked by the frozen
reader once. Subsequent lookups validate the exact original ClassRows64 lines.
The returned dictionaries have the same shape as inspect_sources; no output,
namespace, method implementation or game runtime is changed by this index.
"""
from pathlib import Path
import importlib.util,re

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('indexed_members_original_reader',ROOT/'scripts/derived-class-members-source.py')
M=importlib.util.module_from_spec(spec);spec.loader.exec_module(M)


class Index:
    def __init__(self,sources,host):
        self.sources=sources;self.original=dict(sources);self.baseline=M.inspect_sources(sources,host)
        start,end=self.baseline['spans']['MHRM_classes'];self.lines=sources['MHRM'][start:end].splitlines()
        M.require(len(self.lines)==4*self.baseline['class_capacity'],'Complete original ClassRows64 index required')

    def inspect(self,sources,host):
        M.require(set(sources)==set(self.original)and all(sources[k]is self.original[k]for k in self.original),
            'Only the same immutable inspected catalogue strings may use this index')
        cap=self.baseline['class_capacity'];M.require(type(host)is int and 0<=host<cap,'Original host Class index required')
        lines=self.lines[4*host:4*host+4]
        M.require(len(lines)==4 and lines[1]==lines[3]==' QWORD 0','Supported original ClassRows64 pointer shape required')
        first=re.fullmatch(r' DWORD ([0-9]+(?:,[0-9]+){7})',lines[0]);second=re.fullmatch(r' DWORD ([0-9]+(?:,[0-9]+){3})',lines[2])
        M.require(first is not None and second is not None,'Original ClassRows64 syntax differs')
        row=list(map(int,first[1].split(',')))+list(map(int,second[1].split(',')))
        M.require(row[9]==1,'Selected normal source host required')
        return dict(self.baseline,host_class_id=host,host_ClassRows64=row)
