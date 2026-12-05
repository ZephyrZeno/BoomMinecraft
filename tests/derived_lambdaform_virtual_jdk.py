"""Development-JDK reference execution of the exact captured DMH bytes."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess

ROOT=Path(__file__).resolve().parents[1]
JAVA=r'''import java.lang.invoke.*;
import java.lang.reflect.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;
public class VirtualReference {
  static void check(boolean value) {if(!value)throw new AssertionError();}
  static String hash(byte[] b)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));}
  static final class Value {final int n;Value(int n){this.n=n;}public boolean equals(Object o){return o instanceof Value v&&v.n==n;}public int hashCode(){return n;}}
  static final class Throws {public boolean equals(Object o){throw new IllegalStateException("original override");}public int hashCode(){throw new IllegalStateException("original override");}}
  public static void main(String[] args)throws Throwable {
    byte[] bytes=Files.readAllBytes(Path.of(args[0]));Class<?> lf=Class.forName("java.lang.invoke.LambdaForm"),dmh=Class.forName("java.lang.invoke.DirectMethodHandle");
    for(Class<?> c:new Class<?>[]{lf,dmh,MethodHandle.class,MethodHandles.class})try(var in=c.getResourceAsStream("/"+c.getName().replace('.','/')+".class")){System.out.println("CLASS "+c.getName().replace('.','/')+" "+hash(in.readAllBytes()));}
    Field impl=MethodHandles.Lookup.class.getDeclaredField("IMPL_LOOKUP");impl.setAccessible(true);MethodHandles.Lookup trusted=(MethodHandles.Lookup)impl.get(null);
    int arity=Integer.parseInt(args[1]);check(arity==2||arity==3);
    MethodHandle target=arity==2?trusted.findVirtual(Object.class,"hashCode",MethodType.methodType(int.class)):trusted.findVirtual(Object.class,"equals",MethodType.methodType(boolean.class,Object.class));Field form=MethodHandle.class.getDeclaredField("form");form.setAccessible(true);Object data=form.get(target);
    Set<Class<?>> identities=Collections.newSetFromMap(new IdentityHashMap<>());int cases=0;Object same=new Object();
    Object[][] pairs={{same,same},{same,new Object()},{new String("same"),new String("same")},{"left","right"},{new Value(3),new Value(3)},{new Value(3),new Value(4)}};
    for(int copy=0;copy<2;copy++) {
      MethodHandles.Lookup hidden=trusted.in(lf).defineHiddenClassWithClassData(bytes,data,true);Class<?> cls=hidden.lookupClass();check(cls.isHidden()&&identities.add(cls));cases++;
      check(hidden.findStaticGetter(cls,"_D_0",lf).invoke()==data);cases++;
      Class<?>[] parameters=new Class<?>[arity];Arrays.fill(parameters,Object.class);MethodHandle entry=hidden.findStatic(cls,"invokeVirtual",MethodType.methodType(int.class,parameters));
      for(Object[] pair:pairs){int expected=arity==2?(int)target.invokeExact(pair[0]):((boolean)target.invokeExact(pair[0],pair[1])?1:0);int actual=arity==2?(int)entry.invokeExact((Object)target,pair[0]):(int)entry.invokeExact((Object)target,pair[0],pair[1]);check(actual==expected);cases++;}
      try {int ignored=arity==2?(int)entry.invokeExact((Object)target,(Object)null):(int)entry.invokeExact((Object)target,(Object)null,(Object)same);throw new AssertionError(ignored);}catch(NullPointerException expected){cases++;}
      try {int ignored=arity==2?(int)entry.invokeExact((Object)Integer.valueOf(4),(Object)same):(int)entry.invokeExact((Object)Integer.valueOf(4),(Object)same,(Object)same);throw new AssertionError(ignored);}catch(ClassCastException expected){cases++;}
      try {int ignored=arity==2?(int)entry.invokeExact((Object)target,(Object)new Throws()):(int)entry.invokeExact((Object)target,(Object)new Throws(),(Object)same);throw new AssertionError(ignored);}catch(IllegalStateException expected){check(expected.getMessage().equals("original override"));cases++;}
    }
    System.out.println("CASES "+cases);
  }
}
'''

def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))

def run(args):
    inputs=[]
    def read(ref):
        assert artifact(ref['path'])==ref
        if ref not in inputs:inputs.append(ref)
        return json.loads(Path(ref['path']).read_bytes())
    source_ref=artifact(args.definition_source);source=read(source_ref);bindings_ref=artifact(args.original_bindings);bindings=read(bindings_ref);blob=source['class_file'];assert artifact(blob['path'])==blob;inputs.append(blob)
    spec=importlib.util.spec_from_file_location('virtual_JDK_original_signature',ROOT/'scripts/derived-lambdaform-virtual-source.py');F=importlib.util.module_from_spec(spec);spec.loader.exec_module(F);inputs.append(artifact(F.__file__));raw=F.C.I.Source(Path(blob['path']).read_bytes());arity=F.entry_arity(raw.methods[0]['descriptor'])
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);jdk=args.jdk.resolve();java,javac=jdk/'bin/java.exe',jdk/'bin/javac.exe';inputs +=[artifact(__file__),artifact(java),artifact(javac),artifact(jdk/'release')]
    file=out/'VirtualReference.java';file.write_text(JAVA,encoding='utf8');commands=[]
    for label,argv in [('compile',[str(javac),'-encoding','UTF-8','-d',str(out),str(file)]),('run',[str(java),'-Xint','--add-opens=java.base/java.lang.invoke=ALL-UNNAMED','-cp',str(out),'VirtualReference',blob['path'],str(arity)])]:
        with(out/(label+'.log')).open('xb')as log:r=subprocess.run(argv,cwd=out,stdout=log,stderr=subprocess.STDOUT,timeout=45,creationflags=subprocess.CREATE_NO_WINDOW)
        assert r.returncode==0,(label,(out/(label+'.log')).read_text(errors='replace'));commands.append(dict(argv=argv,exit_code=0,log=artifact(out/(label+'.log'))))
    lines=(out/'run.log').read_text().splitlines();actual={v[1]:v[2]for line in lines if line.startswith('CLASS ')and(v:=line.split())};expected={r['name']:r['class_file']['digest']['sha256']for r in bindings['types'].values()if r['name']in actual};assert len(actual)==4 and actual==expected
    count=int(next(line.split()[1]for line in lines if line.startswith('CASES ')));assert count==22
    for ref in inputs:assert artifact(ref['path'])==ref
    file=out/'verification.json';file.write_text(json.dumps(dict(verified=True,definition_source=source_ref,original_bindings=bindings_ref,case_count=count,loaded_original_Class_SHA256=actual,commands=commands,inputs=inputs,development_JDK_reference_only=True,delivery_JVM_fallback=False,native_or_Game_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,cases=count,verification=artifact(file))),flush=True)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in('definition-source','original-bindings','jdk','output'):p.add_argument('--'+name,type=Path,required=True)
    run(p.parse_args())
