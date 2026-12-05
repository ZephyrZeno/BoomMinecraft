"""Development JDK reference of exact static-init bytes and initialization errors."""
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
public class StaticReference {
  static int initialized,entered,badInitialized,badEntered;static long first,second;
  static final Object THROW=new Object();
  static final int F_THROW=0x4f123456;static final long D_THROW=0x4123456789abcdefL;
  static final StringBuilder order=new StringBuilder();
  static void check(boolean b){if(!b)throw new AssertionError();}
  static String hash(byte[] b)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));}
  static int fpExpected(long a,long b,boolean single){return single?Integer.rotateLeft((int)a,7)^(int)b:(int)(Long.rotateLeft(a,13)^(b*0x9e3779b97f4a7c15L));}
  static class Cold {
    static {initialized++;order.append('I');}
    static int apply(Object a,Object b){entered++;order.append('T');if(b==THROW)throw new IllegalStateException("original target");return ((Integer)a).intValue()+((Integer)b).intValue();}
    static int applyInts(int a,int b){entered++;order.append('T');if(b==Integer.MIN_VALUE)throw new IllegalStateException("original target");return a+b;}
    static int applyLongs(long a,long b){entered++;first=a;second=b;order.append('T');if(b==Long.MIN_VALUE)throw new IllegalStateException("original target");return (int)(a+b);}
    static int applyFloats(float a,float b){entered++;first=Integer.toUnsignedLong(Float.floatToRawIntBits(a));second=Integer.toUnsignedLong(Float.floatToRawIntBits(b));order.append('T');if((int)second==F_THROW)throw new IllegalStateException("original target");return fpExpected(first,second,true);}
    static int applyDoubles(double a,double b){entered++;first=Double.doubleToRawLongBits(a);second=Double.doubleToRawLongBits(b);order.append('T');if(second==D_THROW)throw new IllegalStateException("original target");return fpExpected(first,second,false);}
  }
  static class Broken {
    static {badInitialized++;if(badInitialized!=0)throw new IllegalStateException("original initialization");}
    static int apply(Object a,Object b){badEntered++;return 0;}
    static int applyInts(int a,int b){badEntered++;return 0;}
    static int applyLongs(long a,long b){badEntered++;return 0;}
    static int applyFloats(float a,float b){badEntered++;return 0;}
    static int applyDoubles(double a,double b){badEntered++;return 0;}
  }
  static int call(MethodHandle entry,Object target,long a,long b,String profile)throws Throwable{return profile.equals("floats")?(int)entry.invokeExact(target,Float.intBitsToFloat((int)a),Float.intBitsToFloat((int)b)):profile.equals("doubles")?(int)entry.invokeExact(target,Double.longBitsToDouble(a),Double.longBitsToDouble(b)):profile.equals("longs")?(int)entry.invokeExact(target,a,b):profile.equals("ints")?(int)entry.invokeExact(target,(int)a,(int)b):(int)entry.invokeExact(target,(Object)Integer.valueOf((int)a),(Object)Integer.valueOf((int)b));}
  public static void main(String[] args)throws Throwable {
    byte[] bytes=Files.readAllBytes(Path.of(args[0]));Class<?> lf=Class.forName("java.lang.invoke.LambdaForm"),dmh=Class.forName("java.lang.invoke.DirectMethodHandle");
    for(Class<?> c:new Class<?>[]{lf,dmh,MethodHandle.class,MethodHandles.class})try(var in=c.getResourceAsStream("/"+c.getName().replace('.','/')+".class")){System.out.println("CLASS "+c.getName().replace('.','/')+" "+hash(in.readAllBytes()));}
    Field impl=MethodHandles.Lookup.class.getDeclaredField("IMPL_LOOKUP");impl.setAccessible(true);MethodHandles.Lookup trusted=(MethodHandles.Lookup)impl.get(null);
    String profile=args[1];boolean floats=profile.equals("floats"),doubles=profile.equals("doubles"),ints=profile.equals("ints"),longs=profile.equals("longs");String targetName=floats?"applyFloats":doubles?"applyDoubles":longs?"applyLongs":ints?"applyInts":"apply";Class<?> parameter=floats?float.class:doubles?double.class:longs?long.class:ints?int.class:Object.class;
    Field form=MethodHandle.class.getDeclaredField("form");form.setAccessible(true);MethodType type=MethodType.methodType(int.class,parameter,parameter);MethodType entryType=MethodType.methodType(int.class,Object.class,parameter,parameter);MethodHandle target=trusted.findStatic(Cold.class,targetName,type);check(initialized==0);Object data=form.get(target);
    Set<Class<?>> identities=Collections.newSetFromMap(new IdentityHashMap<>());int cases=0;
    for(int copy=0;copy<2;copy++) {
      MethodHandles.Lookup hidden=trusted.in(lf).defineHiddenClassWithClassData(bytes,data,true);Class<?> cls=hidden.lookupClass();check(cls.isHidden()&&identities.add(cls));cases++;
      check(hidden.findStaticGetter(cls,"_D_0",lf).invoke()==data&&initialized==(copy==0?0:1));cases++;
      MethodHandle entry=hidden.findStatic(cls,"invokeStaticInit",entryType);
      long[][] pairs=floats?new long[][]{{0,0x80000000L},{0x7f800000L,0xff800000L},{0x7fc00001L,0xffc12345L},{1,0x007fffffL},{0x3f800000L,0xbf800000L},{0x7f7fffffL,0x00800000L}}:doubles?new long[][]{{0,0x8000000000000000L},{0x7ff0000000000000L,0xfff0000000000000L},{0x7ff8000000000001L,0xfff8123456789abcL},{1,0x000fffffffffffffL},{0x3ff0000000000000L,0xbff0000000000000L},{0x7fefffffffffffffL,0x0010000000000000L}}:longs?new long[][]{{0,0},{1,-1},{Long.MIN_VALUE,Long.MAX_VALUE},{0x100000000L,0xfedcba9880000001L},{Long.MAX_VALUE,Long.MIN_VALUE+1},{-1,-1}}:new long[][]{{0,0},{1,0},{-1,0},{Integer.MIN_VALUE,0},{Integer.MAX_VALUE,0},{0x80000001,0}};
      for(long[] pair:pairs){long a=pair[0],b=pair[1];check(call(entry,target,a,b,profile)==(floats||doubles?fpExpected(a,b,floats):(int)(a+b)));check(initialized==1&&order.charAt(0)=='I'&&(!(longs||floats||doubles)||(first==a&&second==b)));cases++;}
      try {int value=call(entry,null,1,2,profile);throw new AssertionError(value);}catch(NullPointerException expected){cases++;}
      try {int value=call(entry,Integer.valueOf(4),1,2,profile);throw new AssertionError(value);}catch(ClassCastException expected){cases++;}
      try {int value=floats?call(entry,target,0,Integer.toUnsignedLong(F_THROW),profile):doubles?call(entry,target,0,D_THROW,profile):longs?call(entry,target,1,Long.MIN_VALUE,profile):ints?call(entry,target,1,Integer.MIN_VALUE,profile):(int)entry.invokeExact((Object)target,(Object)Integer.valueOf(1),THROW);throw new AssertionError(value);}catch(IllegalStateException expected){check(expected.getMessage().equals("original target"));cases++;}
    }
    check(initialized==1&&entered==14&&order.toString().equals("I"+"T".repeat(14)));
    MethodHandle broken=trusted.findStatic(Broken.class,targetName,type);Object badData=form.get(broken);check(badInitialized==0);
    MethodHandles.Lookup hidden=trusted.in(lf).defineHiddenClassWithClassData(bytes,badData,true);Class<?> cls=hidden.lookupClass();check(identities.add(cls));cases++;
    check(hidden.findStaticGetter(cls,"_D_0",lf).invoke()==badData&&badInitialized==0);cases++;
    MethodHandle entry=hidden.findStatic(cls,"invokeStaticInit",entryType);
    try {int value=call(entry,broken,1,2,profile);throw new AssertionError(value);}catch(ExceptionInInitializerError expected){check(expected.getCause() instanceof IllegalStateException);cases++;}
    try {int value=call(entry,broken,1,2,profile);throw new AssertionError(value);}catch(NoClassDefFoundError expected){cases++;}
    check(badInitialized==1&&badEntered==0);System.out.println("CASES "+cases);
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
    spec=importlib.util.spec_from_file_location('static_init_JDK_parameter_source',ROOT/'scripts/derived-lambdaform-static-init-source.py');F=importlib.util.module_from_spec(spec);spec.loader.exec_module(F);inputs.extend([artifact(F.__file__),artifact(F.U.__file__)]);raw=F.C.I.Source(Path(blob['path']).read_bytes());parameters=F.entry_parameters(raw.methods[0]['descriptor']);assert parameters in(['Ljava/lang/Object;']*3,*(['Ljava/lang/Object;',kind,kind]for kind in('I','J','F','D')));profile={'F':'floats','D':'doubles','J':'longs','I':'ints'}.get(parameters[1],'references')
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);jdk=args.jdk.resolve();java,javac=jdk/'bin/java.exe',jdk/'bin/javac.exe';inputs +=[artifact(__file__),artifact(java),artifact(javac),artifact(jdk/'release')];file=out/'StaticReference.java';file.write_text(JAVA,encoding='utf8');commands=[]
    for label,argv in [('compile',[str(javac),'-encoding','UTF-8','-d',str(out),str(file)]),('run',[str(java),'-Xint','--add-opens=java.base/java.lang.invoke=ALL-UNNAMED','-cp',str(out),'StaticReference',blob['path'],profile])]:
        with(out/(label+'.log')).open('xb')as log:result=subprocess.run(argv,cwd=out,stdout=log,stderr=subprocess.STDOUT,timeout=45,creationflags=subprocess.CREATE_NO_WINDOW)
        assert result.returncode==0,(label,(out/(label+'.log')).read_text(errors='replace'));commands.append(dict(argv=argv,exit_code=0,log=artifact(out/(label+'.log'))))
    lines=(out/'run.log').read_text().splitlines();actual={v[1]:v[2]for line in lines if line.startswith('CLASS ')and(v:=line.split())};expected={row['name']:row['class_file']['digest']['sha256']for row in bindings['types'].values()if row['name']in actual};assert len(actual)==4 and actual==expected;count=int(next(line.split()[1]for line in lines if line.startswith('CASES ')));assert count==26
    for ref in inputs:assert artifact(ref['path'])==ref
    path=out/'verification.json';path.write_text(json.dumps(dict(verified=True,definition_source=source_ref,original_bindings=bindings_ref,case_count=count,parameter_profile=profile,long_arguments_and_order_checked=profile=='longs',floating_arguments_and_order_checked=profile in('floats','doubles'),quiet_NaN_payloads_signed_zero_infinities_and_subnormals_checked=profile in('floats','doubles'),signaling_NaN_reference_claimed=False,loaded_original_Class_SHA256=actual,commands=commands,inputs=inputs,development_JDK_reference_only=True,delivery_JVM_fallback=False,real_class_initialization_and_error_order_checked=True,original_game_or_native_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,cases=count,verification=artifact(path))),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('definition-source','original-bindings','jdk','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
