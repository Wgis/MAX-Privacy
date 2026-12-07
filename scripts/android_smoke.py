#!/usr/bin/env python3
"""Install and cold-start on an explicitly selected disposable emulator.
No account login, no permission grants, no raw logs exported. Never use a personal device.
"""
import argparse, pathlib, re, subprocess, sys, time
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import digest,write,require
PKG='ru.oneme.app'

def adb(serial,*args,timeout=90,check=True):
    p=subprocess.run(['adb','-s',serial,*args],capture_output=True,text=True,timeout=timeout)
    if check and p.returncode:raise RuntimeError('adb command failed: '+args[0])
    return p

def require_clean(serial):
    require(re.fullmatch(r'emulator-\d+',serial),'only a local disposable emulator is supported')
    require(adb(serial,'shell','getprop','ro.kernel.qemu').stdout.strip()=='1','not an emulator')
    require(adb(serial,'shell','getprop','sys.boot_completed').stdout.strip()=='1','emulator not booted')
    require('package:'+PKG not in adb(serial,'shell','pm','list','packages',PKG).stdout.splitlines(),'package already exists; use a clean emulator')

def crash_count(log):
    return len(re.findall(r'(?m)\bProcess: '+re.escape(PKG)+r'(?=[:,\s]|$)',log)) + len(re.findall(r'(?m)>>> '+re.escape(PKG)+r'(?=[:\s]|$)[^\n]*<<<',log))

def run(apk,serial,seconds):
    require_clean(serial)
    result={'sha256':digest(apk),'sdk':adb(serial,'shell','getprop','ro.build.version.sdk').stdout.strip(),'abi':adb(serial,'shell','getprop','ro.product.cpu.abi').stdout.strip(),'package':PKG,'checks':{},'status':'fail','scope':'Unauthenticated launch only, no privacy or feature certification.'}
    c=result['checks']; attempted=False
    try:
        # Do not log account data. No app installation permissions are granted.
        adb(serial,'logcat','-b','crash','-c')
        attempted=True
        p=adb(serial,'install',str(apk),timeout=240,check=False);c['install']=p.returncode==0 and 'Success' in p.stdout.splitlines();require(c['install'],'install failed')
        p=adb(serial,'shell','cmd','package','compile','-m','verify','-f',PKG,timeout=240,check=False);c['compile_verify']=p.returncode==0 and p.stdout.strip()=='Success';require(c['compile_verify'],'compile verification failed')
        activity=adb(serial,'shell','cmd','package','resolve-activity','--brief','-a','android.intent.action.MAIN','-c','android.intent.category.LAUNCHER','-p',PKG).stdout.strip().splitlines()[-1];require(activity.startswith(PKG+'/'),'launcher activity missing')
        for i in range(2):
            adb(serial,'shell','am','force-stop',PKG)
            launch=adb(serial,'shell','am','start','-W','-n',activity,timeout=90,check=False);c[f'launch_{i+1}']=launch.returncode==0 and 'Status: ok' in launch.stdout and 'Error' not in launch.stdout;require(c[f'launch_{i+1}'],'launch failed')
            time.sleep(seconds)
            p=adb(serial,'shell','pidof',PKG,check=False);c[f'alive_{i+1}']=bool(re.fullmatch(r'\d+(?:\s+\d+)*',p.stdout.strip()));require(c[f'alive_{i+1}'],'main process absent')
        c['no_package_crash']=crash_count(adb(serial,'logcat','-b','crash','-d').stdout)==0;require(c['no_package_crash'],'app crash recorded')
        result['status']='pass'
    except (ValueError,RuntimeError,subprocess.TimeoutExpired,IndexError) as e:
        result['failure']=str(e)
    finally:
        if attempted:
            # Clean only the package installed by this script on a disposable emulator.
            try:
                p=adb(serial,'uninstall',PKG,timeout=90,check=False);c['cleanup']=p.returncode==0 and 'Success' in p.stdout.splitlines()
            except (subprocess.TimeoutExpired,OSError):
                c['cleanup']=False
            if not c['cleanup']:result['status']='fail'
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('apk',type=pathlib.Path);p.add_argument('--serial',required=True);p.add_argument('--seconds',type=int,default=20);p.add_argument('--out',type=pathlib.Path,required=True);p.add_argument('--disposable-emulator',action='store_true',required=True);a=p.parse_args();require(5<=a.seconds<=120 and not a.out.exists(),'invalid duration/output');r=run(a.apk,a.serial,a.seconds);write(a.out,r);print('Smoke:',r['status']);sys.exit(r['status']!='pass')
if __name__=='__main__':main()
