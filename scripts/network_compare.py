#!/usr/bin/env python3
"""Compare domain metadata from two authorized, isolated lab captures.
Input: tshark -T fields -E separator=/t -e dns.qry.name -e tls.handshake.extensions_server_name
No packet capture, TLS bypass, traffic blocking, or active probes.
"""
import argparse, collections, pathlib, re, sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import digest,write,require
KNOWN={'tracker-api.vk-analytics.ru','sdk-api.apptracer.ru','uvapi.okcdn.ru','stats-dg.rustore.ru','trace-flow.ru','api.ipify.org','ip.mail.ru','checkip.amazonaws.com','ifconfig.me','ipv4-internet.yandex.net','ipv6-internet.yandex.net'}

def hosts(p):
    out=collections.Counter(); lines=0
    with p.open(encoding='utf-8') as f:
        for line in f:
            lines+=1;require(len(line)<65536,'unexpected input row length')
            cols=line.rstrip('\r\n').split('\t');require(len(cols)==2,'expected two TSV columns')
            for col in cols:
                for name in col.split(','):
                    name=name.strip().lower().rstrip('.')
                    if not name:continue
                    require(len(name)<=253 and re.fullmatch(r'[a-z0-9_][a-z0-9_.-]*',name),'invalid hostname; do not input raw traffic')
                    out[name]+=1
    return out,lines

def compare(old,new):
    a,na=hosts(old);b,nb=hosts(new);require(na>0 and nb>0 and bool(a) and bool(b),'empty hostname observations; cannot compare')
    return {'original_extract_sha256':digest(old),'candidate_extract_sha256':digest(new),'original_rows':na,'candidate_rows':nb,'known_diagnostic_hosts':{h:{'original_observations':a[h],'candidate_observations':b[h]} for h in sorted(KNOWN)},'new_hostnames':sorted(set(b)-set(a)),'no_longer_observed':sorted(set(a)-set(b)),'common_hostnames':sorted(set(a)&set(b)),'limitations':['DNS questions and visible TLS SNI only; observations are not requests, payloads, bytes or proof of app attribution.','Shared network activity, encrypted DNS, ECH, direct IP connections and traffic inside the main API are not resolved.','Known diagnostic hosts are review indicators, not a blocking policy. Absence of observations is not proof of no telemetry.','Use matched isolated test scenarios and examine local diagnostic files separately.']}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('original',type=pathlib.Path);p.add_argument('candidate',type=pathlib.Path);p.add_argument('--out',type=pathlib.Path,required=True);a=p.parse_args();require(not a.out.exists(),'report exists');write(a.out,compare(a.original,a.candidate));print('Compared domain metadata; not a privacy verdict.')
