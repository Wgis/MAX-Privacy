#!/usr/bin/env python3
"""Rewrite the About screen content: drop the report row, add privacy rows.

The About screen is a data-driven RecyclerView widget; its item list is built
by the list_builder smali (v()) and clicks are dispatched by the click_router
smali (b(J)). We remove the "send report to support" row (both list branches),
neutralize the server-driven "last update" caption row (it shows the upstream
publish date, not the build's), append the build-date update row plus reviewed
rows from the version JSON (literal CharSequence titles/subtitles, Laoi-family
caption rows for section headers), and route every row with a url through the
app's own browser helper (the max:// scheme resolves inside MAX itself, https
opens the browser). All edits are anchored replacements verified by count.

Every smali constant is version-specific (obfuscation renames classes, fields
and labels each release) and comes from the version JSON `about.smali` section;
the defaults below are the 26.43.0 values. Class descriptors include their
trailing ';' — they are concatenated verbatim.
"""
import argparse, os, pathlib, sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import version,require

DEFAULTS={
 'title_cls':'Lkwk;','row_cls':'Lsg6;','row_args':'Llwk;Lkwk;Lzia;Lrqi',
 'caption_cls':'Laoi;','caption_title_cls':'Llwk;','list_cls':'Lwra;','helper':'Lo2a;->h',
 'router_cls':'Lh0;','context_field':'c','view_type':'0x7f09000f',
 'report_row_label_1':':cond_28','report_row_label_2':':cond_2a',
 'report_row_cls':'Lsg6;','report_row_factory':'Ldbo;->b',
 'server_row_anchor':'    if-lez v14, :cond_1f\n',
 'server_row_patch':'    goto/16 :cond_1f\n',
 'insert_after_1':"""    invoke-direct/range {v19 .. v29}, Lsg6;-><init>(JILlwk;Lkwk;Lzia;Lrqi;III)V

    move-object/from16 v7, v19

    invoke-virtual {v9, v7}, Lwra;->add(Ljava/lang/Object;)Z

    iget-object v7, v2, Lh0;->d:Lnai;
""",
 'insert_after_2':"""    invoke-virtual {v4, v2}, Lwra;->add(Ljava/lang/Object;)Z

    invoke-static {v4}, Lw0j;->i(Ljava/util/List;)Lwra;
""",
 'report_neutral':"""    if-nez v0, :cond_2

    iget-object p1, p0, Lh0;->q:Ljava/lang/String;

    const-string p2, "onClickSendReport"
""",
 'click_method':'b(J)V','click_locals':'7',
}

def smali_escape(s):
    return s.replace('\\','\\\\').replace('"','\\"').replace('\n','\\n')

def report_row_block(sm,cmp_reg,list_reg,label):
    """The original 'send report to support' row construction; replaced by the
    bare label so existing jumps still resolve."""
    return f"""    cmp-long {cmp_reg}, v7, v16

    if-eqz {cmp_reg}, {label}

    invoke-static {{}}, {sm['report_row_factory']}(){sm['report_row_cls']}

    move-result-object {cmp_reg}

    invoke-virtual {{{list_reg}, {cmp_reg}}}, {sm['list_cls']}->add(Ljava/lang/Object;)Z

    {label}
"""

def row_block(sm,row,item_id,list_reg):
    title=row['title'];sub=row['subtitle']
    t=sm['title_cls'];r=sm['row_cls'];l=sm['list_cls'];vt=sm['view_type'];args=sm['row_args']
    return f"""    new-instance v23, {t}

    const-string v24, "{smali_escape(title)}"

    invoke-direct/range {{v23 .. v24}}, {t}-><init>(Ljava/lang/CharSequence;)V

    new-instance v24, {t}

    const-string v25, "{smali_escape(sub)}"

    invoke-direct/range {{v24 .. v25}}, {t}-><init>(Ljava/lang/CharSequence;)V

    const-wide v20, {item_id}L

    const v22, {vt}

    const/16 v25, 0x0

    const/16 v26, 0x0

    const/16 v27, 0x2

    const/16 v28, 0x6

    const/16 v29, 0x764

    new-instance v19, {r}

    invoke-direct/range {{v19 .. v29}}, {r}-><init>(JI{args};III)V

    move-object/from16 v7, v19

    invoke-virtual {{{list_reg}, v7}}, {l}->add(Ljava/lang/Object;)Z

"""

def caption_block(sm,caption,item_id,list_reg):
    """Section caption row (Laoi-family), same layout as the original server
    caption: (J id, I style byte, title). Style byte 4 mirrors the server row."""
    t=sm['caption_title_cls'];c=sm['caption_cls'];l=sm['list_cls']
    return f"""    const-wide v20, {item_id}L

    const/16 v22, 0x4

    new-instance v23, {t}

    const-string v24, "{smali_escape(caption)}"

    invoke-direct/range {{v23 .. v24}}, {t}-><init>(Ljava/lang/CharSequence;)V

    new-instance v19, {c}

    invoke-direct/range {{v19 .. v23}}, {c}-><init>(JI{t})V

    move-object/from16 v7, v19

    invoke-virtual {{{list_reg}, v7}}, {l}->add(Ljava/lang/Object;)Z

"""

def item_block(sm,item,item_id,list_reg):
    if 'caption' in item:
        return caption_block(sm,item['caption'],item_id,list_reg)
    return row_block(sm,item,item_id,list_reg)

def click_chain(sm,branches):
    """Head-of-method intercept: compare the row id, open its url through the
    app's own ACTION_VIEW helper and otherwise fall through into the original
    dispatch chain (label :cond_mpg is the jump target). Branches chain via
    generated :cond_mpg_<n> labels."""
    helper=sm['helper'];rc=sm['router_cls'];cf=sm['context_field']
    parts=[]
    for i,(item_id,url) in enumerate(branches):
        last=i==len(branches)-1
        fall=':cond_mpg' if last else ':cond_mpg_%d'%(i+1)
        parts.append(f"""    const-wide v4, {item_id}L

    cmp-long v0, p1, v4

    if-nez v0, {fall}

    iget-object v0, p0, {rc}->{cf}:Landroid/content/Context;

    const-string v1, "{smali_escape(url)}"

    invoke-static {{v1}}, Landroid/net/Uri;->parse(Ljava/lang/String;)Landroid/net/Uri;

    move-result-object v1

    invoke-static {{v0, v1}}, {helper}(Landroid/content/Context;Landroid/net/Uri;)Z

    return-void

""")
        if not last:
            parts.append(f"    :cond_mpg_{i+1}\n")
    parts.append("    :cond_mpg\n")
    return ''.join(parts)

def apply(decode,v):
    ver=version(v);require('about' in ver,'no reviewed about config for '+v)
    ab=ver['about'];decode=pathlib.Path(decode)
    sm={**DEFAULTS,**ab.get('smali',{})}
    date=os.environ.get('MAXPRIVACY_RELEASE_DATE')
    require(bool(date),'release date required (set MAXPRIVACY_RELEASE_DATE)')
    a=decode/ab['files']['list_builder'];t=a.read_text(encoding='utf-8')
    rr1=report_row_block(sm,'v2','v9',sm['report_row_label_1'])
    rr2=report_row_block(sm,'v7','v4',sm['report_row_label_2'])
    require(t.count(rr1)==1,'report row block 1 anchor missing')
    require(t.count(rr2)==1,'report row block 2 anchor missing')
    # keep the trailing labels, drop the row-construction instructions
    t=t.replace(rr1,'    %s\n'%sm['report_row_label_1'])
    t=t.replace(rr2,'    %s\n'%sm['report_row_label_2'])
    sa=sm['server_row_anchor']
    require(t.count(sa)==1,'server update row anchor missing')
    t=t.replace(sa,sm['server_row_patch'],1)
    ids=ab['item_ids'];rows=ab['rows']
    update=ab['update_row']
    seq=[{'title':update['title'],'subtitle':date}]+list(rows)
    keys=tuple('row%d'%i for i in range(1,len(seq)+1))
    require(1<=len(seq)<=16 and len(set(ids.values()))==len(seq),'about rows/id config mismatch')
    require(all(k in ids for k in keys),'about item_ids missing row ids')
    blocks1=''.join(item_block(sm,it,ids[k],'v9') for k,it in zip(keys,seq))
    blocks2=''.join(item_block(sm,it,ids[k],'v4') for k,it in zip(keys,seq))
    ia1=sm['insert_after_1'];ia2=sm['insert_after_2']
    require(t.count(ia1)==1,'insert anchor 1 missing')
    require(t.count(ia2)==1,'insert anchor 2 missing')
    # insert the rows before the anchor's last line, keeping clean indentation
    l1=ia1.split('\n');l2=ia2.split('\n')
    head1,tail1='\n'.join(l1[:-2])+'\n\n',l1[-2]+'\n'
    head2,tail2='\n'.join(l2[:-2])+'\n\n',l2[-2]+'\n'
    t=t.replace(ia1,head1+blocks1+tail1)
    t=t.replace(ia2,head2+blocks2+tail2)
    a.write_text(t,encoding='utf-8')
    h=decode/ab['files']['click_router'];th=h.read_text(encoding='utf-8')
    rn=sm['report_neutral']
    require(th.count(rn)==1,'report click anchor missing')
    lines=rn.split('\n')
    # neutralized by an early return right after the guard
    patched='\n'.join(lines[:2]+['    return-void','']+lines[2:])
    th=th.replace(rn,patched,1)
    branches=[(ids[k],it['url']) for k,it in zip(keys,seq) if it.get('url')]
    require(len(branches)>=1,'at least one url row expected')
    head=sm['click_method'];locals_n=sm['click_locals']
    anchor=f'.method public final {head}\n    .locals {locals_n}\n'
    require(th.count(anchor)==1,'click method prologue anchor missing')
    th=th.replace(anchor,anchor+click_chain(sm,branches),1)
    h.write_text(th,encoding='utf-8')
    return {'rows':len(seq),'url_rows':len(branches),'date':date}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('decode',type=pathlib.Path);p.add_argument('--version',required=True)
    a=p.parse_args();r=apply(a.decode,a.version)
    print('PASS: about screen patched (%d rows added, %d url rows)'%(r['rows'],r['url_rows']))
