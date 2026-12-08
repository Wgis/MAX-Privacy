#!/usr/bin/env python3
"""Rewrite the About screen content: drop the report row, add privacy rows.

The About screen is a data-driven RecyclerView widget; its item list is built
by a0.smali v() and clicks are dispatched by h0.smali b(J). We remove the
"send report to support" row (both list branches), append reviewed rows from
the version JSON (literal CharSequence titles/subtitles), and route the
clickable GitHub row to the app's own browser helper Lo2a;->h. All edits are
anchored replacements verified by occurrence count.
"""
import argparse, pathlib, sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import version,require

REPORT_ROW_1="""    cmp-long v2, v7, v16

    if-eqz v2, :cond_28

    invoke-static {}, Ldbo;->b()Lsg6;

    move-result-object v2

    invoke-virtual {v9, v2}, Lwra;->add(Ljava/lang/Object;)Z

    :cond_28
"""
REPORT_ROW_2="""    cmp-long v7, v7, v16

    if-eqz v7, :cond_2a

    invoke-static {}, Ldbo;->b()Lsg6;

    move-result-object v7

    invoke-virtual {v4, v7}, Lwra;->add(Ljava/lang/Object;)Z

    :cond_2a
"""
INSERT_AFTER_1="""    invoke-direct/range {v19 .. v29}, Lsg6;-><init>(JILlwk;Lkwk;Lzia;Lrqi;III)V

    move-object/from16 v7, v19

    invoke-virtual {v9, v7}, Lwra;->add(Ljava/lang/Object;)Z

    iget-object v7, v2, Lh0;->d:Lnai;
"""
INSERT_AFTER_2="""    invoke-virtual {v4, v2}, Lwra;->add(Ljava/lang/Object;)Z

    invoke-static {v4}, Lw0j;->i(Ljava/util/List;)Lwra;
"""
REPORT_NEUTRAL="""    if-nez v0, :cond_2

    iget-object p1, p0, Lh0;->q:Ljava/lang/String;

    const-string p2, "onClickSendReport"
"""

def smali_escape(s):
    return s.replace('\\','\\\\').replace('"','\\"').replace('\n','\\n')

def row_block(row,item_id,list_reg):
    title=row['title'];sub=row['subtitle']
    return f"""    new-instance v23, Lkwk;

    const-string v24, "{smali_escape(title)}"

    invoke-direct/range {{v23 .. v24}}, Lkwk;-><init>(Ljava/lang/CharSequence;)V

    new-instance v24, Lkwk;

    const-string v25, "{smali_escape(sub)}"

    invoke-direct/range {{v24 .. v25}}, Lkwk;-><init>(Ljava/lang/CharSequence;)V

    const-wide v20, {item_id}L

    const v22, 0x7f09000f

    const/16 v25, 0x0

    const/16 v26, 0x0

    const/16 v27, 0x2

    const/16 v28, 0x6

    const/16 v29, 0x764

    new-instance v19, Lsg6;

    invoke-direct/range {{v19 .. v29}}, Lsg6;-><init>(JILlwk;Lkwk;Lzia;Lrqi;III)V

    move-object/from16 v7, v19

    invoke-virtual {{{list_reg}, v7}}, Lwra;->add(Ljava/lang/Object;)Z

"""

def click_branch(url,item_id):
    """Head-of-method intercept: compare the row id first, open the browser
    through the app's own ACTION_VIEW helper and otherwise fall through into
    the original dispatch chain (label :cond_mpg is the jump target)."""
    return f"""    const-wide v4, {item_id}L

    cmp-long v0, p1, v4

    if-nez v0, :cond_mpg

    iget-object v0, p0, Lh0;->c:Landroid/content/Context;

    const-string v1, "{smali_escape(url)}"

    invoke-static {{v1}}, Landroid/net/Uri;->parse(Ljava/lang/String;)Landroid/net/Uri;

    move-result-object v1

    invoke-static {{v0, v1}}, Lo2a;->h(Landroid/content/Context;Landroid/net/Uri;)Z

    return-void

    :cond_mpg
"""

def apply(decode,v):
    ver=version(v);require('about' in ver,'no reviewed about config for '+v)
    ab=ver['about'];decode=pathlib.Path(decode)
    a=decode/ab['files']['list_builder'];t=a.read_text(encoding='utf-8')
    require(t.count(REPORT_ROW_1)==1,'report row block 1 anchor missing')
    require(t.count(REPORT_ROW_2)==1,'report row block 2 anchor missing')
    t=t.replace(REPORT_ROW_1,'    :cond_28\n').replace(REPORT_ROW_2,'    :cond_2a\n')
    ids=ab['item_ids'];rows=ab['rows']
    keys=('row%d'%i for i in range(1,len(rows)+1))
    require(1<=len(rows)<=8 and len(set(ids.values()))==len(rows),'about rows/id config mismatch')
    blocks1=''.join(row_block(r,ids[k],'v9') for k,r in zip(keys,rows))
    blocks2=''.join(row_block(r,ids[k],'v4') for k,r in zip(keys,rows))
    require(t.count(INSERT_AFTER_1)==1,'insert anchor 1 missing')
    require(t.count(INSERT_AFTER_2)==1,'insert anchor 2 missing')
    t=t.replace(INSERT_AFTER_1,INSERT_AFTER_1.replace('iget-object v7, v2, Lh0;->d:Lnai;',blocks1+'    iget-object v7, v2, Lh0;->d:Lnai;'))
    t=t.replace(INSERT_AFTER_2,INSERT_AFTER_2.replace('invoke-static {v4}, Lw0j;->i(Ljava/util/List;)Lwra;',blocks2+'    invoke-static {v4}, Lw0j;->i(Ljava/util/List;)Lwra;'))
    a.write_text(t,encoding='utf-8')
    h=decode/ab['files']['click_router'];th=h.read_text(encoding='utf-8')
    require(th.count(REPORT_NEUTRAL)==1,'report click anchor missing')
    th=th.replace(REPORT_NEUTRAL,REPORT_NEUTRAL.replace('    iget-object p1, p0, Lh0;->q:Ljava/lang/String;','    return-void\n\n    iget-object p1, p0, Lh0;->q:Ljava/lang/String;'),1)
    github=[r for r in rows if r.get('url')]
    require(len(github)==1,'exactly one GitHub row expected')
    url=github[0]['url'];item_id=ids[[k for k,r in zip(('row%d'%i for i in range(1,len(rows)+1)),rows) if r.get('url')][0]]
    head=ab['files'].get('click_method','b(J)V')
    anchor=f'.method public final {head}\n    .locals 7\n'
    require(th.count(anchor)==1,'click method prologue anchor missing')
    th=th.replace(anchor,anchor+click_branch(url,item_id),1)
    h.write_text(th,encoding='utf-8')
    return {'rows':len(rows),'github_url':url}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('decode',type=pathlib.Path);p.add_argument('--version',required=True)
    a=p.parse_args();r=apply(a.decode,a.version)
    print('PASS: about screen patched (report row removed, %d rows added)'%r['rows'])
