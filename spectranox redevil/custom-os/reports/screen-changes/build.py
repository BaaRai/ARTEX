from openpyxl import Workbook
from openpyxl.drawing.image import Image
from openpyxl.styles import Font,PatternFill,Alignment,Border,Side
from openpyxl.worksheet.datavalidation import DataValidation
from openpyxl.worksheet.properties import PageSetupProperties
from PIL import Image as P
import os
HERE=os.path.dirname(os.path.abspath(__file__)); SRC=os.path.join(HERE,"images")+os.sep; XLSX=os.path.join(HERE,"Spectranox-OS-screen-changes.xlsx")
S=[(12,"Updates","Settings: Updates"),(13,"Privacy","Settings: Privacy and feedback (Diagnostics)"),(14,"Remote control","Settings: Privacy and feedback (Remote control)"),
(15,"Send feedback","Settings: Privacy and feedback (Send feedback)"),(16,"About","Settings: About"),(18,"AI terminal","Spectranox Security AI terminal"),
(19,"License","Settings: License and plans"),(20,"Plans and credits","Settings: Plans, credits and cloud"),(21,"AI settings","Settings: AI and model size"),
(22,"Code editor","Code editor with a knowledge file open"),(23,"About window","About Spectranox Security OS window"),
(24,"Website AI page","Website: Spectranox AI page (earlier version)"),(25,"Website menu","Website: portal side menu"),(26,"Apps menu and ARTEX","Applications menu with ARTEX open"),
(27,"Internet apps","Applications menu: Usual Applications, Internet"),(28,"Apps menu","Applications menu on the desktop")]
F=lambda **k:Font(name="Arial",**k)
head=PatternFill("solid",fgColor="1F3864"); inp=PatternFill("solid",fgColor="FFFBE6"); ln=Side(style="thin",color="BFC7D5"); box=Border(ln,ln,ln,ln)
wrap=Alignment(wrap_text=True,vertical="top"); mid=Alignment(vertical="center",wrap_text=True); cen=Alignment(horizontal="center",vertical="center")
R0,NMIN=5,30
def build(data=None):
    """data: {picture number: [{"text","priority"}]}; writes the Excel file."""
    data=data or {}
    size={}; wb=Workbook(); ix=wb.active; ix.title="All screens"
    def hdr(ws,r,c0,names):
        for i,n in enumerate(names):
            c=ws.cell(r,c0+i,n); c.font=F(bold=True,color="FFFFFF",size=11); c.fill=head; c.alignment=cen; c.border=box
    for k,(n,tab,title) in enumerate(S,1):
        rows=data.get(str(n),[]); N=max(NMIN,len(rows)+10); size[k]=N
        ws=wb.create_sheet(f"{k}. {tab}"); ws.sheet_view.showGridLines=False
        for col,w in zip("ABCDEF",(2,118,2,5,58,14)): ws.column_dimensions[col].width=w
        ws["B1"]=f"{k}. {title}"; ws["B1"].font=F(bold=True,size=15); ws.row_dimensions[1].height=26; ws["B1"].alignment=mid
        ws["B2"]="Write your changes in the yellow cells, one change per row."; ws["B2"].font=F(size=10,color="595959")
        ws["E1"]="Back to all screens"; ws["E1"].hyperlink="#'All screens'!A1"; ws["E1"].font=F(size=10,color="0563C1",underline="single"); ws["E1"].alignment=mid
        hdr(ws,R0-1,4,["No.","Change you want","Priority"])
        for i in range(N):
            r=R0+i; ws.row_dimensions[r].height=32
            a,b,c=(ws.cell(r,x) for x in (4,5,6)); a.value=i+1; a.font=F(size=10,color="595959"); a.alignment=cen
            if i<len(rows): b.value=rows[i]["text"]; b.data_type="s"; c.value=rows[i]["priority"] or None
            for x in (b,c): x.fill=inp; x.font=F(size=11)
            b.alignment=wrap; c.alignment=cen
            for x in (a,b,c): x.border=box
        dv=DataValidation(type="list",formula1='"High,Medium,Low"',allow_blank=True); ws.add_data_validation(dv); dv.add(f"F{R0}:F{R0+N-1}")
        w,h=P.open(f"{SRC}{n}.png").size; im=Image(f"{SRC}{n}.png"); z=min(820/w,560/h,1); im.width=round(w*z); im.height=round(h*z); ws.add_image(im,f"B{R0-1}")
        ws.page_setup.orientation="landscape"; ws.page_setup.fitToHeight=1; ws.sheet_properties.pageSetUpPr=PageSetupProperties(fitToPage=True)
    ix.sheet_view.showGridLines=False
    for col,w in zip("ABCD",(6,58,20,40)): ix.column_dimensions[col].width=w
    ix["A1"]="Spectranox OS: changes for each screen"; ix["A1"].font=F(bold=True,size=16); ix.row_dimensions[1].height=28
    ix["A2"]="Click a screen name to open its sheet. Write in the yellow cells there. The count fills in by itself."; ix["A2"].font=F(size=10,color="595959")
    hdr(ix,4,1,["No.","Screen","Changes written"])
    for k,(n,tab,title) in enumerate(S,1):
        r=4+k; t=f"{k}. {tab}"; ix.row_dimensions[r].height=22
        for c,v in ((1,k),(2,title),(3,f"=COUNTA('{t}'!E{R0}:E{R0+size[k]-1})")):
            x=ix.cell(r,c,v); x.font=F(size=11); x.border=box; x.alignment=mid if c==2 else cen
        ix.cell(r,2).hyperlink=f"#'{t}'!E{R0}"; ix.cell(r,2).font=F(size=11,color="0563C1",underline="single")
    r=5+len(S); ix.cell(r,2,"Total").font=F(bold=True); t=ix.cell(r,3,f"=SUM(C5:C{r-1})"); t.font=F(bold=True); t.alignment=cen
    ix.cell(r+2,1,"Example of one row: \"Move the Check now button to the right side of the Last checked row\", priority High.").font=F(size=10,italic=True,color="595959")
    ix.freeze_panes="A5"
    tmp=XLSX+".tmp"; wb.save(tmp); os.replace(tmp,XLSX)
def read():
    """What is written in the Excel file, in the same shape."""
    from openpyxl import load_workbook
    wb=load_workbook(XLSX,read_only=False,data_only=True); out={}
    for k,(n,tab,title) in enumerate(S,1):
        if f"{k}. {tab}" not in wb.sheetnames: continue
        ws=wb[f"{k}. {tab}"]
        out[str(n)]=[{"text":str(a),"priority":p if p in ("High","Medium","Low") else ""} for a,p in ws.iter_rows(min_row=R0,min_col=5,max_col=6,values_only=True) if a not in (None,"")]
    return out
if __name__=="__main__": build(read() if os.path.exists(XLSX) else {})
