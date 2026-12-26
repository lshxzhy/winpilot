using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Automation;
using Windows.Graphics.Capture;
using Windows.Graphics.DirectX;
using Windows.Graphics.DirectX.Direct3D11;

internal partial class Observe {
    class UiaFilter {
        public string[] roles {get;set;}
        public string name_contains {get;set;}
        public string auto_id {get;set;}
        public bool shell_only {get;set;}
        public int? limit {get;set;}
    }
    class Query {
        public int v {get;set;}
        public string mode {get;set;}
        public long hwnd {get;set;}
        public long started {get;set;}
        public int pid {get;set;}
        public long[] before {get;set;}
        public Target target {get;set;}
        public bool focused_element {get;set;}
        public bool selected_text {get;set;}
        public bool document_text {get;set;}
        public bool owned_popups {get;set;}
        public string uia_view {get;set;}
        public UiaFilter uia_filter {get;set;}
        public int max_depth {get;set;}
        public int[] region {get;set;}
        public long since {get;set;}
        internal int frames=1,warmup,maxDim=1280;
        public bool frozen {get;set;}
        internal bool inspect,preview,adaptive;
        internal string output;
        internal AutomationElement root;
    }

    const int FocusMaxBytes=4096;
    const int FindMaxBytes=8192;
    const int FindDefaultLimit=6;
    const int FindMaxLimit=16;
    static readonly System.Web.Script.Serialization.JavaScriptSerializer SizeJson=
        new System.Web.Script.Serialization.JavaScriptSerializer {MaxJsonLength=1048576};
    [DllImport("user32")] static extern int GetWindowThreadProcessId(IntPtr w,out int pid);
    static readonly Condition Password=new PropertyCondition(AutomationElement.IsPasswordProperty,true);
    static void Privacy(Query q) {
        if(q.frozen) throw new InvalidOperationException("SENSITIVE");
        if(q.target.PasswordStyle) throw new InvalidOperationException("SENSITIVE");
        if(q.root==null) q.root=AutomationElement.FromHandle(q.target.Handle);
        if(q.mode=="uia") {
            // A shallow tree may not reach the focused logical field. Check it
            // independently, but never fetch a password peer's labels or text.
            var t=q.target;
            if(t.focus!=0) BoundTree.CheckMask(new IntPtr(t.focus),20);
            var focused=Target.GetForegroundWindow()==t.Handle ? AutomationElement.FocusedElement :
                q.root.FindFirst(TreeScope.Subtree,
                    new PropertyCondition(AutomationElement.HasKeyboardFocusProperty,true));
            if(focused!=null && focused.Current.ProcessId==t.pid &&
               t.LocalControl(focused.Current.NativeWindowHandle)) BoundTree.Check(t,focused,false);
            return;
        }
        if(q.root.FindFirst(TreeScope.Subtree,Password)!=null)
            throw new InvalidOperationException("SENSITIVE");
    }
    static readonly List<object> nodes=new List<object>();
    static string Preview(AutomationElement el,ControlType kind) {
        if(kind!=ControlType.Edit && kind!=ControlType.Document) return null;
        object pat;
        if(el.TryGetCurrentPattern(ValuePattern.Pattern,out pat) && !el.Current.IsPassword) {
            string value=((ValuePattern)pat).Current.Value;
            if(value!=null) return value.Substring(0,Math.Min(128,value.Length));
        }
        if(kind==ControlType.Document && el.TryGetCurrentPattern(TextPattern.Pattern,out pat) &&
           !el.Current.IsPassword)
            return ((TextPattern)pat).DocumentRange.GetText(128).TrimEnd('\r','\n');
        return null;
    }
    static void Walk(AutomationElement el,int depth,Query q,int parent) {
        if (nodes.Count>=128) return;
        int index=nodes.Count;
        var item=el.Cached;
        if(BoundTree.PrivatePeer(q.target,el)) return;
        var rect=item.IsOffscreen?null:BoundTree.PhysicalRect(item.BoundingRectangle);
        if(Wire.Lines) {
            bool hidden=BoundTree.FileEntry(q.target,el);
            var node=new Dictionary<string,object> {
                {"name",hidden?"":el.Current.Name},{"auto_id",hidden?"":el.Current.AutomationId},{"control_type",item.ControlType.ProgrammaticName},
                {"rect",rect},{"focused",item.HasKeyboardFocus}
            };
            if(q.preview) node["value_preview"]=Preview(el,item.ControlType);
            nodes.Add(node);
        } else nodes.Add(new {index,parent,depth,role=item.ControlType.ProgrammaticName,enabled=item.IsEnabled,
            password=false,hwnd=item.NativeWindowHandle,rect});
        if (depth>=q.max_depth) return;
        var walk=TreeWalker.ControlViewWalker;
        for (var child=walk.GetFirstChild(el,CacheRequest.Current);child!=null && nodes.Count<128;
             child=walk.GetNextSibling(child,CacheRequest.Current)) Walk(child,depth+1,q,index);
    }
    static object ModalCandidates(Query q) {
        var parent=Target.Bind(q.hwnd);
        if(parent.pid!=q.pid || parent.started!=q.started || q.before==null)
            throw new InvalidOperationException("TARGET_CHANGED");
        parent.CheckPolicy();
        var prior=new HashSet<long>(q.before);
        var related=new List<IntPtr>();
        var rows=new List<object>();
        if(!Target.EnumWindows(delegate(IntPtr w,IntPtr unused) {
            if(parent.DialogDistance(w)>0) related.Add(w);
            return true;
        },IntPtr.Zero)) throw new InvalidOperationException("WINDOW_UNAVAILABLE");
        Target unique=null;
        string edit=null,confirm=null;
        foreach(var w in related) {
            if(prior.Contains(w.ToInt64())) continue;
            var child=Target.Bind(w.ToInt64());
            if(child.pid==parent.pid) continue;
            int hops=parent.DialogDistance(w);
            if(hops==0) throw new InvalidOperationException("TARGET_CHANGED");
            rows.Add(new {child.hwnd,child.pid,start_ticks=child.started,hops});
            if(related.Count!=1 || parent.Enabled || !child.Enabled || child.Elevated ||
               Target.GetForegroundWindow()!=w) continue;
            child.CheckScopedPrivacy();
            foreach(var node in BoundTree.Walk(child,delegate {child.VerifyFast();})) {
                if(!node.enabled || node.rect==null) continue;
                var control=new IntPtr((long)(uint)node.element.Cached.NativeWindowHandle);
                if(control==IntPtr.Zero) continue;
                if(node.role=="ControlType.Edit" && control.ToInt64()==child.focus && Target.PlainEdit(control))
                    edit=node.reference;
                if(node.role=="ControlType.Button" && control==Target.GetDlgItem(child.Handle,1) &&
                   node.autoId=="1" && node.element.Current.ClassName=="Button") confirm=node.reference;
            }
            child.Verify();
            child.CheckPolicy();
            if(!parent.Enabled && parent.DialogDistance(w)==hops && Target.GetForegroundWindow()==w)
                unique=child;
        }
        parent.VerifyFast();
        parent.CheckPolicy();
        return new {ok=true,candidates=rows,eligible=unique!=null && !parent.Enabled,
            ready=unique==null?null:new {unique.identity,edit,confirm}};
    }
    static List<object> Popups(Target owner) {
        var items=new List<object>();
        var candidates=new List<IntPtr>();
        if(!Target.EnumWindows(delegate(IntPtr w,IntPtr unused) {
            if(owner.OwnsPopup(w)) candidates.Add(w);
            return true;
        },IntPtr.Zero)) throw new InvalidOperationException("POPUP_ENUM");
        if(candidates.Count>16) throw new InvalidOperationException("POPUP_LIMIT");
        foreach(var w in candidates) {
            owner.VerifyFast();
            if(!owner.OwnsPopup(w)) throw new InvalidOperationException("TARGET_CHANGED");
            var t=Target.Bind(w.ToInt64());
            if(t.pid!=owner.pid || t.started!=owner.started || !owner.OwnsPopup(w))
                throw new InvalidOperationException("TARGET_CHANGED");
            t.CheckPolicy();
            if(t.PasswordStyle) throw new InvalidOperationException("SENSITIVE");
            var tree=new List<object>();
            bool truncated=false;
            foreach(var node in BoundTree.Walk(t,delegate {
                if(!owner.OwnsPopup(w)) throw new InvalidOperationException("TARGET_CHANGED");
            })) {
                if(tree.Count==12) {truncated=true;break;}
                tree.Add(new {node.role,node.name,node.depth,node.enabled,node.rect});
            }
            t.Verify();
            t.CheckPolicy();
            if(!owner.OwnsPopup(w)) throw new InvalidOperationException("TARGET_CHANGED");
            items.Add(new {t.hwnd,t.pid,owner=owner.hwnd,class_name=t.ClassName,bounds=t.Bounds,nodes=tree,truncated});
        }
        return items;
    }
    static int JsonByteCount(object obj) {
        return System.Text.Encoding.UTF8.GetByteCount(SizeJson.Serialize(obj));
    }
    static bool TryAncestorDepth(Target t,AutomationElement el,out int depth) {
        depth=0;
        if(el==null) return false;
        var walker=TreeWalker.ControlViewWalker;
        var cache=BoundTree.Identity();
        AutomationElement cur;
        try {cur=el.GetUpdatedCache(cache);}
        catch {return false;}
        for(int hops=0;hops<64 && cur!=null;hops++) {
            t.VerifyFast();
            var c=cur.Cached;
            if(c.ProcessId!=t.pid || !t.LocalControl(c.NativeWindowHandle)) return false;
            BoundTree.Describe(t,cur,hops,-1,true);
            if((long)(uint)c.NativeWindowHandle==t.hwnd) {
                depth=hops;
                return true;
            }
            try {cur=walker.GetParent(cur,cache);}
            catch {return false;}
        }
        return false;
    }
    static BoundTree.Item ResolveFocused(Target t,AutomationElement root) {
        AutomationElement cand=null;
        int depth=0;
        bool fromGuiFocus=false;
        try {
            var focused=AutomationElement.FocusedElement;
            if(focused!=null && TryAncestorDepth(t,focused,out depth)) cand=focused;
        } catch(InvalidOperationException e) {
            if(e.Message=="SENSITIVE" || e.Message=="TARGET_CHANGED" || e.Message=="UIA_TIMEOUT" ||
               e.Message=="MANUAL_ONLY") throw;
        } catch {}
        if(cand==null && t.focus!=0 && t.focus!=t.hwnd && t.LocalControl((int)(uint)t.focus)) {
            try {
                var byHwnd=AutomationElement.FromHandle(new IntPtr(t.focus));
                if(byHwnd!=null && TryAncestorDepth(t,byHwnd,out depth)) {
                    cand=byHwnd;
                    fromGuiFocus=true;
                }
            } catch(InvalidOperationException e) {
                if(e.Message=="SENSITIVE" || e.Message=="TARGET_CHANGED" || e.Message=="UIA_TIMEOUT" ||
               e.Message=="MANUAL_ONLY") throw;
            } catch {}
        }
        if(cand==null) {
            try {
                var byProp=root.FindFirst(TreeScope.Subtree,
                    new PropertyCondition(AutomationElement.HasKeyboardFocusProperty,true));
                if(byProp!=null && TryAncestorDepth(t,byProp,out depth)) cand=byProp;
            } catch(InvalidOperationException e) {
                if(e.Message=="SENSITIVE" || e.Message=="TARGET_CHANGED" || e.Message=="UIA_TIMEOUT" ||
               e.Message=="MANUAL_ONLY") throw;
            } catch {}
        }
        if(cand==null) return null;
        var item=BoundTree.Describe(t,cand,depth,-1,false);
        if(fromGuiFocus && !item.focused) item.focused=true;
        return item;
    }
    static object SummaryObject(BoundTree.Item item,int maxNameChars) {
        if(item==null) return null;
        if(maxNameChars<0 || item.name==null || item.name.Length<=maxNameChars) return item.Summary();
        return new {id=item.key,uia_ref=item.reference,name=item.name.Substring(0,maxNameChars),
            role=item.role,auto_id=item.autoId,depth=item.depth,parent=item.parent,
            focused=item.focused,enabled=item.enabled,rect=item.rect};
    }
    static void FocusView(Query q) {
        if(q.uia_filter!=null) throw new InvalidOperationException("UIA_OPTIONS");
        var t=q.target;
        var root=t.CheckScopedPrivacy();
        var focus=ResolveFocused(t,root);
        string selection=null,text=null;
        bool truncated=false;
        if(q.selected_text && focus!=null) {
            BoundTree.Check(t,focus.element,false);
            object pattern;
            if(focus.element.TryGetCurrentPattern(TextPattern.Pattern,out pattern)) {
                var ranges=((TextPattern)pattern).GetSelection();
                if(ranges.Length>0) {
                    string raw=ranges[0].GetText(513);
                    if(raw!=null && raw.Length>512) {selection=raw.Substring(0,512);truncated=true;}
                    else selection=raw;
                }
                BoundTree.Check(t,focus.element,false);
            }
        }
        if(q.document_text && focus!=null &&
           (focus.role==ControlType.Document.ProgrammaticName || focus.role==ControlType.Edit.ProgrammaticName)) {
            BoundTree.Check(t,focus.element,false);
            object pattern;
            if(focus.element.TryGetCurrentPattern(TextPattern.Pattern,out pattern)) {
                string raw=((TextPattern)pattern).DocumentRange.GetText(513);
                if(raw!=null && raw.Length>512) {text=raw.Substring(0,512);truncated=true;}
                else text=raw;
            }
            BoundTree.Check(t,focus.element,false);
        }
        t.Verify();t.CheckPolicy();
        int nameCap=-1;
        object payload=null;
        for(int attempt=0;attempt<6;attempt++) {
            var summary=SummaryObject(focus,nameCap);
            var nodesOut=summary!=null?new object[]{summary}:new object[0];
            payload=new {ok=true,uia_view="focus",nodes=nodesOut,focused_element=summary,
                selected_text=selection,document_text=text,owned_popups=new object[0],truncated=truncated};
            if(JsonByteCount(payload)<=FocusMaxBytes) break;
            truncated=true;
            if(text!=null) {text=null;continue;}
            if(selection!=null) {selection=null;continue;}
            nameCap=nameCap<0?64:nameCap/2;
        }
        Wire.Send(payload);
    }
    static bool MatchesRole(string role,string[] roles) {
        if(roles==null || roles.Length==0) return true;
        for(int i=0;i<roles.Length;i++) {
            string want=roles[i];
            if(string.IsNullOrEmpty(want)) continue;
            if(string.Equals(role,want,StringComparison.OrdinalIgnoreCase)) return true;
            if(want.IndexOf('.')<0 &&
               string.Equals(role,"ControlType."+want,StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }
    static bool MatchesFilter(BoundTree.Item node,UiaFilter f) {
        if(f==null) return true;
        string aid=node.autoId;
        if(!string.IsNullOrEmpty(f.auto_id) && !string.Equals(aid,f.auto_id,StringComparison.Ordinal))
            return false;
        if(!string.IsNullOrEmpty(f.name_contains)) {
            string safeName=node.name;
            if(safeName.IndexOf(f.name_contains,StringComparison.OrdinalIgnoreCase)<0) return false;
        }
        return true;
    }
    static void FindView(Query q) {
        var f=q.uia_filter;
        int limit=FindDefaultLimit;
        if(f!=null) {
            if(f.limit.HasValue) {
                if(f.limit.Value<1 || f.limit.Value>FindMaxLimit) throw new InvalidOperationException("UIA_OPTIONS");
                limit=f.limit.Value;
            }
            if(f.roles!=null && f.roles.Length>16) throw new InvalidOperationException("UIA_OPTIONS");
        }
        var t=q.target;
        var root=t.CheckScopedPrivacy();
        var walker=TreeWalker.ControlViewWalker;
        var cache=BoundTree.Identity();
        var ancestors=new Stack<AutomationElement>();
        var rows=new List<object>();
        bool truncated=false;
        int visited=0;
        var el=root.GetUpdatedCache(cache);
        while(el!=null) {
            t.VerifyFast();
            var cur=el.Cached;
            if(cur.ProcessId==t.pid && t.LocalControl(cur.NativeWindowHandle) &&
               !BoundTree.PrivatePeer(t,el)) {
                visited++;
                if(visited>16384) throw new InvalidOperationException("UIA_LIMIT");
                // Check privacy even when the role cannot match. Skip labels,
                // runtime ids and reference hashes for those nodes.
                BoundTree.Item item=null;
                if(f==null || MatchesRole(cur.ControlType.ProgrammaticName,f.roles))
                    item=BoundTree.Describe(t,el,ancestors.Count,-1,true);
                else BoundTree.CheckCached(t,el,false);
                if(item!=null && item.reference!=null && MatchesFilter(item,f)) {
                    if(rows.Count>=limit) {truncated=true;break;}
                    if(!item.focused && t.focus!=t.hwnd && t.focus==(long)(uint)cur.NativeWindowHandle &&
                       t.IsClassicEdit) item.focused=true;
                    var summary=item.Summary();
                    rows.Add(summary);
                    var probe=new {ok=true,uia_view="find",nodes=rows,focused_element=(object)null,
                        selected_text=(string)null,document_text=(string)null,
                        owned_popups=new object[0],truncated=true};
                    if(JsonByteCount(probe)>FindMaxBytes) {
                        rows.RemoveAt(rows.Count-1);
                        truncated=true;
                        break;
                    }
                }
                bool shell=f!=null && f.shell_only && cur.ControlType==ControlType.Document;
                var child=shell?null:walker.GetFirstChild(el,cache);
                if(child!=null) {
                    ancestors.Push(el);
                    el=child;
                    continue;
                }
            } else if(ancestors.Count==0) throw new InvalidOperationException("TARGET_CHANGED");
            for(;;) {
                if(ancestors.Count==0) {el=null;break;}
                el=walker.GetNextSibling(el,cache);
                if(el!=null) break;
                el=ancestors.Pop();
            }
        }
        object focusSummary=null;
        if(q.focused_element) {
            var focus=ResolveFocused(t,root);
            if(focus!=null) {
                var candidate=focus.Summary();
                var probe=new {ok=true,uia_view="find",nodes=rows,focused_element=candidate,
                    selected_text=(string)null,document_text=(string)null,
                    owned_popups=new object[0],truncated=truncated};
                if(JsonByteCount(probe)<=FindMaxBytes) focusSummary=candidate;
                else truncated=true;
            }
        }
        t.Verify();t.CheckPolicy();
        Wire.Send(new {ok=true,uia_view="find",nodes=rows,focused_element=focusSummary,
            selected_text=(string)null,document_text=(string)null,
            owned_popups=new object[0],truncated=truncated});
    }
    static void Pages(Query q) {
        string view=string.IsNullOrEmpty(q.uia_view)?"full":q.uia_view;
        if(view=="focus") {FocusView(q);return;}
        if(view=="find") {FindView(q);return;}
        if(view!="full" || q.uia_filter!=null) throw new InvalidOperationException("UIA_OPTIONS");
        var t=q.target;
        t.CheckPolicy();
        var rows=new List<object>();
        BoundTree.Item focus=null,doc=null;
        foreach(var node in BoundTree.Walk(t,t.VerifyFast)) {
            // Background desktops may not expose HasKeyboardFocus. Only
            // accept the bound GUI thread's exact native edit in that case.
            if(!node.focused && t.focus!=t.hwnd && t.focus==(long)(uint)node.element.Cached.NativeWindowHandle &&
               t.IsClassicEdit) node.focused=true;
            rows.Add(node.Summary());
            if(node.focused) focus=node;
            if(doc==null && node.role==ControlType.Document.ProgrammaticName) doc=node;
        }
        string selection=null,text=null;
        if(q.selected_text && focus!=null) {
            BoundTree.Check(t,focus.element,false);
            object pattern;
            if(focus.element.TryGetCurrentPattern(TextPattern.Pattern,out pattern)) {
                var ranges=((TextPattern)pattern).GetSelection();
                if(ranges.Length>0) selection=ranges[0].GetText(4096);
                BoundTree.Check(t,focus.element,false);
            }
        }
        if(q.document_text) {
            var source=focus!=null && (focus.role==ControlType.Document.ProgrammaticName ||
                focus.role==ControlType.Edit.ProgrammaticName)?focus:doc;
            object pattern;
            if(source!=null) {
                BoundTree.Check(t,source.element,false);
                if(source.element.TryGetCurrentPattern(TextPattern.Pattern,out pattern))
                    text=((TextPattern)pattern).DocumentRange.GetText(16384);
                BoundTree.Check(t,source.element,false);
            }
        }
        var popups=q.owned_popups?Popups(t):new List<object>();
        // Commit only after the full scan, including post-read privacy checks.
        t.Verify();t.CheckPolicy();
        for(int offset=0;offset<rows.Count;offset+=96)
            Wire.Send(new {ok=true,more=true,nodes=rows.GetRange(offset,Math.Min(96,rows.Count-offset))});
        Wire.Send(new {ok=true,more=false,focused_element=q.focused_element && focus!=null?focus.Summary():null,
            selected_text=selection,document_text=text,owned_popups=popups});
    }
    static object Tree(Query q) {
        if (q.max_depth<0 || q.max_depth>4) throw new InvalidOperationException("DEPTH");
        var cache=new CacheRequest {TreeScope=TreeScope.Element};
        BoundTree.CacheNode(cache);
        cache.Add(AutomationElement.HasKeyboardFocusProperty);
        if(!q.inspect) {
            cache.Add(AutomationElement.IsEnabledProperty);
            cache.Add(AutomationElement.NativeWindowHandleProperty);
        } else {
            cache.Add(AutomationElement.ProcessIdProperty);
            cache.Add(AutomationElement.NativeWindowHandleProperty);
        }
        using(cache.Activate()) Walk(AutomationElement.FromHandle(q.target.Handle),0,q,-1);
        return new {ok=true,self_elevated=Target.SelfElevated,nodes,truncated=nodes.Count==128,mta=Thread.CurrentThread.GetApartmentState().ToString()};
    }

    [ComImport,Guid("3628E81B-3CAC-4C60-B7F4-23CE0E0C3356"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface CaptureInterop {
        IntPtr CreateForWindow(IntPtr window,ref Guid iid);
    }
    [ComImport,Guid("A9B3D012-3DF2-4EE3-B8D1-8695F457D3C1"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IDirect3DDxgiInterfaceAccess {
        [PreserveSig] int GetInterface(ref Guid iid,out IntPtr result);
    }
    [DllImport("d3d11.dll")] static extern int D3D11CreateDevice(IntPtr adapter,int driver,IntPtr software,int flags,
        IntPtr levels,int count,int sdk,out IntPtr device,out int level,out IntPtr context);
    [DllImport("d3d11.dll")] static extern int CreateDirect3D11DeviceFromDXGIDevice(IntPtr dxgi,out IntPtr dev);
    // One immediate context and one CPU-readable texture per capture session.
    sealed class Readback : IDisposable {
        [StructLayout(LayoutKind.Sequential)]
        struct TextureDesc {
            internal int width,height,mips,arraySize,format,samples,quality,usage,bind,cpuAccess,misc;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct Mapped {internal IntPtr data; internal int rowPitch,depthPitch;}
        delegate int CreateTexture2D(IntPtr device,ref TextureDesc desc,IntPtr initial,out IntPtr texture);
        delegate void CopyResource(IntPtr ctx,IntPtr dest,IntPtr source);
        delegate int Map(IntPtr ctx,IntPtr resource,int index,int type,int flags,out Mapped mapped);
        delegate void Unmap(IntPtr ctx,IntPtr resource,int index);
        static Delegate Method(IntPtr obj,int slot,Type type) {
            var address=Marshal.ReadIntPtr(Marshal.ReadIntPtr(obj),slot*IntPtr.Size);
            return Marshal.GetDelegateForFunctionPointer(address,type);
        }
        IntPtr device,context,staging;
        readonly CopyResource copy;
        readonly Map map;
        readonly Unmap unmap;
        Guid textureId=new Guid("6F15AAF2-D208-4E89-9AB4-489535D34F9C");
        internal Readback(int width,int height) {
            try {
                int level;
                Marshal.ThrowExceptionForHR(D3D11CreateDevice(IntPtr.Zero,1,IntPtr.Zero,32,IntPtr.Zero,0,7,
                    out device,out level,out context));
                // ID3D11Device::CreateTexture2D and ID3D11DeviceContext methods, including IUnknown.
                var create=(CreateTexture2D)Method(device,5,typeof(CreateTexture2D));
                map=(Map)Method(context,14,typeof(Map));
                unmap=(Unmap)Method(context,15,typeof(Unmap));
                copy=(CopyResource)Method(context,47,typeof(CopyResource));
                const int D3D11_USAGE_STAGING=3,D3D11_CPU_ACCESS_READ=0x20000;
                var desc=new TextureDesc {width=width,height=height,mips=1,arraySize=1,samples=1,
                    format=(int)DirectXPixelFormat.B8G8R8A8UIntNormalized,
                    usage=D3D11_USAGE_STAGING,cpuAccess=D3D11_CPU_ACCESS_READ};
                Marshal.ThrowExceptionForHR(create(device,ref desc,IntPtr.Zero,out staging));
            } catch {Dispose();throw;}
        }
        internal IDirect3DDevice Device() {
            IntPtr dxgi,rt;
            var iid=new Guid("54EC77FA-1377-44E6-8C32-88FD5F44C84C");
            Marshal.ThrowExceptionForHR(Marshal.QueryInterface(device,ref iid,out dxgi));
            try {
                Marshal.ThrowExceptionForHR(CreateDirect3D11DeviceFromDXGIDevice(dxgi,out rt));
                try { return (IDirect3DDevice)Marshal.GetObjectForIUnknown(rt); }
                finally {Marshal.Release(rt);}
            } finally {Marshal.Release(dxgi);}
        }
        internal void Read(IDirect3DSurface surface,ImageData image) {
            IntPtr source;
            Marshal.ThrowExceptionForHR(((IDirect3DDxgiInterfaceAccess)surface).GetInterface(ref textureId,out source));
            try {copy(context,staging,source);}
            finally {Marshal.Release(source);}
            const int D3D11_MAP_READ=1;
            Mapped pixels;
            Marshal.ThrowExceptionForHR(map(context,staging,0,D3D11_MAP_READ,0,out pixels));
            try {
                int stride=image.w*4;
                if(pixels.data==IntPtr.Zero || pixels.rowPitch<stride) throw new InvalidOperationException("FRAME_SIZE");
                if(pixels.rowPitch==stride) Marshal.Copy(pixels.data,image.data,0,image.data.Length);
                else for(int y=0;y<image.h;y++)
                    Marshal.Copy(IntPtr.Add(pixels.data,checked(y*pixels.rowPitch)),image.data,y*stride,stride);
            } finally {unmap(context,staging,0);}
        }
        public void Dispose() {
            if(staging!=IntPtr.Zero) {Marshal.Release(staging); staging=IntPtr.Zero;}
            if(context!=IntPtr.Zero) {Marshal.Release(context); context=IntPtr.Zero;}
            if(device!=IntPtr.Zero) {Marshal.Release(device); device=IntPtr.Zero;}
        }
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Rect {public int x,y,right,bottom;}
    [DllImport("dwmapi")] static extern int DwmGetWindowAttribute(IntPtr w,int flag,out Rect r,int size);
    static long To100ns(long counter) {
        long frequency=System.Diagnostics.Stopwatch.Frequency;
        return checked(counter/frequency*TimeSpan.TicksPerSecond +
            (counter%frequency)*TimeSpan.TicksPerSecond/frequency);
    }
    static int BrightPixels(byte[] pixels,int limit) {
        int n=0;
        for(int i=0;i<pixels.Length;i+=4)
            if(pixels[i]>8 || pixels[i+1]>8 || pixels[i+2]>8) {
                if(++n>=limit) return n;
            }
        return n;
    }
    sealed class ImageData {
        internal int w,h,bright;
        internal Rect ext;
        internal long time,captureStart;
        internal byte[] data,crop;
        internal string source,hash;
        internal ImageData(int width,int height,Rect bounds,string method,Query q) {
            w=width;h=height;ext=bounds;source=method;
            if(w<1 || h<1 || (long)w*h>33000000) throw new InvalidOperationException("FRAME_SIZE");
            data=new byte[w*h*4];
            var r=q.region;
            if(r==null) return;
            if(r.Length!=4 || r[0]<0 || r[1]<0 || r[2]<=0 || r[3]<=0 || r[0]>w-r[2] || r[1]>h-r[3] ||
               (!q.inspect && (long)r[2]*r[3]>180000)) throw new InvalidOperationException("REGION");
            crop=new byte[4*r[2]*r[3]];
        }
        internal void Analyze(Query q) {
            bright=BrightPixels(data,q.inspect?16:int.MaxValue);
            if(bright<16) throw new InvalidOperationException(source=="printwindow"?"PRINT_BLACK_FRAME":"BLACK_FRAME");
            var r=q.region;
            if(crop!=null)
                for(int y=0;y<r[3];y++) Buffer.BlockCopy(data,4*((y+r[1])*w+r[0]),crop,4*y*r[2],4*r[2]);
            hash=Wire.Digest(crop??data);
        }
        internal double Save(Query q) {
            if(q.output==null) return 1;
            int width=crop==null?w:q.region[2],height=crop==null?h:q.region[3];
            double scale=Math.Min(1.0,(double)q.maxDim/Math.Max(width,height));
            var handle=GCHandle.Alloc(crop??data,GCHandleType.Pinned);
            try {
                using(var src=new Bitmap(width,height,width*4,PixelFormat.Format32bppRgb,handle.AddrOfPinnedObject()))
                using(var dest=new Bitmap(Math.Max(1,(int)Math.Round(width*scale)),Math.Max(1,(int)Math.Round(height*scale))))
                using(var g=Graphics.FromImage(dest))
                using(var bytes=new MemoryStream()) {
                    g.DrawImage(src,0,0,dest.Width,dest.Height);
                    dest.Save(bytes,ImageFormat.Png);
                    // Only the pipe preview can switch codecs. Reuse the exact scaled bitmap.
                    if(q.adaptive && bytes.Length>650000) {
                        var jpeg=Array.Find(ImageCodecInfo.GetImageEncoders(),c=>c.FormatID==ImageFormat.Jpeg.Guid);
                        foreach(long quality in new long[]{82,65}) {
                            bytes.SetLength(0);
                            using(var options=new EncoderParameters(1)) {
                                options.Param[0]=new EncoderParameter(Encoder.Quality,quality);
                                dest.Save(bytes,jpeg,options);
                            }
                            if(bytes.Length<=650000) break;
                        }
                        if(bytes.Length>650000) throw new InvalidOperationException("FRAME_UNAVAILABLE");
                    }
                    Privacy(q);
                    q.target.Verify();
                    // Replace the directory entry, never truncate through a link.
                    string temp=q.output+"."+Guid.NewGuid().ToString("N")+".tmp";
                    using(var file=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None))
                        bytes.WriteTo(file);
                    try {
                        if(File.Exists(q.output)) {
                            if((File.GetAttributes(q.output)&FileAttributes.ReparsePoint)!=0)
                                throw new InvalidOperationException("LOCAL_PNG");
                            File.Replace(temp,q.output,null);
                        } else File.Move(temp,q.output);
                    } finally {File.Delete(temp);}
                }
            } finally {handle.Free();}
            return scale;
        }
        internal object Legacy(Query q) {
            return new {ok=true,self_elevated=Target.SelfElevated,source=source.ToUpperInvariant(),source_100ns=time,width=w,height=h,stride=w*4,bright,
                screen=ext,client=q.target.client,dpi=q.target.dpi,sha256=crop==null?hash:Wire.Digest(data),region=q.region,
                region_sha256=crop==null?null:hash,region_bright=crop==null?(int?)null:BrightPixels(crop,int.MaxValue),
                bgra=crop==null?null:Convert.ToBase64String(crop)};
        }
    }

    // The frame pool exists only for the bounded observation request. No
    // background capture across an authorization or freeze boundary.
    static ImageData Wgc(Query q,List<object> samples) {
        bool raised=Timing.timeBeginPeriod(1)==0;
        try {return ReadFrames(q,samples);}
        finally {if(raised) Timing.timeEndPeriod(1);}
    }
    static Direct3D11CaptureFrame NextFrame(Direct3D11CaptureFramePool pool,AutoResetEvent arrived,long start) {
        // Notifications can coalesce or refer to a frame already consumed.
        // Check the queue first, and keep one deadline even across stale frames.
        long remaining;
        while((remaining=Wire.Ms(1600)-(Wire.Now-start))>0) {
            var frame=pool.TryGetNextFrame();
            if(frame!=null) return frame;
            int remainingMs=(int)Math.Ceiling(remaining*1000.0/System.Diagnostics.Stopwatch.Frequency);
            if(!arrived.WaitOne(remainingMs)) break;
        }
        throw new InvalidOperationException("NO_NEW_FRAME");
    }
    static ImageData ReadFrames(Query q,List<object> samples) {
        if(!GraphicsCaptureSession.IsSupported()) throw new InvalidOperationException("WGC_UNAVAILABLE");
        var factory=(CaptureInterop)WindowsRuntimeMarshal.GetActivationFactory(typeof(GraphicsCaptureItem));
        var iid=new Guid("79C3F95B-31F7-4EC2-A464-632EF5D30760");
        IntPtr ptr=factory.CreateForWindow(q.target.Handle,ref iid);
        GraphicsCaptureItem item;
        try {item=(GraphicsCaptureItem)Marshal.GetObjectForIUnknown(ptr);}
        finally {Marshal.Release(ptr);}
        var size=item.Size;
        Rect ext;
        if(DwmGetWindowAttribute(q.target.Handle,9,out ext,16)!=0)
            throw new InvalidOperationException("NO_FRAME_TRANSFORM");
        var image=new ImageData(size.Width,size.Height,ext,"wgc",q);
        using(var readback=new Readback(image.w,image.h))
        using(var gpu=readback.Device())
        using(var arrived=new AutoResetEvent(false))
        using(var pool=Direct3D11CaptureFramePool.CreateFreeThreaded(gpu,DirectXPixelFormat.B8G8R8A8UIntNormalized,1,size))
        using(var session=pool.CreateCaptureSession(item)) {
            session.IsCursorCaptureEnabled=false;
            Windows.Foundation.TypedEventHandler<Direct3D11CaptureFramePool,object> onFrame=(s,a)=>{
                try {arrived.Set();}
                catch(ObjectDisposedException) {} // A callback was already in flight at shutdown.
            };
            pool.FrameArrived+=onFrame;
            try {
                long start=Wire.Now,threshold=Math.Max(q.since,To100ns(start));
                session.StartCapture();
                for(int i=-q.warmup;i<q.frames;) {
                    using(var frame=NextFrame(pool,arrived,start)) {
                        long acquired=To100ns(Wire.Now);
                        long time=frame.SystemRelativeTime.Ticks;
                        if(time<=threshold) continue;
                        if(frame.ContentSize.Width!=image.w || frame.ContentSize.Height!=image.h)
                            throw new InvalidOperationException("RESIZED");
                        threshold=image.time=time;
                        // WGC can deliver before the presentation timestamp. Keep
                        // the source clock intact and always count all CPU work.
                        image.captureStart=Math.Min(time,acquired);
                        using(var surface=frame.Surface) readback.Read(surface,image);
                    }
                    image.Analyze(q);
                    Privacy(q);
                    if(q.frames>1) q.target.VerifyFast();
                    else q.target.Verify();
                    start=Wire.Now;
                    if(i++>=0 && q.frames>1)
                        samples.Add(new {source_100ns=image.time,capture_ms=(To100ns(start)-image.captureStart)/10000.0,
                            region_sha256=image.hash});
                }
            } finally {pool.FrameArrived-=onFrame;}
        }
        return image;
    }
    [DllImport("user32")] static extern bool PrintWindow(IntPtr window,IntPtr dc,uint flags);
    static ImageData Print(Query q) {
        var r=q.target.bounds;
        var ext=new Rect{x=r.left,y=r.top,right=r.right,bottom=r.bottom};
        var image=new ImageData(r.right-r.left,r.bottom-r.top,ext,"printwindow",q);
        image.captureStart=image.time=To100ns(Wire.Now);
        if(image.time<=q.since) throw new InvalidOperationException("NO_NEW_FRAME");
        using(var bitmap=new Bitmap(image.w,image.h,PixelFormat.Format32bppRgb)) {
            using(var g=Graphics.FromImage(bitmap)) {
                var dc=g.GetHdc();
                try {
                    if(!PrintWindow(q.target.Handle,dc,2)) throw new InvalidOperationException("PRINT_FAILED");
                } finally {g.ReleaseHdc(dc);}
            }
            var bits=bitmap.LockBits(new Rectangle(0,0,image.w,image.h),ImageLockMode.ReadOnly,PixelFormat.Format32bppRgb);
            try {Marshal.Copy(bits.Scan0,image.data,0,image.data.Length);}
            finally {bitmap.UnlockBits(bits);}
        }
        image.Analyze(q);
        return image;
    }
    [DllImport("user32")] static extern bool IsWindowVisible(IntPtr child);
    [DllImport("user32")] static extern bool GetWindowRect(IntPtr child,out Rect rect);
    static int[] Content(IntPtr parent) { return null; }
    static object Capture(Query q) {
        var samples=new List<object>();
        ImageData image=null;
        if(!q.target.Layered) {
            try {image=Wgc(q,samples);}
            catch(InvalidOperationException e) {
                if(e.Message!="BLACK_FRAME" && e.Message!="WGC_UNAVAILABLE") throw;
            } catch(COMException) {}
        }
        if(image==null) {
            if(q.frames>1) throw new InvalidOperationException("WGC_REQUIRED");
            Privacy(q);q.target.Verify();
            image=Print(q);
        }
        Privacy(q);q.target.Verify();
        if(!q.inspect) return image.Legacy(q);
        double ms=(To100ns(Wire.Now)-image.captureStart)/10000.0;
        double scale=image.Save(q);
        var t=q.target;
        return new {ok=true,self_elevated=Target.SelfElevated,t.hwnd,t.pid,start_ticks=t.started,t.dpi,bounds=t.Bounds,client=t.Client,
            title=t.Title,focused=Target.GetForegroundWindow()==t.Handle,uia=nodes,region_sha256=image.hash,
            frame_path=q.output,frame_source=image.source,capture_scale=scale,capture_ms=ms,frozen_blocked=false,
            source_100ns=image.time,width=image.w,height=image.h,screen=image.ext,content_screen=(int[])null,samples};
    }
    static object Inspect(string[] args) {
        if(args[0]=="--list-windows") {
            var windows=new List<object>();
            Target.EnumWindows(delegate(IntPtr hwnd,IntPtr unused) {
                try {windows.Add(Target.Bind(hwnd.ToInt64(),true).Summary());} catch {}
                return true;
            },IntPtr.Zero);
            return windows;
        }
        if(args[0]=="--window-info") {
            long hwnd=Int64.Parse(Wire.Arg(args,"hwnd"));
            return new {ok=true,window=Target.Bind(hwnd,true).Summary()};
        }
        if(args[0]!="--inspect") throw new InvalidOperationException("MODE");
        string region=Wire.Arg(args,"region",""),path=Wire.Arg(args,"frame-out","");
        var q=new Query{inspect=true,target=Target.Bind(Int64.Parse(Wire.Arg(args,"hwnd"))),
            max_depth=Int32.Parse(Wire.Arg(args,"max-depth","4")),since=Int64.Parse(Wire.Arg(args,"since","0")),
            preview=Array.IndexOf(args,"--with-preview")>=0,
            frozen=Wire.Arg(args,"frozen","0")!="0",maxDim=Int32.Parse(Wire.Arg(args,"max-dim","1280")),
            region=region==""?null:Array.ConvertAll(region.Split(','),Int32.Parse),
            frames=Int32.Parse(Wire.Arg(args,"frames","1")),warmup=Int32.Parse(Wire.Arg(args,"warmup","0"))};
        if(q.since<0 || (q.since!=0 && Array.IndexOf(args,"--no-frame")>=0))
            throw new InvalidOperationException("SINCE");
        if(q.maxDim<1 || q.maxDim>8192 || q.frames<1 || q.frames>1000 || q.warmup<0 || q.warmup>60)
            throw new InvalidOperationException("LIMIT");
        if(path!="") {
            q.output=Path.GetFullPath(path);
            q.adaptive=q.output.EndsWith(".preview",StringComparison.OrdinalIgnoreCase);
            if(q.output.StartsWith(@"\\") || (!q.adaptive && !q.output.EndsWith(".png",StringComparison.OrdinalIgnoreCase)) ||
               q.output.IndexOf(':',2)>=0) throw new InvalidOperationException("LOCAL_PNG");
        }
        if(Array.IndexOf(args,"--no-frame")>=0) q.mode="uia";
        Privacy(q);
        // Skip enumeration only. The password and freeze checks remain mandatory.
        if(Array.IndexOf(args,"--no-uia")<0) Tree(q);
        Privacy(q);
        q.target.Verify();
        if(Array.IndexOf(args,"--no-frame")>=0) {
            var t=q.target;
            return new {ok=true,self_elevated=Target.SelfElevated,t.hwnd,t.pid,start_ticks=t.started,t.dpi,bounds=t.Bounds,client=t.Client,
                title=t.Title,focused=Target.GetForegroundWindow()==t.Handle,uia=nodes,
                frame_source="none",region_sha256=(string)null,frame_path=(string)null,
                capture_scale=1.0,capture_ms=0.0,frozen_blocked=false};
        }
        return Capture(q);
    }
    [MTAThread] static void Main(string[] args) {
        Timing.DisableTimerThrottling();
        Target.SetProcessDpiAwarenessContext(new IntPtr(-4));
        if(args.Length>0 && args[0]=="--serve") {
            Wire.Serve<Query>(args,Run);
            return;
        }
        Wire.Lines=args.Length>0 && args[0]!="--framed";
        if(Wire.Lines && args[0]=="--daemon") {
            try {Daemon(args);} catch(Exception e) {Wire.Error(e);}
            return;
        }
        Run(Wire.Lines?args:null,null);
    }
    static void Run(string[] args,Query q) {
        Wire.Lines=args!=null;
        try {
            if(Wire.Lines) {Wire.Send(Inspect(args));return;}
            if(q==null) q=Wire.Read<Query>();
            if(q.v!=1) throw new InvalidOperationException("VERSION");
            if(q.mode=="bind" || q.mode=="bind_activation") {
                var bound=q.mode=="bind_activation"?Target.BindActivation(q.hwnd):Target.Bind(q.hwnd);
                Wire.Send(new {ok=true,self_elevated=Target.SelfElevated,target=bound});
                return;
            }
            if(q.mode=="modal_candidates") {Wire.Send(ModalCandidates(q));return;}
            var current=q.target.Verify();
            if(q.mode=="uia_page" || q.mode=="uia_continue") {
                q.target=current;
                current.CheckPolicy();
                if(q.frozen || current.PasswordStyle) throw new InvalidOperationException("SENSITIVE");
                // The legacy Privacy() scans the whole projected subtree. For
                // V7 the scoped walk checks each node after ownership pruning.
                if(q.mode=="uia_page") Pages(q);
                else Wire.Send(new {ok=true});
                return;
            }
            Privacy(q);
            object result;
            switch(q.mode) {
                case "uia": result=Tree(q); break;
                case "frame": result=Capture(q); break;
                default: throw new InvalidOperationException("MODE");
            }
            q.target.Verify();
            Privacy(q);
            Wire.Send(result);
        } catch(Exception e) {
            if(e.Message=="PRINT_BLACK_FRAME")
                Wire.Send(new {ok=false,code="BLACK_FRAME",attempted_source="printwindow",frame_source="none"});
            else if(e.Message=="SENSITIVE")
                Wire.Send(new {ok=false,code="SENSITIVE",status="SENSITIVE",value_preview=(string)null,
                    frame_source="none",frame_path=(string)null,uia=new object[0],frozen_blocked=true});
            else Wire.Error(e);
        } finally {nodes.Clear();}
    }
}
