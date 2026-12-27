using System;
using System.Diagnostics;
using System.IO;
using System.Collections.Generic;
using System.Windows.Automation;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;

[assembly: System.Reflection.AssemblyVersion("2.0.0.0")]
internal static class Timing {
    [StructLayout(LayoutKind.Sequential)]
    struct PowerThrottling {internal uint Version,ControlMask,StateMask;}
    [DllImport("kernel32")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32")] static extern bool SetProcessInformation(IntPtr process,int infoClass,
        ref PowerThrottling state,int size);
    [DllImport("winmm")] internal static extern uint timeBeginPeriod(uint ms);
    [DllImport("winmm")] internal static extern uint timeEndPeriod(uint ms);

    internal static void DisableTimerThrottling() {
        const int ProcessPowerThrottling=4;
        const uint IGNORE_TIMER_RESOLUTION=4;
        var state=new PowerThrottling {Version=1,ControlMask=IGNORE_TIMER_RESOLUTION,StateMask=0};
        // Windows 11 may ignore a windowless worker's timer request. Older
        // systems can reject the flag or lack SetProcessInformation entirely.
        try {SetProcessInformation(GetCurrentProcess(),ProcessPowerThrottling,ref state,12);}
        catch(EntryPointNotFoundException) {}
    }
}

internal static class Wire {
    internal static readonly Stream In = Console.OpenStandardInput();
    static readonly Stream Out = Console.OpenStandardOutput();
    static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = 1048576 };
    internal static bool Lines=false;
    [DllImport("kernel32")] static extern IntPtr GetStdHandle(int which);
    [DllImport("kernel32",SetLastError=true)]
    static extern bool SetHandleInformation(IntPtr handle,uint mask,uint flags);
    internal static void ProtectStandardHandles() {
        const uint HANDLE_FLAG_INHERIT=1;
        foreach(int which in new[]{-10,-11,-12}) {
            var handle=GetStdHandle(which);
            if(handle!=IntPtr.Zero && handle!=new IntPtr(-1) &&
               !SetHandleInformation(handle,HANDLE_FLAG_INHERIT,0))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        }
    }
    // --serve uses JSONL even for the binary CLI's query shape. Keep Lines
    // separate: Observe uses it to choose the (different) inspect projection.
    sealed class Request<T> {
        public string id {get;set;}
        public string cmd {get;set;}
        public string[] args {get;set;}
        public T body {get;set;}
    }
    static BufferedStream input;
    static string requestId;
    static T Line<T>(int limit) {
        var stream=input??In;
        var b=new MemoryStream();
        int c;
        while((c=stream.ReadByte())!=-1 && c!=10) {
            if(input==null && b.Length>=limit) throw new InvalidOperationException("FRAME_SIZE");
            if(b.Length<=limit) b.WriteByte((byte)c);
        }
        if(input!=null && c==-1 && b.Length==0) throw new EndOfStreamException();
        if(b.Length>limit) throw new InvalidOperationException("FRAME_SIZE");
        return Json.Deserialize<T>(new UTF8Encoding(false,true).GetString(b.ToArray()));
    }
    internal static T Command<T>() {return Line<T>(65536);}
    internal static void Serve<T>(string[] args,Action<string[],T> run) where T:class {
        // A job killing descendants would also kill Watchdog's recovery
        // panel. Watch just our coordinator, including while UIA is blocked.
        if(args.Length==2) {
            Process parent;
            try {parent=Process.GetProcessById(Int32.Parse(args[1]));}
            catch(ArgumentException) {return;}
            new System.Threading.Thread(delegate() {
                try {parent.WaitForExit();}
                finally {Process.GetCurrentProcess().Kill();}
            }) {IsBackground=true}.Start();
        }
        input=new BufferedStream(In);
        for(;;) {
            requestId=null;
            try {
                var r=Line<Request<T>>(65536+256);
                if(r==null) throw new InvalidOperationException("REQUEST");
                if(r.cmd=="shutdown") return;
                if(r.id!=null && r.id.Length>64) throw new InvalidOperationException("REQUEST");
                requestId=r.id;
                if(r.cmd!=null || (r.body==null)==(r.args==null) ||
                   (r.args!=null && r.args.Length==0)) throw new InvalidOperationException("REQUEST");
                run(r.args,r.body);
            } catch(IOException) {return;}
            catch(Exception e) {Error(e);}
        }
    }
    internal static string Arg(string[] args,string key,string fallback=null) {
        int i=Array.IndexOf(args,"--"+key);
        if(i<0 && fallback!=null) return fallback;
        if(i<0 || i+1>=args.Length || Array.LastIndexOf(args,"--"+key)!=i)
            throw new InvalidOperationException("ARGUMENT");
        return args[i+1];
    }
    internal static void Write(Stream stream,object obj) {
        var data=Encoding.UTF8.GetBytes(Json.Serialize(obj));
        var w=new BinaryWriter(stream);
        w.Write(data.Length);
        w.Write(data);
        w.Flush();
    }
    internal static T Receive<T>(Stream stream) {
        var r=new BinaryReader(stream);
        int n=r.ReadInt32();
        if(n<2 || n>1048576) throw new InvalidOperationException("FRAME_SIZE");
        byte[] data=r.ReadBytes(n);
        if(data.Length!=n) throw new EndOfStreamException();
        return Json.Deserialize<T>(Encoding.UTF8.GetString(data));
    }
    internal static string ReadFrame() {
        var reader = new BinaryReader(In);
        int length = reader.ReadInt32();
        if (length < 2 || length > 65536) throw new InvalidDataException("FRAME_SIZE");
        byte[] bytes = reader.ReadBytes(length);
        if (bytes.Length != length) throw new EndOfStreamException();
        return new UTF8Encoding(false,true).GetString(bytes);
    }
    internal static T Read<T>() {return Json.Deserialize<T>(ReadFrame());}
    internal static void Send(object obj) {
        var json=Json.Serialize(obj);
        int length=Encoding.UTF8.GetByteCount(json);
        if (length>1048576) throw new InvalidOperationException("REPLY_LIMIT");
        var writer = new BinaryWriter(Out);
        if(input!=null) json="{\"id\":"+Json.Serialize(requestId)+",\"result\":"+json+"}\n";
        else if(Lines) json+="\n";
        else writer.Write(length);
        writer.Write(Encoding.UTF8.GetBytes(json));
        writer.Flush();
    }
    internal static string ErrorCode(Exception e) {
        return e is InvalidOperationException &&
            System.Text.RegularExpressions.Regex.IsMatch(e.Message,@"\A[A-Z_]{2,64}\z")
                ? e.Message : e.GetType().Name;
    }
    internal static void Error(Exception e) {
        string code=ErrorCode(e);
        try { Send(new { ok=false, code=code, hr=e.HResult.ToString("X8") }); }
        catch(IOException) {}
    }
    internal static long Now { get {return Stopwatch.GetTimestamp();} }
    internal static long Ms(long ms) {return Stopwatch.Frequency*ms/1000;}
    internal static string Digest(byte[] data) {
        return Digest(data,0,data.Length);
    }
    internal static string Digest(byte[] data,int offset,int count) {
        using (var sha = new SHA256Cng())
            return BitConverter.ToString(sha.ComputeHash(data,offset,count)).Replace("-","").ToLowerInvariant();
    }
}

internal class Target {
    [StructLayout(LayoutKind.Sequential)]
    internal struct Rect {public int left,top,right,bottom;}
    [StructLayout(LayoutKind.Sequential)]
    internal struct Point {public int x,y;}
    [StructLayout(LayoutKind.Sequential)]
    struct Gui {public int size,flags; public IntPtr active,focus,capture,menu,move,caret; public Rect rect;}
    [DllImport("user32")] internal static extern bool SetProcessDpiAwarenessContext(IntPtr context);
    [DllImport("user32")] internal static extern IntPtr GetForegroundWindow();
    [DllImport("user32")] internal static extern IntPtr GetAncestor(IntPtr w,int flag);
    [DllImport("user32")] static extern IntPtr GetDesktopWindow();
    [DllImport("user32")] static extern IntPtr GetShellWindow();
    [DllImport("user32")] static extern bool IsWindow(IntPtr w);
    [DllImport("user32")] static extern bool IsWindowVisible(IntPtr w);
    [DllImport("user32")] static extern bool IsWindowEnabled(IntPtr w);
    [DllImport("user32")] static extern bool IsIconic(IntPtr w);
    internal bool Minimized {get {return IsIconic(Handle);}}
    [DllImport("user32")] static extern uint GetDpiForWindow(IntPtr w);
    [DllImport("user32")] static extern bool GetWindowRect(IntPtr w,out Rect r);
    [DllImport("user32")] static extern bool GetClientRect(IntPtr w,out Rect r);
    [DllImport("user32")] static extern bool ClientToScreen(IntPtr w, ref Point p);
    [DllImport("user32")] static extern IntPtr WindowFromPoint(Point p);
    [DllImport("user32")] static extern int GetWindowThreadProcessId(IntPtr w,out int pid);
    [DllImport("user32")] static extern bool GetGUIThreadInfo(int tid,ref Gui info);
    [DllImport("user32", CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr w,StringBuilder text,int size);
    [DllImport("user32")] static extern int GetWindowLong(IntPtr w,int index);
    [DllImport("user32",CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr w,StringBuilder text,int size);
    [DllImport("user32")] static extern bool GetCursorPos(out Point p);
    [DllImport("user32")] internal static extern int GetSystemMetrics(int n);
    [DllImport("user32")] internal static extern bool EnumWindows(EnumProc cb,IntPtr param);
    internal delegate bool EnumProc(IntPtr w,IntPtr param);
    internal string PathName,ClassName;
    internal bool Elevated;
    internal static bool SelfElevated {
        get {using(var self=Process.GetCurrentProcess()) return Integrity(self)>=0x3000;}
    }
    internal string Title {
        get {var b=new StringBuilder(512);GetWindowText(Handle,b,b.Capacity);return b.ToString();}
    }
    internal bool Layered { get {return (GetWindowLong(Handle,-20)&0x80000)!=0;} }
    internal int[] Bounds { get {return new[]{bounds.left,bounds.top,bounds.right,bounds.bottom};} }
    internal int[] Client { get {return new[]{client.x,client.y,client.x+area.right,client.y+area.bottom};} }
    internal object Summary() {
        return new {hwnd,pid,start_ticks=started,exe_path=PathName,title=Title,class_name=ClassName,
            dpi,bounds=Bounds,client=Client,layered=Layered,elevated=Elevated,self_elevated=SelfElevated};
    }
    internal Point Position(double x,double y,string space) {
        if(space=="client_logical") {x=x*dpi/96;y=y*dpi/96;}
        else if(space=="norm") {
            if(x<0 || y<0 || x>1 || y>1) throw new InvalidOperationException("COORDINATE");
            x*=area.right-1;y*=area.bottom-1;
        } else if(space!="client_physical") throw new InvalidOperationException("COORD_SPACE");
        if(!(x>=0 && Math.Round(x)<area.right && y>=0 && Math.Round(y)<area.bottom))
            throw new InvalidOperationException("COORDINATE");
        return new Point{x=client.x+(int)Math.Round(x),y=client.y+(int)Math.Round(y)};
    }
    // Only the coordinator sees these stamps. They are not UIA targets. The path
    // runs from the exact hit HWND through real WS_CHILD links to this root.
    [DllImport("user32")] static extern IntPtr GetParent(IntPtr w);
    [DllImport("user32")] static extern IntPtr GetThreadDesktop(int tid);
    [DllImport("kernel32")] static extern int GetCurrentThreadId();
    [DllImport("user32",CharSet=CharSet.Unicode)]
    static extern bool GetUserObjectInformation(IntPtr obj,int index,StringBuilder name,int bytes,out int needed);
    internal sealed class Layer {
        public long hwnd {get;set;}
        public int pid {get;set;}
        public int tid {get;set;}
        public uint dpi {get;set;}
        public int editFlags {get;set;}
        public Rect client {get;set;}
        public Rect bounds {get;set;}
    }
    internal sealed class Surface {
        public long child_hwnd {get;set;}
        public int child_pid {get;set;}
        public long child_start_ticks {get;set;}
        public Layer[] parent_chain {get;set;}
        public string geometry_rev {get;set;}
        public string desktop {get;set;}
        public int[] rect {get;set;}
        public bool focus_only {get;set;}
        public long initial_focus {get;set;}
        internal IntPtr Leaf {get {return new IntPtr(child_hwnd);}}
    }
    internal sealed class Capabilities {
        public bool? hit {get;set;}
        public bool focus {get;set;}
        public bool verifiable_edit {get;set;}
    }
    static string DesktopName(IntPtr handle) {
        int needed;
        var name=new StringBuilder(256);
        if(handle==IntPtr.Zero || !GetUserObjectInformation(handle,2,name,512,out needed) || name.Length==0)
            throw new InvalidOperationException("DESKTOP");
        return name.ToString();
    }
    static string InputDesktop() {
        var desk=OpenInputDesktop(0,false,1);
        try {return DesktopName(desk);}
        finally {if(desk!=IntPtr.Zero) CloseDesktop(desk);}
    }
    static bool ClientBox(IntPtr w,out Rect box) {
        var pt=new Point();
        if(!GetClientRect(w,out box) || !ClientToScreen(w,ref pt)) return false;
        box.left+=pt.x;box.top+=pt.y;box.right+=pt.x;box.bottom+=pt.y;
        return box.left<box.right && box.top<box.bottom;
    }
    // SessionId alone does not distinguish a different logon on the same desktop.
    static long LogonId(int processId) {
        var process=OpenProcess(0x1000,false,processId);
        if(process==IntPtr.Zero) throw new InvalidOperationException("PROCESS_ACCESS");
        IntPtr token;
        try {
            if(!OpenProcessToken(process,8,out token)) throw new InvalidOperationException("TOKEN_ACCESS");
        } finally {CloseHandle(process);}
        var stats=Marshal.AllocHGlobal(128);
        try {
            int needed;
            // TOKEN_STATISTICS: TokenId followed by AuthenticationId (both LUIDs).
            if(!GetTokenInformation(token,10,stats,128,out needed) || needed<16)
                throw new InvalidOperationException("TOKEN_ACCESS");
            return Marshal.ReadInt64(stats,8);
        } finally {Marshal.FreeHGlobal(stats);CloseHandle(token);}
    }
    const int ChildStyle=0x40000000;
    internal Surface BindSurface(long child) {
        CheckPolicy();
        var s=new Surface {child_hwnd=child,desktop=InputDesktop()};
        if(child==0 || child==hwnd || GetAncestor(s.Leaf,2)!=Handle ||
           s.desktop!=DesktopName(GetThreadDesktop(GetCurrentThreadId())))
            throw new InvalidOperationException("TARGET_CHANGED");
        var path=new List<Layer>();
        var clip=Client;
        for(var w=s.Leaf;;w=GetParent(w)) {
            int owner;
            int tid=GetWindowThreadProcessId(w,out owner);
            Rect box,outer;
            if(tid==0 || path.Count>=32 || !IsWindowVisible(w) || !IsWindowEnabled(w) ||
               (w!=Handle && (GetWindowLong(w,-16)&ChildStyle)==0) ||
               !ClientBox(w,out box) || !GetWindowRect(w,out outer) ||
               DesktopName(GetThreadDesktop(tid))!=s.desktop)
                throw new InvalidOperationException("TARGET_CHANGED");
            clip[0]=Math.Max(clip[0],box.left);clip[1]=Math.Max(clip[1],box.top);
            clip[2]=Math.Min(clip[2],box.right);clip[3]=Math.Min(clip[3],box.bottom);
            var node=new Target {focus=w.ToInt64()};
            int flags=node.HasEditStyles?GetWindowLong(w,-16)&RestrictedEditStyles:-1;
            if(flags>=0 && (flags&Password)!=0) throw new InvalidOperationException("SENSITIVE");
            path.Add(new Layer {hwnd=w.ToInt64(),pid=owner,tid=tid,dpi=GetDpiForWindow(w),
                client=box,bounds=outer,editFlags=flags});
            if(w==Handle) break;
        }
        s.child_pid=path[0].pid;
        if(s.child_pid==pid || path[path.Count-1].pid!=pid || clip[0]>=clip[2] || clip[1]>=clip[3])
            throw new InvalidOperationException("TARGET_CHANGED");
        using(var proc=Process.GetProcessById(s.child_pid))
        using(var self=Process.GetCurrentProcess()) {
            long logon=LogonId(self.Id);
            if(proc.SessionId!=self.SessionId || LogonId(pid)!=logon || LogonId(proc.Id)!=logon ||
               Integrity(proc)>Integrity(self) ||
               proc.ProcessName.StartsWith("WinPilot",StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("TARGET_DENIED");
            var leaf=new Target {hwnd=child,pid=proc.Id,started=proc.StartTime.ToFileTimeUtc(),
                focus=child,PathName=ImagePath(proc)};
            leaf.CheckPolicy();
            if(PasswordStyle) throw new InvalidOperationException("SENSITIVE");
            leaf.VerifyFast();
            s.child_start_ticks=leaf.started;
        }
        s.parent_chain=path.ToArray();
        s.rect=new[]{clip[0]-client.x,clip[1]-client.y,clip[2]-client.x,clip[3]-client.y};
        var stamp=new {hwnd,pid,started,s.child_start_ticks,s.parent_chain,s.desktop};
        s.geometry_rev=Wire.Digest(Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(stamp)));
        return s;
    }
    // The writer revalidates the pinned links. Never rediscover a child by
    // coordinate, process relation or title when one of them changes.
    static bool SameRect(Rect a,Rect b) {
        return a.left==b.left && a.top==b.top && a.right==b.right && a.bottom==b.bottom;
    }
    void CheckSurface(Surface s) {
        var chain=s.parent_chain;
        for(int i=0;i<chain.Length;i++) {
            var item=chain[i];
            var w=new IntPtr(item.hwnd);
            int owner;
            Rect box,outer;
            int style=GetWindowLong(w,-16);
            if(item.editFlags>=0 && (style&Password)!=0) throw new InvalidOperationException("SENSITIVE");
            if(GetWindowThreadProcessId(w,out owner)!=item.tid || owner!=item.pid ||
               !IsWindowVisible(w) || !IsWindowEnabled(w) || GetDpiForWindow(w)!=item.dpi ||
               !ClientBox(w,out box) || !SameRect(item.client,box) ||
               !GetWindowRect(w,out outer) || !SameRect(item.bounds,outer) ||
               (i+1<chain.Length && ((style&ChildStyle)==0 ||
                                     GetParent(w).ToInt64()!=chain[i+1].hwnd)))
                throw new InvalidOperationException("TARGET_CHANGED");
        }
        if(InputDesktop()!=s.desktop) throw new InvalidOperationException("DESKTOP");
    }
    void CheckQueue(Gui q,IntPtr leaf) {
        if(q.active!=Handle || (q.flags&~1)!=0) throw new InvalidOperationException("FOCUS");
        if(q.capture!=IntPtr.Zero && q.capture!=leaf) throw new InvalidOperationException("CAPTURE_CONFLICT");
    }
    internal long SurfaceFocus(Surface s,bool supervisor=false) {
        // Keep supervision constant-cost: no desktop-name query, parent walk,
        // process open, wait, message or provider call in the stop loop.
        int owner;
        if(GetAncestor(s.Leaf,2)!=Handle ||
           GetWindowThreadProcessId(s.Leaf,out owner)!=s.parent_chain[0].tid || owner!=s.child_pid ||
           !IsWindowVisible(s.Leaf) || !IsWindowEnabled(s.Leaf))
            throw new InvalidOperationException("TARGET_CHANGED");
        if(!supervisor) CheckSurface(s);
        if(GetForegroundWindow()!=Handle || Minimized) throw new InvalidOperationException("FOCUS");
        var front=Focus(0,foreground:true);
        var root=Focus(s.parent_chain[s.parent_chain.Length-1].tid);
        var leaf=Focus(s.parent_chain[0].tid);
        CheckQueue(front,s.Leaf);
        CheckQueue(root,s.Leaf);
        CheckQueue(leaf,s.Leaf);
        if(front.focus!=root.focus || front.focus!=leaf.focus || GetForegroundWindow()!=Handle ||
           (front.focus!=IntPtr.Zero && GetAncestor(front.focus,2)!=Handle))
            throw new InvalidOperationException("FOCUS_UNKNOWN");
        return front.focus.ToInt64();
    }
    internal Capabilities Assess(Surface s,Point? point) {
        var result=new Capabilities();
        if(point.HasValue) result.hit=Hit(point.Value,false,s);
        if(s!=null) {
            s.initial_focus=SurfaceFocus(s);
            result.focus=s.initial_focus==s.child_hwnd;
            // Foreign HWNDs are never local readback authorities.
        } else {
            result.focus=Ready("hotkey");
            result.verifiable_edit=result.focus && IsClassicEdit && Ready("type_text");
        }
        return result;
    }
    internal bool Hit(Point p,bool cursor,Surface surface=null) {
        Point actual;
        if(cursor) {
            if(!GetCursorPos(out actual) || Math.Abs(actual.x-p.x)>1 || Math.Abs(actual.y-p.y)>1) return false;
            p=actual;
        }
        var hit=WindowFromPoint(p);
        int owner;
        if(hit==IntPtr.Zero || !IsWindowVisible(hit) || !IsWindowEnabled(hit) ||
           GetAncestor(hit,2)!=Handle || GetWindowThreadProcessId(hit,out owner)==0) return false;
        if(surface==null) return owner==pid;
        var r=surface.rect;
        int x=p.x-client.x,y=p.y-client.y;
        return hit==surface.Leaf && owner==surface.child_pid &&
            x>=r[0] && y>=r[1] && x<r[2] && y<r[3];
    }
    const int Password=0x20,ReadOnly=0x800;
    const int RestrictedEditStyles=Password|ReadOnly;
    static IntPtr EffectiveFocus(Gui g,IntPtr window) {
        return g.focus!=IntPtr.Zero?g.focus:window;
    }
    [DllImport("user32")] static extern IntPtr GetWindow(IntPtr hwnd,int command);
    [DllImport("user32", CharSet=CharSet.Unicode)] static extern uint RealGetWindowClass(IntPtr hwnd,StringBuilder text,uint size);
    internal bool Enabled {get {return IsWindowEnabled(Handle);}}
    static bool IsEditClass(string name) {
        return String.Equals(name,"Edit",StringComparison.OrdinalIgnoreCase);
    }
    internal static bool PlainEdit(IntPtr field) {
        var cls=new StringBuilder(128);
        if(GetClassName(field,cls,cls.Capacity)>0 && IsEditClass(cls.ToString())) return true;
        cls.Clear();
        return RealGetWindowClass(field,cls,(uint)cls.Capacity)>0 && IsEditClass(cls.ToString());
    }
    // This is evidence only, never authority to walk a foreign subtree as our own.
    internal int DialogDistance(IntPtr w) {
        if(w==Handle || !IsWindowVisible(w) || IsIconic(w) || GetAncestor(w,2)!=w) return 0;
        var cls=new StringBuilder(128);
        if(GetClassName(w,cls,cls.Capacity)==0 || cls.ToString()!="#32770") return 0;
        for(int hop=1;hop<=4;hop++) {
            w=GetWindow(w,4);
            if(w==IntPtr.Zero) break;
            if(w==Handle) return hop;
        }
        return 0;
    }
    internal bool ActiveFamily() {
        VerifyFast();
        var fg=GetForegroundWindow();
        if(fg==Handle) return Enabled && !Minimized;
        if(Enabled || DialogDistance(fg)==0) return false;
        var modal=Bind(fg.ToInt64());
        modal.CheckPolicy();
        if(modal.PasswordStyle) throw new InvalidOperationException("SENSITIVE");
        return modal.Enabled && GetForegroundWindow()==fg && DialogDistance(fg)>0;
    }
    internal bool OwnsPopup(IntPtr popup) {
        int ownerPid;
        int tid=GetWindowThreadProcessId(popup,out ownerPid);
        if(tid==0 || ownerPid!=pid || popup==Handle || !IsWindowVisible(popup) ||
           IsIconic(popup) || GetAncestor(popup,2)!=popup) return false;
        IntPtr owner=GetWindow(popup,4); // GW_OWNER
        if(owner!=IntPtr.Zero) return owner==Handle;
        // Native menus can lack GW_OWNER. Require the active menu owner on
        // the exact GUI thread, never infer ownership from class or PID alone.
        var cls=new StringBuilder(128);
        if(GetClassName(popup,cls,128)==0 || cls.ToString()!="#32768") return false;
        var gui=Focus(tid);
        return (gui.flags&4)!=0 && gui.menu!=IntPtr.Zero &&
            GetWindowThreadProcessId(gui.menu,out ownerPid)==tid && ownerPid==pid &&
            GetAncestor(gui.menu,2)==Handle;
    }
    internal bool LocalControl(int handle) {
        if(handle==0) return true; // virtual node reached through the bound subtree
        int id;
        var w=new IntPtr((long)(uint)handle);
        return GetWindowThreadProcessId(w,out id)!=0 && id==pid && GetAncestor(w,2)==Handle;
    }
    [DllImport("user32")] internal static extern IntPtr GetDlgItem(IntPtr w,int id);
    bool LocalClass(IntPtr w,string expected) {
        var cls=new StringBuilder(128);
        return w!=IntPtr.Zero && LocalControl((int)w.ToInt64()) &&
            GetClassName(w,cls,cls.Capacity)>0 && cls.ToString()==expected;
    }
    internal bool FilePicker() {
        if(ClassName!="#32770" || !Enabled) return false;
        var owner=GetWindow(Handle,4);
        return owner!=IntPtr.Zero && IsWindow(owner) && !IsWindowEnabled(owner) &&
            LocalClass(GetDlgItem(Handle,1),"Button") &&
            (LocalClass(GetDlgItem(Handle,0x480),"Edit") ||
             LocalClass(GetDlgItem(Handle,0x47c),"ComboBoxEx32"));
    }
    internal bool FileListHost(int hwnd) {
        var w=new IntPtr((long)(uint)hwnd);
        for(int hop=0;hop<8 && w!=IntPtr.Zero && w!=Handle;hop++,w=GetAncestor(w,1)) {
            if(LocalClass(w,"SysListView32") || LocalClass(w,"SysTreeView32") ||
               LocalClass(w,"SHELLDLL_DefView")) return true;
        }
        return false;
    }
    internal void CheckPolicy() {
        string app=Path.GetFileName(PathName).ToLowerInvariant();
        if(app=="consent.exe" || app=="credentialuibroker.exe")
            throw new InvalidOperationException("MANUAL_ONLY");
    }
    string FocusClass {
        get {
            var name=new StringBuilder(256);
            if(GetClassName(new IntPtr(focus),name,name.Capacity)==0)
                throw new InvalidOperationException("FOCUS_UNKNOWN");
            return name.ToString().ToLowerInvariant();
        }
    }
    // Style/password checks also apply to asynchronous RichEdit hosts.
    internal bool HasEditStyles {
        get {
            string cls=FocusClass;
            return cls=="edit" || cls.StartsWith("richedit",StringComparison.Ordinal) ||
                cls.Contains(".edit.") || cls.Contains(".richedit");
        }
    }
    internal bool IsClassicEdit {
        get {
            // Only known synchronous classes can acknowledge packets via EM_GETSEL.
            string cls=FocusClass;
            if(cls.StartsWith("windowsforms",StringComparison.Ordinal)) {
                string[] parts=cls.Split('.');
                if(parts.Length>1) cls=parts[1];
            }
            return cls=="edit" || cls=="richedit" || cls=="richedit20a" ||
                cls=="richedit20w" || cls=="richedit50w";
        }
    }
    internal bool PasswordStyle {
        get {return HasEditStyles && (GetWindowLong(new IntPtr(focus),-16)&Password)!=0;}
    }
    [DllImport("user32")] static extern IntPtr OpenInputDesktop(int flags,bool inherit,int access);
    [DllImport("user32")] static extern bool CloseDesktop(IntPtr desk);
    [DllImport("advapi32")] static extern bool OpenProcessToken(IntPtr process,int access,out IntPtr token);
    [DllImport("advapi32")] static extern bool GetTokenInformation(IntPtr token,int type,IntPtr data,int size,out int needed);
    [DllImport("kernel32")] static extern bool CloseHandle(IntPtr handle);

    public long hwnd {get;set;}
    public int pid {get;set;}
    public long started {get;set;}
    public string identity {get;set;}
    public long focus {get;set;}
    public uint dpi {get;set;}
    public Rect bounds {get;set;}
    public Point client {get;set;}
    public Rect area {get;set;}
    internal IntPtr Handle {get {return new IntPtr(hwnd);}}

    [DllImport("kernel32")] static extern IntPtr OpenProcess(int access,bool inherit,int pid);
    [DllImport("kernel32")] static extern bool GetProcessTimes(IntPtr process,out long created,
        out long exited,out long kernel,out long user);
    [DllImport("kernel32",CharSet=CharSet.Unicode)]
    static extern bool QueryFullProcessImageName(IntPtr proc,int flags,StringBuilder path,ref int length);
    static string ImagePath(Process process) {
        // PROCESS_QUERY_LIMITED_INFORMATION is sufficient for enumeration.
        IntPtr handle=OpenProcess(0x1000,false,process.Id);
        if(handle==IntPtr.Zero) throw new InvalidOperationException("PROCESS_ACCESS");
        try {
            int n=32768;
            var path=new StringBuilder(n);
            if(!QueryFullProcessImageName(handle,0,path,ref n)) throw new InvalidOperationException("IMAGE_PATH");
            return path.ToString();
        } finally {CloseHandle(handle);}
    }
    static int Integrity(Process process) {
        IntPtr token;
        var handle=OpenProcess(0x1000,false,process.Id);
        if(handle==IntPtr.Zero) throw new InvalidOperationException("PROCESS_ACCESS");
        try {
            if (!OpenProcessToken(handle,8,out token)) throw new InvalidOperationException("TOKEN_ACCESS");
        } finally {CloseHandle(handle);}
        var data=Marshal.AllocHGlobal(128);
        try {
            int needed;
            if (!GetTokenInformation(token,25,data,128,out needed)) throw new InvalidOperationException("INTEGRITY");
            return Marshal.ReadInt32(Marshal.ReadIntPtr(data),8);
        } finally { Marshal.FreeHGlobal(data); CloseHandle(token); }
    }
    static Gui Focus(int tid,bool foreground=false) {
        var g=new Gui {size=Marshal.SizeOf(typeof(Gui))};
        if ((!foreground && tid<=0) || !GetGUIThreadInfo(tid,ref g))
            throw new InvalidOperationException("FOCUS_UNKNOWN");
        return g;
    }
    internal static Target Bind(long handle,bool listing=false) {
        return BindCore(handle,listing,false);
    }
    internal static Target BindActivation(long handle) {
        return BindCore(handle,false,true);
    }
    static Target BindCore(long handle,bool listing,bool activation) {
        var w=new IntPtr(handle);
        int id;
        int tid=GetWindowThreadProcessId(w,out id);
        Rect r,area;
        var origin=new Point();
        if (tid==0 || w==GetDesktopWindow() || w==GetShellWindow() || GetAncestor(w,2)!=w ||
            !IsWindowVisible(w) || (!listing && !activation && IsIconic(w)) || !GetWindowRect(w,out r) ||
            !GetClientRect(w,out area) || !ClientToScreen(w,ref origin))
            throw new InvalidOperationException("WINDOW_UNAVAILABLE");
        using (var proc=Process.GetProcessById(id))
        using (var self=Process.GetCurrentProcess()) {
            if (proc.SessionId!=self.SessionId || proc.ProcessName.StartsWith("WinPilot",StringComparison.OrdinalIgnoreCase)
                || (!listing && Integrity(proc)>Integrity(self))) throw new InvalidOperationException("TARGET_DENIED");
            var kind=new StringBuilder(128);
            if (GetClassName(w,kind,128)==0 || kind.ToString()=="WorkerW" ||
                kind.ToString()=="Progman" || kind.ToString()=="Shell_TrayWnd")
                throw new InvalidOperationException("SHELL_WINDOW");
            // Editors may change their caption after the first keystroke.
            var field=EffectiveFocus(Focus(tid),w);
            var control=new StringBuilder(256);
            if(GetClassName(field,control,control.Capacity)==0)
                throw new InvalidOperationException("FOCUS_UNKNOWN");
            var t=new Target {hwnd=handle,pid=id,started=proc.StartTime.ToFileTimeUtc(),dpi=GetDpiForWindow(w),
                client=origin,area=area,bounds=r,focus=field.ToInt64()};
            t.PathName=ImagePath(proc);
            t.ClassName=kind.ToString();
            t.Elevated=Integrity(proc)>=0x3000;
            var stamp=new {t.hwnd,t.pid,t.started,t.dpi,t.client,t.area,t.bounds,path=t.PathName,
                windowClass=kind.ToString(),t.focus,controlClass=control.ToString(),
                editFlags=t.HasEditStyles?GetWindowLong(field,-16)&RestrictedEditStyles:0};
            t.identity=Wire.Digest(Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(stamp)));
            return t;
        }
    }
    internal Target Verify(bool activation=false) {
        var actual=activation?BindActivation(hwnd):Bind(hwnd);
        if (actual.identity!=identity || actual.pid!=pid || actual.started!=started || actual.focus!=focus)
            throw new InvalidOperationException("TARGET_CHANGED");
        return actual;
    }
    // Check creation time between full identity checks, including the live input loop.
    internal void VerifyFast() {
        int id;
        if(!IsWindow(Handle) || GetWindowThreadProcessId(Handle,out id)==0 || id!=pid)
            throw new InvalidOperationException("TARGET_CHANGED");
        var process=OpenProcess(0x1000,false,id); // PROCESS_QUERY_LIMITED_INFORMATION
        if(process==IntPtr.Zero) throw new InvalidOperationException("TARGET_CHANGED");
        try {
            long created,exited,kernel,user;
            if(!GetProcessTimes(process,out created,out exited,out kernel,out user) || created!=started)
                throw new InvalidOperationException("TARGET_CHANGED");
        } finally {CloseHandle(process);}
    }
    internal bool ActivationReady(bool allowRestore=false) {
        if(!IsWindowEnabled(Handle) || (!allowRestore && Minimized) || !IsWindowVisible(Handle)) return false;
        var desk=OpenInputDesktop(0,false,1);
        if(desk==IntPtr.Zero) return false;
        CloseDesktop(desk);
        VerifyFast();
        return true;
    }
    internal AutomationElement CheckScopedPrivacy() {
        CheckPolicy();
        if(focus!=0) BoundTree.CheckMask(new IntPtr(focus),20);
        var root=AutomationElement.FromHandle(Handle);
        if(root==null) throw new InvalidOperationException("TARGET_CHANGED");
        return root;
    }
    internal virtual bool Ready(string op=null) {
        int id;
        int tid=GetWindowThreadProcessId(Handle,out id);
        if (tid==0 || id!=pid || GetForegroundWindow()!=Handle || focus==0 || !IsWindowEnabled(Handle) ||
            IsIconic(Handle) || GetDpiForWindow(Handle)!=dpi) return false;
        Rect outer;
        if(!GetWindowRect(Handle,out outer) || outer.left!=bounds.left || outer.top!=bounds.top ||
           outer.right!=bounds.right || outer.bottom!=bounds.bottom) return false;
        var desk=OpenInputDesktop(0,false,1);
        if (desk==IntPtr.Zero) return false;
        CloseDesktop(desk);
        var g=Focus(tid);
        if(g.focus==IntPtr.Zero) return false;
        var field=g.focus;
        if ((op!="mouse" && field.ToInt64()!=focus) || GetAncestor(field,2)!=Handle || (g.flags & ~1)!=0 ||
            GetWindowThreadProcessId(field,out id)==0 || id!=pid || !IsWindowEnabled(field)) return false;
        if(g.capture!=IntPtr.Zero && GetAncestor(g.capture,2)!=Handle) return false;
        if(op=="uia_invoke" || op=="uia_set_value" || op=="browser_password" || op=="mouse" || op=="key_hold" || op=="hotkey")
            return true;
        VerifyFast();
        // These style bits have unrelated meanings on non-edit windows.
        bool classic=HasEditStyles;
        if(classic) {
            int style=GetWindowLong(field,-16);
            if((style&ReadOnly)!=0 || (op!="fill_credential" && (style&Password)!=0)) return false;
        }
        Rect r;
        if(!GetWindowRect(field,out r)) return false;
        var p=new Point{x=(r.left+r.right)/2,y=(r.top+r.bottom)/2};
        return classic?WindowFromPoint(p)==field:Hit(p,false);
    }
}

// Identical traversal and identity rules for Observe and Input. Never resolve
// a reference against the desktop, global focus, or an arbitrary caller HWND.
internal static class BoundTree {
    internal class Item {
        internal AutomationElement element;
        internal string key,reference,name,role,autoId;
        internal int depth,parent;
        internal bool focused,enabled;
        internal int[] rect;
        internal object Summary() {
            return new {id=key,uia_ref=reference,name,role,auto_id=autoId,depth,parent,focused,enabled,rect};
        }
    }
    [DllImport("user32",CharSet=CharSet.Unicode)]
    static extern IntPtr SendMessageTimeout(IntPtr w,int msg,IntPtr a,IntPtr b,int flags,int timeout,out IntPtr result);
    [DllImport("user32")] static extern int GetWindowLong(IntPtr w,int index);
    internal static int[] PhysicalRect(System.Windows.Rect b) {
        const int limit=1000000;
        // UIA can marshal NaN as a finite Int32 sentinel. Check before converting,
        // and test the rounded edges again for collapsed subpixel rectangles.
        if(b.IsEmpty || !(b.Width>0 && b.Width<=limit && b.Height>0 && b.Height<=limit &&
            b.Left>=-limit && b.Top>=-limit && b.Right<=limit && b.Bottom<=limit)) return null;
        int left=(int)Math.Round(b.Left), top=(int)Math.Round(b.Top);
        int right=(int)Math.Round(b.Right), bottom=(int)Math.Round(b.Bottom);
        return right>left && bottom>top?new[]{left,top,right,bottom}:null;
    }
    internal static void CacheNode(CacheRequest request) {
        request.Add(AutomationElement.IsPasswordProperty);
        request.Add(AutomationElement.ClassNameProperty);
        request.Add(AutomationElement.LocalizedControlTypeProperty);
        request.Add(AutomationElement.ControlTypeProperty);
        request.Add(AutomationElement.BoundingRectangleProperty);
        request.Add(AutomationElement.IsOffscreenProperty);
    }
    internal static void CheckPassword(object flag,string cls,string role) {
        // Chromium may omit IsPassword. Only NotSupported is an allowed non-bool.
        if(!(Object.Equals(flag,false) || Object.ReferenceEquals(flag,AutomationElement.NotSupported)) ||
           String.Equals(cls,"PasswordBox",StringComparison.OrdinalIgnoreCase) ||
           String.Equals(role,"password field",StringComparison.OrdinalIgnoreCase) ||
           String.Equals(role,"password",StringComparison.OrdinalIgnoreCase) || role=="密码框")
            throw new InvalidOperationException("SENSITIVE");
    }
    internal static void CheckPassword(AutomationElement el) {
        CheckPassword(el.GetCachedPropertyValue(AutomationElement.IsPasswordProperty,true),
                      el.Cached.ClassName,el.Cached.LocalizedControlType);
    }
    // Only the property descriptions are reusable, never an element or value.
    [ThreadStatic] static CacheRequest identityCache,labelsCache;
    internal static CacheRequest Identity() {
        if(identityCache!=null) return identityCache;
        var request=new CacheRequest();
        request.Add(AutomationElement.ProcessIdProperty);
        request.Add(AutomationElement.NativeWindowHandleProperty);
        CacheNode(request);
        request.Add(AutomationElement.HasKeyboardFocusProperty);
        request.Add(AutomationElement.IsEnabledProperty);
        return identityCache=request;
    }
    internal static void Check(Target t,AutomationElement el,bool writing) {
        CheckCached(t,el.GetUpdatedCache(Identity()),writing);
    }
    // Prune an unrelated credential subtree before asking for names, text or
    // descendants. A focused field, unknown focus or failed probe stays closed.
    internal static bool PrivatePeer(Target t,AutomationElement el) {
        try {
            CheckPassword(el);
            CheckMask(new IntPtr((long)(uint)el.Cached.NativeWindowHandle),20);
            return false;
        } catch(InvalidOperationException e) {
            if(e.Message!="SENSITIVE" || t.focus==0 || el.Cached.HasKeyboardFocus ||
               (long)(uint)el.Cached.NativeWindowHandle==t.focus) throw;
            // No child HWND is not proof of an unrelated peer. Shared HWNDs
            // need a distinct, focused logical control within this window.
            if(t.focus==t.hwnd) {
                var active=Target.GetForegroundWindow()==t.Handle ? AutomationElement.FocusedElement :
                    AutomationElement.FromHandle(t.Handle).FindFirst(TreeScope.Descendants,
                        new PropertyCondition(AutomationElement.HasKeyboardFocusProperty,true));
                if(active==null || Automation.Compare(el,active)) throw;
                Check(t,active,false);
            }
            return true;
        }
    }
    internal static void CheckCached(Target t,AutomationElement el,bool writing) {
        if(el.Cached.ProcessId!=t.pid || !t.LocalControl(el.Cached.NativeWindowHandle))
            throw new InvalidOperationException("TARGET_CHANGED");
        CheckPassword(el);
        int hwnd=el.Cached.NativeWindowHandle;
        CheckMask(new IntPtr((long)(uint)hwnd),30,writing);
    }
    internal static void CheckMask(IntPtr w,int timeout,bool writing=false) {
        var field=new Target {focus=w.ToInt64()};
        if(w==IntPtr.Zero || !field.HasEditStyles) return;
        IntPtr mask;
        if(field.PasswordStyle) throw new InvalidOperationException("SENSITIVE");
        if(SendMessageTimeout(w,0xD2,IntPtr.Zero,IntPtr.Zero,0x22,timeout,out mask)==IntPtr.Zero)
            throw new InvalidOperationException("UIA_TIMEOUT");
        if(mask!=IntPtr.Zero) throw new InvalidOperationException("SENSITIVE");
        if(writing && (GetWindowLong(w,-16)&0x800)!=0) throw new InvalidOperationException("READ_ONLY");
    }
    // Request structural metadata first. Never fetch a file row's name or
    // AutomationId (some shell providers use a path for both properties).
    internal static bool FileEntry(Target t,AutomationElement el) {
        var kind=el.Cached.ControlType;
        if(!(kind==ControlType.ListItem || kind==ControlType.TreeItem || kind==ControlType.DataItem ||
             kind==ControlType.Text || kind==ControlType.Image) || !t.FilePicker()) return false;
        bool row=false;
        for(int i=0;i<12 && el!=null;i++) {
            var c=el.Cached;
            if(c.ProcessId!=t.pid || !t.LocalControl(c.NativeWindowHandle)) return false;
            CheckPassword(el);
            if(c.ControlType==ControlType.ListItem || c.ControlType==ControlType.DataItem ||
               c.ControlType==ControlType.TreeItem) row=true;
            if(c.NativeWindowHandle!=0) return row && t.FileListHost(c.NativeWindowHandle);
            el=TreeWalker.ControlViewWalker.GetParent(el,Identity());
        }
        return false;
    }
    static string Hash(params object[] fields) {
        return Wire.Digest(Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(fields)));
    }
    internal static Item Describe(Target t,AutomationElement el,int depth,int parent,bool cached=false) {
        if(!cached) el=el.GetUpdatedCache(Identity());
        CheckCached(t,el,false);
        var cur=el.Cached;
        if(labelsCache==null) {
            labelsCache=new CacheRequest();
            labelsCache.Add(AutomationElement.NameProperty);
            labelsCache.Add(AutomationElement.AutomationIdProperty);
        }
        string name="",aid="";
        bool fileEntry=FileEntry(t,el);
        if(!fileEntry) {
            var labels=el.GetUpdatedCache(labelsCache).Cached;
            name=labels.Name??"";
            aid=labels.AutomationId??"";
        }
        var kind=cur.ControlType;
        // Some providers use the editable contents as the accessible name.
        if(kind==ControlType.Edit || kind==ControlType.Document) name="";
        var id=el.GetRuntimeId();
        if(id==null || id.Length==0) throw new InvalidOperationException("UIA_ID");
        string key=Hash(t.hwnd,t.pid,t.started,id);
        var item=new Item {element=el,depth=depth,parent=parent,role=kind.ProgrammaticName,
            name=name.Substring(0,Math.Min(name.Length,256)),autoId=aid.Substring(0,Math.Min(aid.Length,128)),
            focused=cur.HasKeyboardFocus,enabled=cur.IsEnabled,key=key,
            rect=cur.IsOffscreen?null:PhysicalRect(cur.BoundingRectangle)};
        if(!fileEntry) item.reference=Hash(t.identity,key,item.role,aid,name);
        return item;
    }
    // Direct handle resolution is constant time. Only take the shortcut on
    // a bounded, flat control view whose *other* nodes we can fully check.
    // Custom providers, nesting, extra siblings or stale refs use Walk.
    internal static Item FocusedEdit(Target t,string reference,Action check) {
        var w=new IntPtr(t.focus);
        if(w==IntPtr.Zero || w==t.Handle || !Target.PlainEdit(w) || !t.LocalControl((int)t.focus) ||
           Target.GetAncestor(w,1)!=t.Handle ||
           (t.ClassName=="#32770" && Target.GetDlgItem(t.Handle,0x480)!=w)) return null;
        check();
        // RunAction already verified the full stamp. Do not re-hash it
        // between that check and the two full checks around the grant.
        t.VerifyFast();
        t.CheckPolicy();
        var cache=Identity();
        AutomationElement field,root;
        using(cache.Activate()) {
            field=AutomationElement.FromHandle(w);
            root=AutomationElement.FromHandle(t.Handle);
        }
        if(field==null || root==null || field.Cached.ControlType!=ControlType.Edit ||
           (long)(uint)field.Cached.NativeWindowHandle!=t.focus) return null;
        var item=Describe(t,field,1,0,true);
        if(item.reference!=reference) return null;
        Describe(t,root,0,-1,true);
        var walker=TreeWalker.ControlViewWalker;
        int count=0;
        bool found=false;
        for(var child=walker.GetFirstChild(root,cache);child!=null;child=walker.GetNextSibling(child,cache)) {
            check();
            if(++count>8 || walker.GetFirstChild(child,cache)!=null) return null;
            if(Automation.Compare(field,child)) {
                if(found) return null;
                found=true;
            } else if(!PrivatePeer(t,child)) Describe(t,child,1,0,true);
        }
        return found?item:null;
    }
    internal static IEnumerable<Item> Walk(Target t,Action check) {
        var walker=TreeWalker.ControlViewWalker;
        var ancestors=new Stack<Item>();
        var indices=new Stack<int>();
        var seen=new HashSet<string>();
        var cache=Identity();
        AutomationElement el;
        using(cache.Activate()) el=AutomationElement.FromHandle(t.Handle);
        if(el==null) throw new InvalidOperationException("TARGET_CHANGED");
        while(el!=null) {
            check();
            // UIA may project owned and even foreign top-level windows under
            // the root. Prune those branches before requesting names or text.
            if(el.Cached.ProcessId==t.pid && t.LocalControl(el.Cached.NativeWindowHandle)
               && !PrivatePeer(t,el)) {
                var node=Describe(t,el,ancestors.Count,indices.Count==0?-1:indices.Peek(),true);
                if(!seen.Add(node.key)) throw new InvalidOperationException("UIA_UNSTABLE");
                if(seen.Count>16384) throw new InvalidOperationException("UIA_LIMIT");
                yield return node;
                var child=walker.GetFirstChild(el,cache);
                if(child!=null) {
                    ancestors.Push(node);
                    indices.Push(seen.Count-1);
                    el=child;
                    continue;
                }
            } else if(ancestors.Count==0) throw new InvalidOperationException("TARGET_CHANGED");
            for(;;) {
                if(ancestors.Count==0) yield break;
                el=walker.GetNextSibling(el,cache);
                if(el!=null) break;
                el=ancestors.Pop().element;
                indices.Pop();
            }
        }
    }
}
