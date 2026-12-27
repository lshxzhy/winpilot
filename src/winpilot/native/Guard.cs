using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

// The CLR may retain inheritable duplicates even after clearing GetStdHandle.
// Restrict each long-lived child's inheritance to its three private pipe ends.
internal sealed class NativeChild : IDisposable {
    [StructLayout(LayoutKind.Sequential)]
    struct StartupInfoEx {
        internal int size;
        internal IntPtr reserved,desktop,title;
        internal int x,y,width,height,cols,rows,fill,flags;
        internal short show,reservedLength;
        internal IntPtr reserved2,stdin,stdout,stderr,attributes;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct ProcessInfo {internal IntPtr process,thread; internal int pid,tid;}
    [DllImport("kernel32",SetLastError=true)]
    static extern bool InitializeProcThreadAttributeList(IntPtr list,int count,int flags,ref IntPtr size);
    [DllImport("kernel32",SetLastError=true)]
    static extern bool UpdateProcThreadAttribute(IntPtr list,int flags,IntPtr attribute,IntPtr data,
        IntPtr size,IntPtr previous,IntPtr returned);
    [DllImport("kernel32")] static extern void DeleteProcThreadAttributeList(IntPtr list);
    [DllImport("kernel32",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern bool CreateProcess(string path,System.Text.StringBuilder command,IntPtr processSecurity,
        IntPtr threadSecurity,bool inherit,int flags,IntPtr env,string cwd,ref StartupInfoEx info,out ProcessInfo pi);
    [DllImport("kernel32")] static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32")] static extern bool TerminateProcess(SafeWaitHandle process,int code);
    SafeWaitHandle process;
    internal readonly AnonymousPipeServerStream Input,Output;
    readonly AnonymousPipeServerStream error;
    internal readonly int Id;
    internal NativeChild(string path,string args) {
        Wire.ProtectStandardHandles();
        try {
            Input=new AnonymousPipeServerStream(PipeDirection.Out,HandleInheritability.Inheritable);
            Output=new AnonymousPipeServerStream(PipeDirection.In,HandleInheritability.Inheritable);
            error=new AnonymousPipeServerStream(PipeDirection.In,HandleInheritability.Inheritable);
            Id=Launch(path,args);
            Input.DisposeLocalCopyOfClientHandle();
            Output.DisposeLocalCopyOfClientHandle();
            error.DisposeLocalCopyOfClientHandle();
        } catch {Dispose();throw;}
    }
    unsafe int Launch(string path,string args) {
        const int STARTF_USESTDHANDLES=0x100,PROC_THREAD_ATTRIBUTE_HANDLE_LIST=0x20002;
        const int EXTENDED_STARTUPINFO_PRESENT=0x80000,CREATE_NO_WINDOW=0x8000000;
        var si=new StartupInfoEx {size=Marshal.SizeOf(typeof(StartupInfoEx)),flags=STARTF_USESTDHANDLES,
            stdin=Input.ClientSafePipeHandle.DangerousGetHandle(),
            stdout=Output.ClientSafePipeHandle.DangerousGetHandle(),
            stderr=error.ClientSafePipeHandle.DangerousGetHandle()};
        IntPtr size=IntPtr.Zero;
        InitializeProcThreadAttributeList(IntPtr.Zero,1,0,ref size);
        if(size==IntPtr.Zero) throw new System.ComponentModel.Win32Exception();
        si.attributes=Marshal.AllocHGlobal(size);
        try {
            if(!InitializeProcThreadAttributeList(si.attributes,1,0,ref size))
                throw new System.ComponentModel.Win32Exception();
            try {
                IntPtr* handles=stackalloc IntPtr[3];
                handles[0]=si.stdin; handles[1]=si.stdout; handles[2]=si.stderr;
                if(!UpdateProcThreadAttribute(si.attributes,0,new IntPtr(PROC_THREAD_ATTRIBUTE_HANDLE_LIST),
                    (IntPtr)handles,new IntPtr(IntPtr.Size*3),IntPtr.Zero,IntPtr.Zero))
                    throw new System.ComponentModel.Win32Exception();
                var command=new System.Text.StringBuilder("\""+path+"\" "+args);
                ProcessInfo pi;
                if(!CreateProcess(path,command,IntPtr.Zero,IntPtr.Zero,true,
                    EXTENDED_STARTUPINFO_PRESENT|CREATE_NO_WINDOW,IntPtr.Zero,null,ref si,out pi))
                    throw new System.ComponentModel.Win32Exception();
                CloseHandle(pi.thread);
                process=new SafeWaitHandle(pi.process,true);
                return pi.pid;
            } finally {DeleteProcThreadAttributeList(si.attributes);}
        } finally {Marshal.FreeHGlobal(si.attributes);}
    }
    internal void Kill() {TerminateProcess(process,1);}
    public void Dispose() {
        if(process!=null) process.Dispose();
        if(Input!=null) Input.Dispose();
        if(Output!=null) Output.Dispose();
        if(error!=null) error.Dispose();
    }
}

internal class Permit {
    public int v {get;set;}
    public string nonce {get;set;}
    public int parent {get;set;}
    public int watchdog {get;set;}
    public long deadline_ms {get;set;}
    public int? timeout_ms {get;set;}
    public Target target {get;set;}
    public Target previous {get;set;}
    public Target.Surface surface {get;set;}
    public string uia_ref {get;set;}
    internal bool Extension {get {return op=="uia_invoke" || op=="uia_set_value" || op=="activate_window";}}
    public string text {get;set;}
    // Validated UTF-16 only. Never split a scalar or cross a control key.
    internal int PacketUnits(int offset,int limit) {
        int units=Char.IsHighSurrogate(text[offset])?2:1;
        while(units<limit && offset+units<text.Length) {
            char next=text[offset+units];
            if(next=='\n' || next=='\t') break;
            int size=Char.IsHighSurrogate(next)?2:1;
            if(units+size>limit) break;
            units+=size;
        }
        return units;
    }
    public bool pulse {get;set;}
    public long epoch {get;set;}
    public string op {get;set;}
    public string action {get;set;}
    public string coord_space {get;set;}
    public double? x {get;set;}
    public double? y {get;set;}
    public double? x2 {get;set;}
    public double? y2 {get;set;}
    public int delta {get;set;}
    public string button {get;set;}
    public string[] keys {get;set;}
    public int duration_ms {get;set;}
    public long hwnd {get;set;}
    public int pid {get;set;}
    public long start_ticks {get;set;}
    public string sid {get;set;}
    public string op_id {get;set;}
    public string newline_mode {get;set;}
    public string alias {get;set;}
    public string expected_target {get;set;}
    public string confirm_token {get;set;}
    public string instance {get;set;}
    public string method {get;set;}
    public int input_pid {get;set;}
    internal string Name {
        get {
            var guid=Guid.ParseExact(nonce,"N");
            if(v!=1 || epoch<=0 || parent<=0 || deadline_ms<=Ledger.Tick() ||
                deadline_ms>Ledger.Tick()+30000) throw new InvalidOperationException("PERMIT");
            return @"Local\winpilot-mcp."+guid.ToString("N");
        }
    }
}

// Each one-shot lease uses a new mapping. Aligned 64-bit slots are shared between
// the two x64 processes. Unicode packets and split keys have disjoint ownership records.
internal unsafe class Ledger : IDisposable {
    internal const int Epoch=0,Reason=1,BeginStop=2,EndStop=3,InputPid=4,GuardPid=5,
        InputBeat=6,GuardBeat=7,WriterTid=381,Armed=9,Finished=10,Key=11,State=12,Expires=13,
        UserOwned=14,Downs=15,Ups=16,ReleaseError=17,Raw=18,Sent=19,Tag=20,Ask=21,
        Ack=22,LastUp=23,Manual=24,InFlight=25,ButtonTime=27,
        HitKindSlot=370,HitPointX=371,HitPointY=372,HitRectLeft=373,HitRectTop=374,
        HitRectRight=375,HitRectBottom=376,HitRectValid=377,HitPhaseSlot=378,Activating=379,
        HardStop=380,PhaseSlot=382,FirstPhase=383,Releases=384,FocusSeen=385;
    // 11 records: VK (or button), scan, flags, phase. Separate physical ownership bits
    // survive races between a WM_INPUT delivery and the publication of a new intent.
    const int Count=28,Stack=32,Users=100;
    internal static readonly string StopName=SessionStopName();
    [DllImport("advapi32")] static extern bool GetTokenInformation(IntPtr token,int type,IntPtr data,int size,out int n);
    static string SessionStopName() {
        using(var me=System.Security.Principal.WindowsIdentity.GetCurrent()) {
            int n;
            byte* groups=stackalloc byte[256];
            // TokenLogonSid returns TOKEN_GROUPS. SID_AND_ATTRIBUTES is aligned to 8 on x64.
            if(!GetTokenInformation(me.Token,28,(IntPtr)groups,256,out n) || *(int*)groups!=1)
                throw new InvalidOperationException("LOGON_SID");
            var sid=new System.Security.Principal.SecurityIdentifier(*(IntPtr*)(groups+8));
            return @"Local\winpilot-mcp.Stop."+Process.GetCurrentProcess().SessionId+"."+sid.Value;
        }
    }
    internal EventWaitHandle stopEvent, releasedEvent;
    internal void WatchStop() {
        stopEvent=new EventWaitHandle(false,EventResetMode.ManualReset,StopName);
        releasedEvent=new EventWaitHandle(false,EventResetMode.ManualReset,StopName+".released");
        releasedEvent.Reset();
    }
    internal bool Clear {get {return this[State]==0 && this[Count]==0 && this[InFlight]==0 && this[ReleaseError]==0;}}
    // Reserved v1 layout. Headless leases do not depend on a UI heartbeat.
    internal const int UiBeat=8, Visible=26;
    internal const int HeartbeatTimeoutMs=220, SemanticHeartbeatTimeoutMs=2600, MaxDownMs=25;
    const int ApprovalTimeoutMs=80;
    internal const int RELEASED=0,INTENDED_DOWN=1,ACTIVE_DOWN=2;
    internal enum Fault {None, Button, Human, Focus, Disconnect, InputExit, GuardExit,
        Heartbeat, Expired, Stop, Occupied, SendFailed, Unavailable, RawFailed, Desktop, InvalidControl,
        SENSITIVE, UIA_TIMEOUT, TARGET_CHANGED, OCCLUDED, FOCUS_UNKNOWN, CAPTURE_CONFLICT,
        READBACK_UNAVAILABLE, VALUE_MISMATCH, EDIT_TIMEOUT, READBACK_LIMIT}
    internal enum Stage {resolve, focus, arm, down, hold, up, verify}
    internal void At(Stage phase) {this[PhaseSlot]=(int)phase;}
    internal enum HitKind {None=0, SelfGuard=1, SelfStopBar=2, OtherWindow=3, DisabledTarget=4,
        CursorMismatch=5, NoWindow=6}
    internal enum HitPhase {None=0, PreMoveEnd=1, PreMoveStart=2, PostMoveStart=3, PrePressStart=4,
        DragMove=5, PreReleaseEnd=6, MoveCheck=7}
    internal static string HitKindName(int kind) {
        switch((HitKind)kind) {
            case HitKind.SelfGuard: return "self_guard";
            case HitKind.SelfStopBar: return "self_stop_bar";
            case HitKind.OtherWindow: return "other_window";
            case HitKind.DisabledTarget: return "disabled_target";
            case HitKind.CursorMismatch: return "cursor_mismatch";
            case HitKind.NoWindow: return "no_window";
            default: return null;
        }
    }
    internal static string HitPhaseName(int phase) {
        switch((HitPhase)phase) {
            case HitPhase.PreMoveEnd: return "pre_move_end";
            case HitPhase.PreMoveStart: return "pre_move_start";
            case HitPhase.PostMoveStart: return "post_move_start";
            case HitPhase.PrePressStart: return "pre_press_start";
            case HitPhase.DragMove: return "drag_move";
            case HitPhase.PreReleaseEnd: return "pre_release_end";
            case HitPhase.MoveCheck: return "move_check";
            default: return null;
        }
    }
    readonly MemoryMappedFile file;
    readonly MemoryMappedViewAccessor view;
    readonly long* slots;
    readonly Mutex writer;
    internal readonly EventWaitHandle wake, ack;
    internal readonly Permit permit;
    internal readonly WaitHandle parent;
    readonly WaitHandle[] approval;
    internal readonly bool guard;
    internal WaitHandle peer;
    [DllImport("kernel32",EntryPoint="GetTickCount64")] internal static extern long Tick();
    [DllImport("kernel32",SetLastError=true)] static extern IntPtr OpenProcess(int mask,bool inherit,int id);
    [DllImport("user32")] internal static extern short GetAsyncKeyState(int key);
    [DllImport("user32",SetLastError=true)] static extern uint SendInput(uint count,INPUT[] input,int size);
    [DllImport("user32")] static extern IntPtr WindowFromPoint(Target.Point p);
    [DllImport("user32")] static extern int GetWindowThreadProcessId(IntPtr w,out int pid);
    [DllImport("user32")] static extern bool GetWindowRect(IntPtr w,out Target.Rect r);
    [DllImport("user32")] static extern bool IsWindowEnabled(IntPtr w);
    [DllImport("user32")] static extern bool GetCursorPos(out Target.Point p);

    [StructLayout(LayoutKind.Explicit,Size=40)]
    struct INPUT {
        [FieldOffset(0)] public uint type;
        [FieldOffset(8)] public int x;
        [FieldOffset(12)] public int y;
        [FieldOffset(16)] public int data;
        [FieldOffset(20)] public uint mouseFlags;
        [FieldOffset(32)] public IntPtr mouseTag;
        [FieldOffset(8)] public ushort vk;
        [FieldOffset(10)] public ushort scan;
        [FieldOffset(12)] public uint flags;
        [FieldOffset(24)] public IntPtr tag;
    }
    [DllImport("kernel32")] internal static extern int GetCurrentThreadId();
    [DllImport("kernel32")] static extern IntPtr OpenThread(int mask,bool inherit,int tid);
    internal WaitHandle writerThread;
    internal class ProcessSignal : WaitHandle {
        internal ProcessSignal(int pid,bool thread=false) {
            IntPtr h=thread?OpenThread(0x100000,false,pid):OpenProcess(0x100000,false,pid);
            if(h==IntPtr.Zero) throw new InvalidOperationException("PEER_UNAVAILABLE");
            SafeWaitHandle=new SafeWaitHandle(h,true);
        }
    }
    readonly WaitHandle owner;
    readonly ProcessSignal leafProcess;
    public void Dispose() {
        if(stopEvent!=null) stopEvent.Dispose();
        if(releasedEvent!=null) releasedEvent.Dispose();
        if(peer!=null && peer!=owner) peer.Dispose();
        if(writerThread!=null) writerThread.Dispose();
        if(leafProcess!=null) leafProcess.Dispose();
        if(parent!=null) parent.Dispose();
        if(writer!=null) writer.Dispose();
        if(wake!=null) wake.Dispose();
        if(ack!=null) ack.Dispose();
        if(view!=null) {
            if(slots!=null) view.SafeMemoryMappedViewHandle.ReleasePointer();
            view.Dispose();
        }
        if(file!=null) file.Dispose();
    }
    internal Ledger(Permit p,bool isGuard,WaitHandle input=null) {
        owner=input;
        try {
            permit=p;
            guard=isGuard;
            string name=p.Name;
            parent=new ProcessSignal(p.parent);
            file=guard?MemoryMappedFile.CreateNew(name,4096):MemoryMappedFile.OpenExisting(name);
            view=file.CreateViewAccessor(0,4096);
            byte* basePtr=null;
            view.SafeMemoryMappedViewHandle.AcquirePointer(ref basePtr);
            slots=(long*)basePtr;
            writer=new Mutex(false,name+".writer");
            wake=new EventWaitHandle(false,EventResetMode.AutoReset,name+".wake");
            ack=new EventWaitHandle(false,EventResetMode.AutoReset,name+".ack");
            if(guard) {
                this[Epoch]=p.epoch;
                At(Stage.arm);
                this[GuardPid]=Process.GetCurrentProcess().Id;
                this[Tag]=(uint)Guid.NewGuid().GetHashCode() | 1U;
            } else {
                if(this[GuardPid]!=p.watchdog || this[Epoch]!=p.epoch || this[InputPid]!=0)
                    throw new InvalidOperationException("STALE_LEASE");
                peer=new ProcessSignal(p.watchdog);
                if(p.surface!=null) leafProcess=new ProcessSignal(p.surface.child_pid);
                approval=new WaitHandle[]{peer,parent,ack};
            }
        } catch {Dispose();throw;}
    }
    internal void Attach() {
        if(owner!=null && this[InputPid]!=permit.input_pid) throw new InvalidOperationException("PEER");
        peer=owner??new ProcessSignal((int)this[InputPid]);
        writerThread=new ProcessSignal((int)this[WriterTid],true);
    }
    internal long this[int i] {
        get {return Interlocked.Read(ref slots[i]);}
        set {Interlocked.Exchange(ref slots[i],value);}
    }
    internal bool Halted {get {return this[Reason]!=0 || this[Epoch]!=permit.epoch;}}
    internal void Halt(Fault reason) {
        long at=Wire.Now;
        // Preserve the first diagnostic reason, but never let Human win a
        // race against a stop, lost peer or failed safety monitor.
        switch(reason) {
            case Fault.Button: case Fault.Stop: case Fault.Disconnect:
            case Fault.InputExit: case Fault.GuardExit: case Fault.Heartbeat:
            case Fault.Unavailable: case Fault.RawFailed: case Fault.Desktop:
            case Fault.InvalidControl:
                this[HardStop]=1;
                break;
        }
        if(reason==Fault.Human || reason==Fault.Button) this[Manual]=1;
        long phase=this[PhaseSlot];
        if(Interlocked.CompareExchange(ref slots[Reason],(int)reason,0)==0) {
            this[FirstPhase]=phase;
            this[BeginStop]=at;
            this[Epoch]=0;
        }
        ack.Set();
        wake.Set();
    }
    internal static Fault NativeFault(InvalidOperationException e) {
        if(e.Message=="FOCUS") return Fault.Focus;
        if(e.Message=="DESKTOP") return Fault.Desktop;
        Fault fault;
        return Enum.TryParse(e.Message,out fault) && fault!=Fault.None &&
               fault.ToString()==e.Message?fault:Fault.Unavailable;
    }
    void CheckBoundSurface() {
        var s=permit.surface;
        try {
            if(!guard && leafProcess.WaitOne(0)) {Halt(Fault.TARGET_CHANGED);return;}
            long focused=permit.target.SurfaceFocus(s,guard);
            if(focused==s.child_hwnd) this[FocusSeen]=1;
            else if(!s.focus_only || this[FocusSeen]!=0 || focused!=s.initial_focus) Halt(Fault.Focus);
            if(!guard && permit.op=="mouse" && this[Downs]>this[Ups]) {
                Target.Point point;
                if(!GetCursorPos(out point) || !permit.target.Hit(point,false,s)) Halt(Fault.OCCLUDED);
            }
        } catch(InvalidOperationException e) {Halt(NativeFault(e));}
    }
    internal bool Check() {
        if (Halted) return false;
        if (parent.WaitOne(0)) Halt(Fault.Disconnect);
        else if (peer!=null && peer.WaitOne(0)) Halt(guard?Fault.InputExit:Fault.GuardExit);
        else if (Tick()>=permit.deadline_ms) Halt(Fault.Expired);
        else if (this[Count]>0 && Wire.Now>=this[Expires]) Halt(Fault.Expired);
        else if (this[Armed]!=0 && Wire.Now-this[guard?InputBeat:GuardBeat]>Wire.Ms(
                (permit.Extension && this[InFlight]!=0)?SemanticHeartbeatTimeoutMs:HeartbeatTimeoutMs))
            Halt(Fault.Heartbeat);
        else if (permit.op=="activate_window") {
            var foreground=Target.GetForegroundWindow();
            if(permit.previous==null || !permit.target.ActivationReady(allowRestore:true) ||
               !(foreground==permit.previous.Handle && permit.previous.ActivationReady() ||
                 this[Activating]!=0 && foreground==permit.target.Handle)) Halt(Fault.Focus);
        }
        else if (permit.surface!=null) CheckBoundSurface();
        else if (!permit.target.Ready(permit.op=="fill_credential" && Vault.Web(permit.expected_target)?"browser_password":permit.op)) Halt(Fault.Focus);
        return !Halted;
    }
    internal static bool Occupied() {
        for(int vk=1;vk<255;vk++) if(vk!=7 && GetAsyncKeyState(vk)<0) return true;
        return false;
    }
    bool Enter(int timeout) {
        try {return writer.WaitOne(timeout);}
        catch(AbandonedMutexException) {return true;}
    }
    INPUT Event(bool up,ushort? scan=null) {
        bool pulse=permit.pulse;
        return new INPUT {type=1,vk=pulse?(ushort)135:(ushort)0,
            scan=pulse?(ushort)0:(scan??(ushort)this[Key]),flags=(pulse?0U:4U)|(up?2U:0U),tag=new IntPtr(this[Tag])};
    }

    internal void HumanDown(int vk) {
        if(vk>=1 && vk<=255) this[Users+vk]=1;
        if(vk==(permit.pulse?135:231)) this[UserOwned]=1;
    }
    internal static int Absolute(int pixel,int start,int span) {
        long offset=(long)pixel-start;
        if(span<1 || span>65536 || offset<0 || offset>=span) throw new InvalidOperationException("DESKTOP");
        return (int)((offset*65536L+32768)/span);
    }
    INPUT Mouse(uint flags,int data=0) {
        return new INPUT{mouseFlags=flags,data=data,mouseTag=new IntPtr(this[Tag])};
    }
    static bool IsWinPilotProcess(int pid) {
        if(pid<=0) return false;
        try {
            using(var proc=Process.GetProcessById(pid))
                return proc.ProcessName.StartsWith("WinPilot",StringComparison.OrdinalIgnoreCase);
        } catch {return false;}
    }
    internal static HitKind ClassifyHit(IntPtr hit,IntPtr root,int ownerPid,bool enabled,
        Target target,long guardHwnd,int guardPid,Func<int,bool> isWinPilotPid) {
        if(hit==IntPtr.Zero) return HitKind.NoWindow;
        IntPtr top=root!=IntPtr.Zero?root:hit;
        if((guardHwnd!=0 && top.ToInt64()==guardHwnd) || (guardPid!=0 && ownerPid==guardPid))
            return HitKind.SelfGuard;
        if(ownerPid!=0 && isWinPilotPid!=null && isWinPilotPid(ownerPid))
            return HitKind.SelfStopBar;
        if(target!=null && top==target.Handle && ownerPid==target.pid && !enabled)
            return HitKind.DisabledTarget;
        return HitKind.OtherWindow;
    }
    internal void RecordHitEvidence(HitKind kind,Target.Point point,Target.Rect rect,bool hasRect,HitPhase phase) {
        if(Interlocked.CompareExchange(ref slots[HitKindSlot],-1,0)!=0) return;
        this[HitPointX]=point.x;
        this[HitPointY]=point.y;
        this[HitPhaseSlot]=(int)phase;
        if(hasRect) {
            this[HitRectLeft]=rect.left;
            this[HitRectTop]=rect.top;
            this[HitRectRight]=rect.right;
            this[HitRectBottom]=rect.bottom;
            this[HitRectValid]=1;
        }
        this[HitKindSlot]=(int)kind;
    }
    internal bool CheckHit(Target.Point point,bool cursor,HitPhase phase) {
        if(!Check()) return false;
        if(permit.target.Hit(point,cursor,permit.surface)) return true;
        if(!Check()) return false;
        Target.Point probe=point;
        if(cursor) {
            Target.Point actual;
            if(!GetCursorPos(out actual) || Math.Abs(actual.x-point.x)>1 || Math.Abs(actual.y-point.y)>1) {
                RecordHitEvidence(HitKind.CursorMismatch,point,new Target.Rect(),false,phase);
                Halt(Fault.OCCLUDED);
                return false;
            }
            probe=actual;
        }
        IntPtr hit=WindowFromPoint(probe);
        IntPtr root=hit!=IntPtr.Zero?Target.GetAncestor(hit,2):IntPtr.Zero;
        if(root==IntPtr.Zero) root=hit;
        int owner=0;
        if(hit!=IntPtr.Zero) GetWindowThreadProcessId(hit,out owner);
        bool enabled=hit!=IntPtr.Zero && IsWindowEnabled(hit);
        Target.Rect rect=new Target.Rect();
        bool hasRect=root!=IntPtr.Zero && (GetWindowRect(root,out rect) || (hit!=root && GetWindowRect(hit,out rect)));
        HitKind kind=ClassifyHit(hit,root,owner,enabled,permit.target,0,(int)this[GuardPid],IsWinPilotProcess);
        RecordHitEvidence(kind,probe,rect,hasRect,phase);
        Halt(Fault.OCCLUDED);
        return false;
    }
    internal bool Move(Target.Point point,int wheel=0) {
        if(!CheckHit(point,wheel!=0,HitPhase.MoveCheck) || !Enter(3)) return false;
        try {
            var e=Mouse(wheel==0?0xc001U:0x800U,wheel);
            if(wheel==0) {
                e.x=Absolute(point.x,Target.GetSystemMetrics(76),Target.GetSystemMetrics(78));
                e.y=Absolute(point.y,Target.GetSystemMetrics(77),Target.GetSystemMetrics(79));
            }
            this[InFlight]=1;
            if(Halted || SendInput(1,new[]{e},40)!=1) return false;
            this[Sent]++;
            return true;
        } finally {this[InFlight]=0;writer.ReleaseMutex();}
    }
    internal bool Conflict() {
        for(int k=1;k<255;k++) {
            if(k==7 || k==16 || k==17 || k==18 || GetAsyncKeyState(k)>=0) continue;
            bool held=false;
            for(int i=0;i<this[Count];i++) {
                int slot=Stack+i*4;
                if(this[slot]==k && this[slot+3]==ACTIVE_DOWN) {held=true;break;}
            }
            if(!held || this[Users+k]!=0) return true;
        }
        return false;
    }
    INPUT SplitEvent(int slot,bool up) {
        int vk=(int)this[slot];
        if(vk==1 || vk==2 || vk==4) {
            uint flag=vk==1?2U:vk==2?8U:32U;
            return Mouse(up?flag*2:flag);
        }
        ushort scan=(ushort)this[slot+1];
        return new INPUT{type=1,vk=scan==0?(ushort)vk:(ushort)0,scan=scan,
            flags=(uint)this[slot+2] | (up?2U:0U),tag=new IntPtr(this[Tag])};
    }
    internal bool Press(int vk,int scan=0,bool extended=false,Target.Point? at=null) {
        At(Stage.down);
        if(!Check() || !Enter(3)) return false;
        try {
            int index=(int)this[Count],slot=Stack+4*index;
            if(index>=11 || vk<=0 || vk>=255 || this[Users+vk]!=0 ||
               GetAsyncKeyState(vk)<0 || Conflict()) {Halt(Fault.Occupied);return false;}
            this[slot]=vk; this[slot+1]=scan;
            this[slot+2]=(scan==0?0:8)|(extended?1:0);
            this[slot+3]=INTENDED_DOWN;
            if(index==0) this[Expires]=Wire.Now+Wire.Ms(permit.op=="key_hold"?permit.duration_ms+25:
                permit.op=="mouse"?Math.Max(500,permit.duration_ms+200):
                permit.op=="type_text"?ApprovalTimeoutMs+MaxDownMs:500);
            this[Count]=index+1;
            long n=this[Ask]+1;
            this[Ask]=n;
            wake.Set();
            if(WaitHandle.WaitAny(approval,ApprovalTimeoutMs)!=2 || this[Ack]!=n) {
                Halt(Fault.Unavailable);return false;
            }
            if(!Check()) return false;
            if(this[Users+vk]!=0 || Conflict()) {Halt(Fault.Occupied);return false;}
            if(at.HasValue && !CheckHit(at.Value,true,HitPhase.PrePressStart)) return false;
            var e=SplitEvent(slot,false);
            this[InFlight]=1;
            if(Halted || SendInput(1,new[]{e},40)!=1) return false;
            if(permit.op=="key_hold") this[Expires]=Wire.Now+Wire.Ms(permit.duration_ms+10);
            this[slot+3]=ACTIVE_DOWN;
            this[Downs]++; this[Sent]++;
            At(Stage.hold);
            return true;
        } finally {this[InFlight]=0;writer.ReleaseMutex();}
    }
    bool Unwind() {
        bool ok=true;
        for(int i=(int)this[Count]-1;i>=0;i--) {
            int slot=Stack+4*i,vk=(int)this[slot];
            long state=this[slot+3];
            if(state==RELEASED) continue;
            if(this[Users+vk]==0 && (state==ACTIVE_DOWN ||
               (this[InFlight]!=0 && GetAsyncKeyState(vk)<0))) {
                if(SendInput(1,new[]{SplitEvent(slot,true)},40)!=1) {
                    this[ReleaseError]=(uint)Marshal.GetLastWin32Error() | 0x100000000L;
                    Halt(Fault.SendFailed);
                    ok=false;
                    continue;
                }
                this[LastUp]=Wire.Now;
                this[Ups]++; this[Sent]++; this[Releases]++;
            }
            this[slot+3]=RELEASED;
        }
        if(ok) this[Count]=0;
        return ok;
    }

    // Unicode packets use one SendInput for both halves of a surrogate pair.
    internal bool Down(int offset,int units) {
        At(Stage.down);
        if(!Check() || !Enter(4)) return false;
        try {
            if (this[State]!=RELEASED || Occupied()) {Halt(Fault.Occupied);return false;}
            this[Key]=permit.pulse?135:permit.text[offset];
            this[State]=INTENDED_DOWN;
            long n=this[Ask]+1;
            this[Ask]=n;
            wake.Set();
            int signal=WaitHandle.WaitAny(approval,ApprovalTimeoutMs);
            if(!Check() || signal!=2 || this[Ack]!=n ||
               this[UserOwned]!=0 || Occupied()) {
                this[State]=RELEASED;
                Halt(Fault.Unavailable);
                return false;
            }
            // No cancellation point or intervening input between surrogate halves.
            var batch=permit.pulse?new[]{Event(false)}:new INPUT[units*2];
            if(!permit.pulse) for(int i=0;i<units;i++) {
                char value=permit.text[offset+i];
                batch[i*2]=Event(false,value);
                batch[i*2+1]=Event(true,value);
            }
            this[Expires]=Wire.Now+Wire.Ms(MaxDownMs);
            this[InFlight]=1;
            if (Halted) {this[InFlight]=0; this[State]=RELEASED; return false;}
            uint sent=SendInput((uint)batch.Length,batch,40);
            if(sent>0) {
                this[Downs]+=(sent+1)/2;
                // A short SendInput can leave only the last submitted unit down.
                if(sent>=3) {
                    this[Key]=permit.text[offset+(int)(sent-1)/2];
                    this[Ups]+=(sent-1)/2;
                }
                this[State]=ACTIVE_DOWN;
                if(sent%2==0) Released();
            } else this[State]=RELEASED;
            this[InFlight]=0;
            this[Sent]+=sent;
            if(sent!=batch.Length) {Halt(Fault.SendFailed);return false;}
            At(Stage.hold);
            return true;
        } finally {writer.ReleaseMutex();}
    }
    // Never publish a secret scan unit to the shared ledger. Only VK_PACKET may
    // need cleanup. Keep a surrogate pair in the same native call.
    internal bool Secret(char* chars,int length,Func<bool> stillBound) {
        INPUT* batch=stackalloc INPUT[4];
        for(int i=0;i<length;) {
            Beat(InputBeat);
            int count=Char.IsHighSurrogate(chars[i])?4:2;
            if(!Check() || !stillBound() || !Check() || i+count/2>length || !Enter(3)) return false;
            try {
                if(Occupied()) return false;
                this[Key]=0;
                this[State] = INTENDED_DOWN;
                for(int j=0;j<count;j++) batch[j]=Event((j&1)!=0,chars[i+j/2]);
                this[Expires]=Wire.Now+Wire.Ms(MaxDownMs);
                this[InFlight]=1;
                if(Halted) return false;
                uint n=SendSecret((uint)count,batch,40);
                this[State]=(n&1)==1?ACTIVE_DOWN:RELEASED;
                this[InFlight]=0;
                if(n!=count) return false;
                i+=count/2;
            } finally {
                for(int j=0;j<4;j++) batch[j]=new INPUT();
                writer.ReleaseMutex();
            }
        }
        return true;
    }
    [DllImport("user32",EntryPoint="SendInput")]
    static extern uint SendSecret(uint count,INPUT* input,int size);
    void Released() {
        this[LastUp]=Wire.Now;
        this[State]=RELEASED;
        this[Ups]++;
    }
    // Guard.Release must not acknowledge a stop while a provider call is
    // outstanding. The writer mutex is also held by the existing input path.
    internal void Semantic(Action dispatch) {
        if(!permit.Extension || !Enter(3)) throw new InvalidOperationException("PERMIT");
        try {
            this[InFlight]=1;
            if(!Check() || this[Armed]==0 || this[Sent]!=0)
                throw new InvalidOperationException("PERMIT");
            if(permit.op=="activate_window") this[Activating]=1;
            this[Sent]=1;
            if(Halted) throw new InvalidOperationException("PERMIT");
            dispatch();
        } finally {
            this[InFlight]=0;
            writer.ReleaseMutex();
        }
    }
    internal bool Release(int writerTimeoutMs=3) {
        if(!Enter(writerTimeoutMs)) return false;
        try {
            if(!Unwind()) return false;
            if(this[State]!=RELEASED) {
                bool down=GetAsyncKeyState(permit.pulse?135:231)<0;
                if (this[UserOwned]!=0 || (this[State]==INTENDED_DOWN && (!down || this[InFlight]==0)))
                    this[State]=RELEASED;
                else if (SendInput(1,new[]{Event(true)},40)==1) {
                    Released();this[Sent]++;this[Releases]++;
                }
                else {this[ReleaseError]=(uint)Marshal.GetLastWin32Error() | 0x100000000L; Halt(Fault.SendFailed); return false;}
            }
            this[InFlight]=0;
            if(Halted && this[EndStop]==0) this[EndStop]=Wire.Now;
            return true;
        } finally {writer.ReleaseMutex();}
    }
    // Publishing InputPid lets Watchdog attach and arm. Until then the
    // readiness, stop and deadline checks run without a heartbeat lease.
    internal bool ArmWriter(int pid) {
        At(Stage.arm);
        if(!Check()) return false;
        if(Occupied()) {Halt(Fault.Occupied);return false;}
        Beat(InputBeat);
        this[WriterTid]=GetCurrentThreadId();
        this[InputPid]=pid;
        wake.Set();
        while(this[Armed]==0 && Check()) {Beat(InputBeat);Thread.Sleep(1);}
        return Check() && this[Armed]!=0;
    }
    internal void Beat(int slot) {this[slot]=Wire.Now;}
    internal Dictionary<string,object> Report() {
        long start=this[BeginStop],end=this[EndStop];
        int hitKind=(int)this[HitKindSlot];
        if(hitKind<0) hitKind=0;
        return new Dictionary<string,object> {
            {"ok",!Halted && this[Finished]==1},
            {"code",((Fault)this[Reason]).ToString()},
            {"signalled",this[Reason]==(int)Fault.Stop},
            {"in_flight_cleared",this[InFlight]==0},
            {"held_keys_empty",this[Count]==0 && this[State]==0},
            {"verified",Clear},
            {"stage",((Stage)this[Halted?FirstPhase:PhaseSlot]).ToString()},
            {"release",this[Releases]},
            {"sent",this[Sent]},
            {"downs",this[Downs]},
            {"ups",this[Ups]},
            {"state",this[State]},
            {"raw",this[Raw]},
            {"release_error",this[ReleaseError]},
            {"inflight",this[InFlight]},
            {"t0",start},
            {"t1",end},
            {"button",this[ButtonTime]},
            {"last_up",this[LastUp]},
            {"frequency",Stopwatch.Frequency},
            {"stop_ms",end>=start && start!=0?(end-start)*1000.0/Stopwatch.Frequency:-1},
            {"manual",this[Manual]!=0},
            {"guard_slot","none"},
            {"guard_rect",(int[])null},
            {"stop_bar_rect",(int[])null},
            {"hit_kind",HitKindName(hitKind)},
            {"hit_point",hitKind>0?new[]{(int)this[HitPointX],(int)this[HitPointY]}:null},
            {"hit_rect",hitKind>0 && this[HitRectValid]!=0?new[]{(int)this[HitRectLeft],(int)this[HitRectTop],(int)this[HitRectRight],(int)this[HitRectBottom]}:null},
            {"hit_phase",hitKind>0?HitPhaseName((int)this[HitPhaseSlot]):null}
        };
    }
}
