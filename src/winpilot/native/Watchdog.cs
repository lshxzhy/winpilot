using System;
using System.Collections.Generic;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using F=Ledger.Fault;

// Only the in-flight lease is revoked. A new writer uses the current generation.
internal sealed class Interlock {
    // Serialize generation updates across processes within the logon session.
    readonly Mutex gate=new Mutex(false,@"Global\winpilot-mcp.Permit."+
        System.Security.Principal.WindowsIdentity.GetCurrent().User.Value);
    readonly MemoryMappedFile memory=MemoryMappedFile.CreateOrOpen(Ledger.StopName+".pause",16);
    readonly MemoryMappedViewAccessor shared;
    internal Interlock() {shared=memory.CreateViewAccessor();}
    internal long Version {get {return shared.ReadInt64(0);}}
    T Serial<T>(Func<T> change) {
        try {gate.WaitOne();} catch(AbandonedMutexException) {}
        try {return change();} finally {gate.ReleaseMutex();}
    }
    internal bool Arm(long expected) {
        return Serial(()=>expected==Version);
    }
    void Retire(Action revoke) {
        Serial(delegate {
            shared.Write(0,Version+1);
            if(revoke!=null) revoke();
            return true;
        });
    }
    internal void Stop(Action revoke) {Retire(revoke);}
    internal void Finish() {Retire(null);}
}

internal static class Watchdog {
    [DllImport("kernel32")] static extern uint WTSGetActiveConsoleSessionId();
    [DllImport("user32")] static extern uint GetMessageTime();
    static class Store {internal static readonly Interlock Value=new Interlock();}

    sealed class ActionButton : Button {
        internal Action down;
        protected override void WndProc(ref Message m) {
            if(m.Msg==0x21) {m.Result=new IntPtr(3);return;}
            if(m.Msg==0x201 && down!=null) down();
            base.WndProc(ref m);
        }
    }
    // This listener outlives individual physical leases: the first Escape
    // already interrupts Input. No RPC or window key message feeds the pair.
    internal sealed class EscapePair {
        const int VK_ESCAPE=0x1b, LLKHF_INJECTED=0x10;
        bool held;
        long first=-1;
        IntPtr keyboard;
        internal bool Feed(int key,bool up,int flags,IntPtr device,long at) {
            // RAWKEYBOARD is not KBDLLHOOKSTRUCT. Accept only plain make/break
            // from a real device; reject injected markers and extended flags.
            if(device==IntPtr.Zero || (flags&LLKHF_INJECTED)!=0 || (flags&~1)!=0 || key!=VK_ESCAPE)
                return false;
            if(up) {
                if(device==keyboard) held=false;
                return false;
            }
            if(held) return false;
            held=true;
            bool pair=device==keyboard && first>=0 && at>first && at-first<=450;
            keyboard=device;
            first=pair?-1:at;
            return pair;
        }
    }
    sealed class EscapeSink : NativeWindow, IDisposable {
        [StructLayout(LayoutKind.Sequential)]
        struct Device {public ushort page,usage;public int flags;public IntPtr target;}
        [DllImport("user32")] static extern bool RegisterRawInputDevices(Device[] list,uint count,int size);
        [DllImport("user32")] static extern uint GetRawInputData(IntPtr input,uint command,IntPtr data,ref uint size,uint header);
        readonly EscapePair pair=new EscapePair();
        readonly IntPtr raw=Marshal.AllocHGlobal(64);
        readonly bool notify;
        readonly uint session=(uint)Process.GetCurrentProcess().SessionId;
        internal EscapeSink(bool send) {
            notify=send;
            CreateHandle(new CreateParams {Parent=new IntPtr(-3)});
            var keyboard=new Device {page=1,usage=6,flags=0x100,target=Handle};
            if(!RegisterRawInputDevices(new[]{keyboard},1,Marshal.SizeOf(typeof(Device))))
                throw new InvalidOperationException("RAW_FAILED");
        }
        protected override void WndProc(ref Message m) {
            if(m.Msg==0xff) {
                uint size=64;
                if(GetRawInputData(m.LParam,0x10000003,raw,ref size,24)==40 &&
                   Marshal.ReadInt32(raw)==1 && Marshal.ReadInt16(raw,24)==1 &&
                   WTSGetActiveConsoleSessionId()==session) {
                    int flags=Marshal.ReadInt16(raw,26);
                    long now=Ledger.Tick(), at=now-unchecked((uint)now-GetMessageTime());
                    if(pair.Feed(Marshal.ReadInt16(raw,30),(flags&1)!=0,flags,Marshal.ReadIntPtr(raw,8),at)) {
                        StopAll();
                        if(notify) Wire.Send(new {physical_double_esc=true,captured_t0_ms=at});
                    }
                }
            }
            base.WndProc(ref m);
        }
        public void Dispose() {
            DestroyHandle();
            Marshal.FreeHGlobal(raw);
        }
    }
    static void Listen() {
        if(!String.IsNullOrEmpty(Environment.GetEnvironmentVariable("WINPILOT_MCP_TEST_NAMESPACE")))
            throw new InvalidOperationException("TEST_NAMESPACE_NO_PHYSICAL_INPUT");
        using(var listener=new EscapeSink(true)) {
            Wire.Send(new {ready=true,pid=Process.GetCurrentProcess().Id});
            // Parent death/EOF ends this process. Input bytes are never commands.
            new Thread(delegate() {Wire.In.ReadByte();Environment.Exit(0);}) {IsBackground=true}.Start();
            Application.Run();
        }
    }
    static void Signal(string name) {
        if(String.IsNullOrEmpty(name)) return;
        try {using(var signal=EventWaitHandle.OpenExisting(name)) signal.Set();}
        catch(WaitHandleCannotBeOpenedException) {}
        catch(UnauthorizedAccessException) {}
    }
    static void StopAll() {
        // Signal immediately, before waiting for the generation mutex.
        Signal(Ledger.StopName);
        Signal(Environment.GetEnvironmentVariable("WINPILOT_MCP_STOP_ALL"));
        Store.Value.Stop(()=>Signal(Ledger.StopName));
    }
    sealed class PanelForm : Form {
        bool closing;
        protected override bool ShowWithoutActivation {get {return true;}}
        protected override CreateParams CreateParams {
            get {var p=base.CreateParams;p.ExStyle|=0x08000088;return p;}
        }
        internal PanelForm() {
            Text="WinPilot · Stop all";
            TopMost=true;
            ShowInTaskbar=false;
            FormBorderStyle=FormBorderStyle.None;
            StartPosition=FormStartPosition.Manual;
            AutoScaleMode=AutoScaleMode.None;
            float scale;
            using(var g=Graphics.FromHwnd(IntPtr.Zero)) scale=Math.Max(1f,g.DpiX/96f);
            var rect=PanelBounds(Screen.PrimaryScreen.WorkingArea,scale);
            Font=new Font("Microsoft YaHei UI",12*scale,GraphicsUnit.Pixel);
            Bounds=rect;
            var b=new ActionButton {Text="Stop all",TabStop=false,
                BackColor=Color.Firebrick,ForeColor=Color.White,FlatStyle=FlatStyle.Flat};
            b.Dock=DockStyle.Fill;
            b.down=StopAll;
            Controls.Add(b);
            Shown+=delegate {
                Console.WriteLine("ready");
                new Thread(delegate() {
                    while(Console.ReadLine()!=null) {}
                    BeginInvoke(new Action(delegate {closing=true;Close();}));
                }) {IsBackground=true}.Start();
            };
        }
        protected override void OnFormClosing(FormClosingEventArgs e) {
            // daemon.monitor_panel treats unexpected exit as a global stop.
            // Managed panels follow their owner's stdin lifetime, not WM_CLOSE.
            if(!closing && e.CloseReason==CloseReason.UserClosing &&
               !String.IsNullOrEmpty(Environment.GetEnvironmentVariable("WINPILOT_MCP_STOP_ALL"))) e.Cancel=true;
            base.OnFormClosing(e);
        }
    }
    // Standalone --panel belongs to daemon.py, never to an input lease.
    static Rectangle PanelBounds(Rectangle work,float scale) {
        int width=(int)(174*scale);
        return new Rectangle(work.Right-width-(int)(16*scale),work.Top+(int)(164*scale),
            width,(int)(36*scale));
    }
    static bool IsStop(string frame) {
        // JavaScriptSerializer alone accepts duplicate keys and loose JS syntax.
        // Require exactly two JSON members before decoding names and values.
        const string ws=@"[ \t\r\n]*";
        const string word=@"""(?:[a-z]|\\u[0-9a-fA-F]{4}){1,6}""";
        const string member=word+ws+":"+ws+"(?:1|"+word+")";
        if(!Regex.IsMatch(frame,@"\A"+ws+"\\{"+ws+member+ws+","+ws+member+ws+@"\}"+ws+@"\z")) return false;
        var fields=new JavaScriptSerializer().Deserialize<Dictionary<string,object>>(frame);
        object version,method;
        return fields.Count==2 && fields.TryGetValue("v",out version) && Object.Equals(version,1) &&
            fields.TryGetValue("method",out method) && Object.Equals(method,"stop");
    }
    static void Supervise(Ledger l) {
        try {
            long start=Wire.Now;
            WaitHandle[] wait={l.stopEvent,l.wake,l.parent};
            while(!l.Halted && l[Ledger.Finished]==0) {
                long now=Wire.Now;
                l.Beat(Ledger.GuardBeat);
                if(l.peer==null && l[Ledger.InputPid]!=0) {
                    l.Attach();
                    wait=new WaitHandle[]{l.stopEvent,l.wake,l.parent,l.peer,l.writerThread};
                    l[Ledger.Armed]=1;
                }
                if (l.peer==null && now-start>Wire.Ms(3000)) l.Halt(F.Expired);
                if (!l.Check()) break;
                if(l[Ledger.Ask]!=l[Ledger.Ack]) {
                    if(l[Ledger.UserOwned]!=0 || l.Conflict()) l.Halt(F.Occupied);
                    else {l[Ledger.Ack]=l[Ledger.Ask];l.ack.Set();}
                }
                if(l[Ledger.State]==Ledger.ACTIVE_DOWN && Wire.Now>=l[Ledger.Expires]) l.Release();
                int signaled=WaitHandle.WaitAny(wait,4);
                if(signaled==0) l.Halt(F.Stop);
                if(signaled==2) l.Halt(F.Disconnect);
                if(signaled==3 && l[Ledger.Finished]==0) l.Halt(F.InputExit);
                // Windows signals the writer thread before it finishes tearing
                // down the CLR process. A normal return has already unwound.
                if(signaled==4) {
                    if(!l.Clear) l.Halt(F.InputExit);
                    else wait=new WaitHandle[]{l.stopEvent,l.wake,l.parent,l.peer};
                }
            }
        } catch {l.Halt(F.Unavailable);}
        if(l.Halted) {
            // Halt already revoked the lease. Wait only for a preempted writer
            // or a failed release, never delay the first attempt.
            const int cleanupMs=180;
            long deadline=Wire.Now+Wire.Ms(cleanupMs);
            int remaining=cleanupMs;
            while(!l.Release(remaining) && Wire.Now<deadline) {
                Thread.Sleep(1);
                remaining=(int)((deadline-Wire.Now)*1000/Stopwatch.Frequency);
                if(remaining<=0) break;
            }
        }
        if(l.peer!=null && l.peer.WaitOne(0)) l[Ledger.Raw]=0;
        if(l.Clear) l.releasedEvent.Set();
        // Cancellation stops sends immediately; only the supervisor waits for
        // the old input loop to retire. A dead/hung peer is not a soft pause.
        if(l[Ledger.Manual]!=0 && l[Ledger.HardStop]==0) {
            long until=Wire.Now+Wire.Ms(180);
            while(l[Ledger.Finished]==0 && Wire.Now<until) {
                if(l.peer!=null && l.peer.WaitOne(0)) break;
                Thread.Sleep(1);
            }
            if(l[Ledger.Finished]==0) l.Halt(F.InputExit);
        }
    }

    // Only this reader touches stdin. The supervisor never blocks on a stop packet.
    // A late control frame cannot retain a pointer into a retired mapping.
    static readonly object gate=new object();
    static Ledger current;
    static bool disconnected;
    static readonly BlockingCollection<Permit> requests=new BlockingCollection<Permit>(1);
    static void ReadRequests(bool legacy) {
        F fault=F.Disconnect;
        try {
            for(;;) {
                var frame=Wire.ReadFrame();
                var p=new JavaScriptSerializer().Deserialize<Permit>(frame);
                if(p.method==null) {
                    if(!requests.TryAdd(p)) throw new InvalidDataException();
                    continue;
                }
                lock(gate) {
                    if(current==null) continue;
                    var active=current.permit;
                    if(!legacy && (p.instance!=active.instance || p.epoch!=active.epoch ||
                        p.input_pid!=active.input_pid || p.nonce!=active.nonce)) continue;
                    current.Halt((legacy?IsStop(frame):p.v==1 && p.method=="stop")?F.Stop:F.InvalidControl);
                }
            }
        } catch(IOException) {}
        catch {fault=F.InvalidControl;}
        finally {
            lock(gate) {
                disconnected=true;
                if(current!=null) current.Halt(fault);
            }
            requests.CompleteAdding();
        }
    }
    static void Serve(string instance,int pid) {
        bool legacy=instance==null;
        if(!String.IsNullOrEmpty(Environment.GetEnvironmentVariable("WINPILOT_MCP_TEST_NAMESPACE")))
            throw new InvalidOperationException("TEST_NAMESPACE_NO_PHYSICAL_INPUT");
        Thread.CurrentThread.Priority=ThreadPriority.AboveNormal;
        long generation=0;
        string previous=null;
        using(var owner=legacy?null:new Ledger.ProcessSignal(pid))
        using(var mutex=new Mutex(false,@"Local\winpilot-mcp.Physical.v1")) {
            new Thread(delegate(){ReadRequests(legacy);}) {IsBackground=true}.Start();
            foreach(var p in requests.GetConsumingEnumerable()) {
                if(!legacy) {
                    if(owner.WaitOne(0)) return;
                    if(p.input_pid!=pid || p.instance!=instance || p.epoch<=generation || p.nonce==previous)
                        throw new InvalidOperationException("STALE_LEASE");
                    generation=p.epoch;
                    previous=p.nonce;
                }
                bool owns;
                try {owns=mutex.WaitOne(0);} catch(AbandonedMutexException) {owns=true;}
                if(!owns) {Wire.Send(new {ok=false,code="BUSY",effect="none"});return;}
                Dictionary<string,object> result;
                bool raised=Timing.timeBeginPeriod(1)==0;
                try {
                    var store=Store.Value;
                    long expected=store.Version;
                    using(var l=new Ledger(p,true,owner)) {
                        // First use must not compile the unwind path after a crash.
                        if(!l.Release()) throw new InvalidOperationException("LOCKED");
                        l.WatchStop();
                        if(!store.Arm(expected) || l.stopEvent.WaitOne(0))
                            throw new InvalidOperationException("LOCKED");
                        lock(gate) {
                            if(disconnected) return;
                            current=l;
                        }
                        try {
                            l.Beat(Ledger.GuardBeat);
                            Wire.Send(new {ok=true,pid=Process.GetCurrentProcess().Id,
                                p.instance,p.epoch,p.nonce,p.input_pid,hwnd=0,stop=0,recover=0});
                            Supervise(l);
                        } finally {lock(gate) current=null;}
                        store.Finish();
                        result=l.Report();
                        if(!legacy) {
                            result["instance"]=p.instance;
                            result["epoch"]=p.epoch;
                            result["nonce"]=p.nonce;
                            result["input_pid"]=p.input_pid;
                        }
                    }
                } finally {
                    mutex.ReleaseMutex();
                    if(raised) Timing.timeEndPeriod(1);
                }
                Wire.Send(result);
                if(legacy || !(bool)result["verified"]) return;
            }
        }
    }
    static object StopNow() {
        bool signalled=false,verified=false;
        try {
            using(var stop=EventWaitHandle.OpenExisting(Ledger.StopName)) {
                EventWaitHandle released=null;
                try {released=EventWaitHandle.OpenExisting(Ledger.StopName+".released");}
                catch(WaitHandleCannotBeOpenedException) {}
                catch(UnauthorizedAccessException) {}
                using(released) {
                    signalled=stop.Set();
                    verified=signalled && released!=null && released.WaitOne(45);
                }
            }
        } catch(WaitHandleCannotBeOpenedException) {}
        return new {ok=verified,signalled,verified,in_flight_cleared=verified,held_keys_empty=verified,
            release_error=verified?0:-1};
    }
    [STAThread] static void Main(string[] args) {
        Timing.DisableTimerThrottling();
        Target.SetProcessDpiAwarenessContext(new IntPtr(-4));
        try {
            if(args.Length==3 && args[0]=="--serve-headless") {
                Serve(Guid.ParseExact(args[2],"N").ToString("N"),Int32.Parse(args[1]));
                return;
            }
            if(args.Length>0 && args[0]!="--framed") {
                Wire.Lines=true;
                switch(args[0]) {
                    case "--panel":
                        if(!String.IsNullOrEmpty(Environment.GetEnvironmentVariable("WINPILOT_MCP_TEST_NAMESPACE")))
                            throw new InvalidOperationException("TEST_NAMESPACE_NO_PHYSICAL_INPUT");
                        using(var sink=new EscapeSink(false)) Application.Run(new PanelForm());
                        return;
                    case "--physical-esc": Listen();return;
                    case "--stop": Wire.Send(StopNow()); return;
                    case "--vault-add": Vault.Add(args); return;
                    case "--confirm-cred": Confirm.Run(args); return;
                    case "--confirm-host": Confirm.Host(args); return;
                    default: throw new InvalidOperationException("ARGUMENT");
                }
            }
            Serve(null,0);
        } catch(Exception e) {Wire.Error(e);}
    }
}
