using System;
using System.IO;
using System.Collections.Generic;
using System.Text;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;
using System.Windows.Automation;
using F=Ledger.Fault;

internal sealed class Input : NativeWindow {
    internal sealed class InputPermit : Permit {
        public uint input_stamp {get;set;}
        public string sequence_identity {get;set;}
        public string expected_value {get;set;}
        object _holdBefore, _holdAfter;
        internal bool _holdBeforeSet, _holdAfterSet;
        public object hold_before_ms {
            get { return _holdBefore; }
            set { _holdBefore = value; _holdBeforeSet = true; }
        }
        public object hold_after_ms {
            get { return _holdAfter; }
            set { _holdAfter = value; _holdAfterSet = true; }
        }
        internal int HoldBeforeMs { get { return _holdBefore is int ? (int)_holdBefore : 0; } }
        internal int HoldAfterMs { get { return _holdAfter is int ? (int)_holdAfter : 0; } }
    }
    internal const int DragGuardMarginMs = 100;
    internal static bool DragWithinGuardBudget(int durationMs, int holdBeforeMs, int holdAfterMs) {
        int stepsMs = 20 * (durationMs == 0 ? 6 : Math.Max(1, durationMs / 20));
        int guardLimitMs = Math.Max(500, durationMs + 200);
        return (long)holdBeforeMs + stepsMs + holdAfterMs + 6 <= guardLimitMs - DragGuardMarginMs;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Device {public ushort page,usage;public int flags;public IntPtr target;}
    [DllImport("user32",SetLastError=true)] static extern bool RegisterRawInputDevices(Device[] list,uint count,int size);
    [DllImport("user32")] static extern uint GetRawInputData(IntPtr raw,uint command,IntPtr data,ref uint size,uint header);
    [DllImport("user32")] static extern bool PostMessage(IntPtr w,int msg,IntPtr a,IntPtr b);
    [DllImport("user32",CharSet=CharSet.Unicode)]
    static extern IntPtr SendMessageTimeout(IntPtr w,int msg,out int start,out int end,
        int flags,int timeout,out IntPtr result);
    [DllImport("user32",CharSet=CharSet.Unicode)]
    static extern IntPtr SendMessageTimeout(IntPtr w,int msg,IntPtr a,IntPtr b,
        int flags,int timeout,out IntPtr result);
    [DllImport("user32")] static extern uint MapVirtualKey(uint value,uint mode);
    readonly Ledger l;
    readonly IntPtr raw=Marshal.AllocHGlobal(128);
    const int Quit=0x8011;
    Input(Ledger ledger) {
        l=ledger;
        CreateHandle(new CreateParams {Parent=new IntPtr(-3)});
    }
    void MonitorRaw(bool enabled) {
        var devices=new Device[2];
        for(int i=0;i<2;i++) devices[i]=new Device {page=1,usage=(ushort)(i==0?2:6),
            flags=enabled?0x100:1,target=enabled?Handle:IntPtr.Zero};
        if(!RegisterRawInputDevices(devices,2,Marshal.SizeOf(typeof(Device)))) l.Halt(F.RawFailed);
        else l[Ledger.Raw]=enabled?1:0;
    }
    protected override void WndProc(ref Message m) {
        if(m.Msg==0xff) {
            uint size=128;
            uint bytes=GetRawInputData(m.LParam,0x10000003,raw,ref size,24);
            bool own=false;
            if(bytes>=40 && bytes<=128) {
                bool injected=Marshal.ReadIntPtr(raw,8)==IntPtr.Zero;
                if(Marshal.ReadInt32(raw)==1) {
                    int vk=Marshal.ReadInt16(raw,30);
                    own=injected && (uint)Marshal.ReadInt32(raw,36)==(uint)l[Ledger.Tag];
                    int flags=Marshal.ReadInt16(raw,26);
                    if(!own && (flags&1)==0) {
                        if(vk>=16 && vk<=18) {
                            int sc=Marshal.ReadInt16(raw,24);
                            vk=(int)MapVirtualKey((uint)(sc|((flags&2)!=0?0xe000:0)),3);
                        }
                        l.HumanDown(vk);
                    }
                } else if(bytes>=48 && Marshal.ReadInt32(raw)==0) {
                    // x64 RAWINPUTHEADER (24) + RAWMOUSE.ulExtraInformation (20).
                    own=injected && (uint)Marshal.ReadInt32(raw,44)==(uint)l[Ledger.Tag];
                    int buttons=Marshal.ReadInt16(raw,28);
                    if(!own) foreach(int k in new[]{1,2,4})
                        if((buttons&(k==1?1:k==2?4:16))!=0) l.HumanDown(k);
                }
            }
            // Human takeover is local to this physical lease, not the global stop event.
            if(!own) {l.Halt(F.Human);l.Release();}
        }
        if(m.Msg==Quit) {Application.ExitThread();return;}
        base.WndProc(ref m);
    }
    // SendInput only queues events. Bound the backlog and drain the last batch
    // before returning, without reading the contents of the trusted EDIT.
    int WaitForCaret(int minimum) {
        long until=Wire.Now+Wire.Ms(750);
        while(l.Check()) {
            l.Beat(Ledger.InputBeat);
            if(readback && Wire.Now>=until) return -1; // e.g. EM_LIMITTEXT; leave time for readback
            int start,end;
            IntPtr result;
            if(SendMessageTimeout(new IntPtr(l.permit.target.focus),0xB0,out start,out end,
                0x22,10,out result)!=IntPtr.Zero && start>=minimum) return start; // EM_GETSEL
            // Back off in proportion to the remaining queue. Delay still
            // checks the guard every 1-2 ms; always confirm with EM_GETSEL.
            if(!Delay(Math.Max(1,Math.Min(32,2*(minimum-start))))) break;
        }
        return -1;
    }
    static int VirtualKey(string name) {
        switch(name.ToUpperInvariant()) {
            case "CTRL": case "CONTROL": return 0xa2;
            case "SHIFT": return 0xa0;
            case "ALT": return 0xa4;
            case "WIN": return 0x5b;
            case "ESC": return 27;
        }
        Keys k;
        if(!Enum.TryParse<Keys>(name,true,out k) || (int)k<8 || (int)k>=255 ||
           !Enum.IsDefined(typeof(Keys),k) || name.Contains(",") || Char.IsDigit(name[0]))
            throw new InvalidOperationException("KEY_NAME");
        if(k==Keys.ControlKey || k==Keys.ShiftKey || k==Keys.Menu || k==Keys.Packet)
            throw new InvalidOperationException("KEY_NAME");
        return (int)k;
    }
    bool Delay(int ms) {
        long until=Wire.Now+Wire.Ms(ms);
        do {
            l.Beat(Ledger.InputBeat);
            if(!l.Check()) return false;
            if(l.peer.WaitOne(Math.Min(2,ms))) {l.Halt(F.GuardExit);return false;}
        } while(Wire.Now<until);
        return l.Check();
    }
    [DllImport("user32")] static extern IntPtr WindowFromPoint(Target.Point p);
    [DllImport("user32")] static extern IntPtr GetDlgItem(IntPtr w,int id);
    [DllImport("user32",CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr w,StringBuilder b,int size);
    bool confirmation;
    static bool IsConfirm(Target t,IntPtr w,bool folderOnly) {
        if(t.ClassName!="#32770" || w==IntPtr.Zero || w!=GetDlgItem(t.Handle,1) ||
           !t.LocalControl((int)w.ToInt64()) || !IsWindowEnabled(w)) return false;
        var cls=new StringBuilder(128);
        if(GetClassName(w,cls,128)==0 || cls.ToString()!="Button") return false;
        var ptr=Marshal.AllocHGlobal(256);
        try {
            long n=EditMessage(w,0xD,128,ptr);
            if(n<=0 || n>=127) return false;
            string label=Marshal.PtrToStringUni(ptr,(int)n).Replace("&","").Trim().ToLowerInvariant();
            return label=="select folder" || label=="选择文件夹" || label=="选择文件夹(s)" ||
                !folderOnly && (label=="open" || label=="打开" || label=="打开(o)" ||
                                label=="ok" || label=="确定");
        } finally {Marshal.FreeHGlobal(ptr);}
    }
    static bool FolderField(IntPtr dialog,IntPtr field) {
        const int GA_PARENT=1;
        var parent=Target.GetAncestor(field,GA_PARENT);
        if(parent==dialog) return field==GetDlgItem(dialog,0x480);
        // The legacy 1148 control must actually contain this edit. A
        // sibling with the right ID cannot authorize an unrelated field.
        var combo=GetDlgItem(dialog,0x47c);
        var cls=new StringBuilder(128);
        return combo!=IntPtr.Zero && Target.GetAncestor(parent,GA_PARENT)==combo &&
            GetClassName(parent,cls,128)>0 && cls.ToString()=="ComboBox" &&
            GetClassName(combo,cls,128)>0 && cls.ToString()=="ComboBoxEx32";
    }
    static void VerifyFolder(Target t,IntPtr field,string expected) {
        if(!IsConfirm(t,GetDlgItem(t.Handle,1),true) || !Target.PlainEdit(field) ||
           !t.LocalControl((int)field.ToInt64()) || (GetWindowLong(field,-16)&4)!=0 ||
           !FolderField(t.Handle,field) || EditMessage(t.Handle,0x400,0,IntPtr.Zero)!=0x534b0001)
            throw new InvalidOperationException("MANUAL_ONLY");
        VerifyText(field,expected);
    }
    bool Mouse(Permit p) {
        var a=p.target.Position(p.x.Value,p.y.Value,p.coord_space);
        var b=p.action=="drag"?p.target.Position(p.x2.Value,p.y2.Value,p.coord_space):a;
        int button=p.action=="right_click" || p.button=="right"?2:p.button=="middle"?4:1;
        if(!l.CheckHit(b,false,Ledger.HitPhase.PreMoveEnd) || !l.Move(a) || !Delay(5) ||
           !l.CheckHit(a,true,Ledger.HitPhase.PostMoveStart)) return false;
        if(p.action=="hover") return true;
        if(p.action=="wheel") return l.Move(a,p.delta);
        var ip=p as InputPermit;
        int holdBefore=ip!=null?ip.HoldBeforeMs:0;
        int holdAfter=ip!=null?ip.HoldAfterMs:0;
        if(p.action=="click" && button==1 && p.target.ClassName=="#32770")
            confirmation=IsConfirm(p.target,WindowFromPoint(a),false);
        for(int n=0;n<(p.action=="double_click"?2:1);n++) {
            if(!l.CheckHit(a,true,Ledger.HitPhase.PrePressStart) || !l.Press(button)) return false;
            if(p.action=="drag") {
                if(holdBefore>0 && !Delay(holdBefore)) return false;
                int steps=20,dt=p.duration_ms==0?6:Math.Max(1,p.duration_ms/steps);
                for(int i=1;i<=steps;i++) {
                    var next=DragStepPoint(a,b,i,steps);
                    if(!Delay(dt) || !l.Move(next)) return false;
                }
                if(holdAfter>0 && !Delay(holdAfter)) return false;
            }
            if(!Delay(6) || !l.CheckHit(b,true,Ledger.HitPhase.PreReleaseEnd) || !l.Release() || !Delay(12)) return false;
        }
        return true;
    }
    bool Dispatch(Permit p) {
        if(p.op=="mouse") return Mouse(p);
        if(p.op=="hotkey") {
            var local=p as InputPermit;
            if(local!=null && local.sequence_identity!=null) {
                p.target.CheckPolicy();
                var field=new IntPtr(p.target.focus);
                if(p.target.identity!=local.sequence_identity || !Target.PlainEdit(field) ||
                   !p.target.LocalControl((int)p.target.focus)) throw new InvalidOperationException("TARGET_CHANGED");
                CheckEdit(field);
                bool found=false;
                foreach(var node in BoundTree.Walk(p.target,CheckLease)) {
                    if(node.role==ControlType.Edit.ProgrammaticName &&
                       (long)(uint)node.element.Cached.NativeWindowHandle==p.target.focus) found=true;
                }
                if(!found) throw new InvalidOperationException("UIA_REF_STALE");
                if(local.expected_value!=null) {
                    VerifyFolder(p.target,field,local.expected_value);
                    confirmation=true;
                }
                var info=new LastInput {size=8};
                p.target.CheckPolicy();
                if(!GetLastInputInfo(ref info) || info.time!=local.input_stamp) {
                    l.Halt(F.Human);
                    return false;
                }
                if(!l.Check() || Ledger.Occupied()) return false;
            }
            foreach(string name in p.keys) {
                int k=VirtualKey(name);
                bool ext=(k>=33 && k<=46) || (k>=91 && k<=93) || k==163 || k==165 || k==111;
                if(!l.Press(k,0,ext)) return false;
            }
            return Delay(8);
        }
        if(p.op=="key_hold") {
            int vk=(int)MapVirtualKey((uint)(p.scancode|(p.extended?0xe000:0)),3);
            return vk>=8 && l.Press(vk,p.scancode,p.extended) && Delay(p.duration_ms);
        }
        if(p.op=="fill_credential") {
            bucket=Vault.Fill(p,l);
            return bucket!=null;
        }
        return false;
    }
    static F ProbeFault(InvalidOperationException e) {
        switch(e.Message) {
            case "SENSITIVE": return F.SENSITIVE;
            case "UIA_TIMEOUT": return F.UIA_TIMEOUT;
            case "TARGET_CHANGED": return F.TARGET_CHANGED;
            default: return F.Unavailable;
        }
    }
    // Keep slow provider calls off the input thread. A timed-out probe has
    // no access to the ledger and cannot issue input when it returns.
    static bool WaitForProbe(Thread probe,Ledger ledger,long deadline) {
        probe.Start();
        do {
            if(ledger!=null) {
                ledger.Beat(Ledger.InputBeat);
                if(!ledger.Check()) return false;
            }
            long remaining=(deadline-Wire.Now)*1000/Stopwatch.Frequency;
            if(remaining<=0) break;
            int slice=(int)Math.Min(10,remaining);
            if(probe.Join(slice) && Wire.Now<=deadline)
                return ledger==null || ledger.Check();
        } while(Wire.Now<deadline);
        throw new InvalidOperationException("UIA_TIMEOUT");
    }
    static bool CheckTextFocus(Target target,Ledger ledger=null,int[] expectedId=null) {
        if(target.PasswordStyle) throw new InvalidOperationException("SENSITIVE");
        if(!target.Ready("type_text")) throw new InvalidOperationException("TARGET_CHANGED");
        bool classic=target.IsClassicEdit;
        if(target.HasEditStyles) {
            IntPtr mask;
            if(SendMessageTimeout(new IntPtr(target.focus),0x00D2 /* EM_GETPASSWORDCHAR */,
                IntPtr.Zero,IntPtr.Zero,0x22,20,out mask)==IntPtr.Zero)
                throw new InvalidOperationException("UIA_TIMEOUT");
            if(mask!=IntPtr.Zero) throw new InvalidOperationException("SENSITIVE");
        }
        bool recheck=ledger!=null;
        long deadline=Wire.Now+Wire.Ms(classic || recheck ? 450 : 1000);
        string error="FOCUS_UNKNOWN";
        var probe=new Thread(()=>{
            try {
                var request=new CacheRequest();
                request.Add(AutomationElement.ProcessIdProperty);
                request.Add(AutomationElement.IsPasswordProperty);
                AutomationElement focused;
                // EDIT has its own verified HWND. Shared HWNDs need the logical focus.
                using(request.Activate()) {
                    focused=classic ? AutomationElement.FromHandle(new IntPtr(target.focus))
                                    : AutomationElement.FocusedElement;
                }
                if(focused==null) return;
                if(focused.Cached.ProcessId!=target.pid) error="TARGET_CHANGED";
                else if(focused.Cached.IsPassword) error="SENSITIVE";
                else if(expectedId!=null && !Automation.Compare(expectedId,focused.GetRuntimeId()))
                    error="TARGET_CHANGED";
                else error=null;
            } catch {error="FOCUS_UNKNOWN";}
        }) {IsBackground=true};
        probe.SetApartmentState(ApartmentState.MTA);
        if(!WaitForProbe(probe,ledger,deadline)) return false;
        if(error!=null) throw new InvalidOperationException(error);
        if(!target.Ready("type_text")) throw new InvalidOperationException("TARGET_CHANGED");
        return true;
    }
    bool WaitForField(Target target) {
        long deadline=Wire.Now+Wire.Ms(120);
        // Sent messages can overtake queued input. Give Tab/Enter a turn
        // before checking responsiveness, then recheck the logical UIA field.
        if(!Delay(10)) return false;
        bool responded=false;
        var probe=new Thread(()=>{
            IntPtr result;
            responded=SendMessageTimeout(new IntPtr(target.focus),0 /* WM_NULL */,
                IntPtr.Zero,IntPtr.Zero,0x22 /* ABORTIFHUNG | ERRORONEXIT */,100,out result)!=IntPtr.Zero;
        }) {IsBackground=true};
        if(!WaitForProbe(probe,l,deadline)) return false;
        if(!responded) throw new InvalidOperationException("UIA_TIMEOUT");
        return true;
    }
    // Read only the bound editor; never serialize text, selections or UIA IDs.
    // All offsets and verified lengths count UTF-16 units, with CRLF normalized to LF.
    sealed class TextState {
        internal string left,selected,right;
        internal int[] id;
        internal static string LF(string text) {return text.Replace("\r\n","\n").Replace('\r','\n');}
        internal static TextState Read(Target t) {
            if(!t.Ready("type_text")) throw new InvalidOperationException("TARGET_CHANGED");
            var state=new TextState();
            if(t.IsClassicEdit) {
                var w=new IntPtr(t.focus);
                CheckEdit(w);
                int start,end;
                IntPtr result;
                if(SendMessageTimeout(w,0xB0,out start,out end,0x22,50,out result)==IntPtr.Zero)
                    throw new InvalidOperationException("EDIT_TIMEOUT");
                int n=checked((int)EditMessage(w,0xE,0,IntPtr.Zero));
                if(n<0 || n>1048576) throw new InvalidOperationException("READBACK_LIMIT");
                var ptr=Marshal.AllocHGlobal((n+2)*2);
                try {
                    int got=checked((int)EditMessage(w,0xD,n+2,ptr));
                    if(got>n || start<0 || end<start || end>got)
                        throw new InvalidOperationException("VALUE_MISMATCH");
                    string value=Marshal.PtrToStringUni(ptr,got);
                    state.left=LF(value.Substring(0,start));
                    state.selected=LF(value.Substring(start,end-start));
                    state.right=LF(value.Substring(end));
                } finally {Marshal.FreeHGlobal(ptr);}
                CheckEdit(w);
            } else {
                var el=AutomationElement.FocusedElement;
                if(el==null || !el.Current.HasKeyboardFocus) throw new InvalidOperationException("TARGET_CHANGED");
                BoundTree.Check(t,el,true);
                state.id=el.GetRuntimeId();
                object pattern;
                if(!el.TryGetCurrentPattern(TextPattern.Pattern,out pattern))
                    throw new InvalidOperationException("READBACK_UNAVAILABLE");
                var doc=(TextPattern)pattern;
                var ranges=doc.GetSelection();
                if(ranges.Length!=1) throw new InvalidOperationException("READBACK_UNAVAILABLE");
                var left=doc.DocumentRange.Clone();
                var right=doc.DocumentRange.Clone();
                left.MoveEndpointByRange(System.Windows.Automation.Text.TextPatternRangeEndpoint.End,
                    ranges[0],System.Windows.Automation.Text.TextPatternRangeEndpoint.Start);
                right.MoveEndpointByRange(System.Windows.Automation.Text.TextPatternRangeEndpoint.Start,
                    ranges[0],System.Windows.Automation.Text.TextPatternRangeEndpoint.End);
                state.left=LF(left.GetText(-1));
                state.selected=LF(ranges[0].GetText(-1));
                state.right=LF(right.GetText(-1));
                BoundTree.Check(t,el,true);
                if(!el.Current.HasKeyboardFocus) throw new InvalidOperationException("TARGET_CHANGED");
            }
            if(!t.Ready("type_text")) throw new InvalidOperationException("TARGET_CHANGED");
            return state;
        }
        internal int Match(TextState now,string text) {
            if(id!=null && !Automation.Compare(id,now.id)) throw new InvalidOperationException("TARGET_CHANGED");
            if(now.selected.Length!=0 || now.right!=right ||
               !now.left.StartsWith(left,StringComparison.Ordinal)) return 0;
            int n=0;
            while(n<text.Length && left.Length+n<now.left.Length && text[n]==now.left[left.Length+n]) n++;
            if(n>0 && Char.IsHighSurrogate(text[n-1])) n--;
            return n==text.Length && now.left.Length!=left.Length+n ? 0 : n;
        }
    }
    TextState ReadTyping(Target t) {
        TextState result=null;
        string error="READBACK_UNAVAILABLE";
        var probe=new Thread(()=>{
            try {result=TextState.Read(t);}
            catch(InvalidOperationException e) {error=e.Message;}
            catch {}
        }) {IsBackground=true};
        probe.SetApartmentState(ApartmentState.MTA);
        if(!WaitForProbe(probe,l,Wire.Now+Wire.Ms(900))) return null;
        if(result==null) throw new InvalidOperationException(error);
        return result;
    }
    bool readback;
    int verifiedUnits;
    bool TypeText(Permit p) {
        readback=p.op=="type_text" && (p.text.Length>128 || p.text.Split('\n').Length>4);
        if(!readback) return TypePackets(p);
        var before=ReadTyping(p.target);
        if(before==null) return false;
        bool sent=TypePackets(p,before);
        return VerifyPrefix(p,before,p.text.Length) && sent;
    }
    bool VerifyPrefix(Permit p,TextState before,int units) {
        // Async editors may lag; only repeat the read, never send another packet.
        long until=Wire.Now+Wire.Ms(650);
        do {
            var now=ReadTyping(p.target);
            if(now==null) break;
            verifiedUnits=before.Match(now,p.text.Substring(0,units));
            if(verifiedUnits==units) return true;
        } while(Wire.Now<until && Delay(15));
        return false;
    }
    bool TypePackets(Permit p,TextState before=null) {
        bool classic=p.target.IsClassicEdit;
        int caret=classic?WaitForCaret(0):0;
        if(caret<0) return false;
        // A slow EDIT can keep SendInput inside the writer lock for tens
        // of ms. Re-authorize smaller packets; bound the unconfirmed tail.
        const int batch=8, checkpoint=32;
        int pending=0;
        for(int i=0;i<p.text.Length;) {
            l.Beat(Ledger.InputBeat);
            if(before!=null && i-verifiedUnits>=128) {
                // Mid-packet GETSEL/GETTEXT must not race a queued tail.
                if(classic && WaitForCaret(caret+pending)<0) return false;
                if(!VerifyPrefix(p,before,i)) return false;
            }
            char c=p.text[i];
            if(c=='\n' || c=='\t') {
                if(c=='\n' && p.newline_mode=="shift_enter" && !l.Press(0xA0)) return false;
                if(!l.Press(c=='\t'?0x09:0x0D) || !l.Release()) return false;
                i++;
                // EDIT inserts CRLF, RichEdit can insert just CR. Use the actual
                // position as the next baseline. Tab may instead move focus.
                if(classic) {
                    caret=WaitForCaret(caret+1);
                    if(caret<0) return false;
                } else if(i<p.text.Length) {
                    // Tab/Enter can change the logical field without changing HWND.
                    if(!WaitForField(p.target) || !CheckTextFocus(p.target,l,before==null?null:before.id)) return false;
                }
                continue;
            }
            // Async editors may coalesce VK_PACKETs. Authorize just one scalar.
            int units=p.PacketUnits(i,classic?Math.Min(batch,checkpoint-pending):1);
            if(!l.Down(i,units)) return false;
            i+=units;
            if(classic) {
                pending+=units;
                bool drain=i==p.text.Length || p.text[i]=='\n' || p.text[i]=='\t';
                if(drain || pending==checkpoint || (pending==checkpoint-1 && Char.IsHighSurrogate(p.text[i]))) {
                    // Allow a short queue during steady input so a slow EDIT
                    // can keep painting. Fully drain before control keys and EOF.
                    caret+=pending;
                    if(WaitForCaret(drain?caret:caret-batch)<0) return false;
                    pending=0;
                }
            } else if(i<p.text.Length && !Delay(4)) return false;
        }
        return true;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct LastInput {internal uint size,time;}
    [DllImport("user32")] static extern bool GetLastInputInfo(ref LastInput info);
    [DllImport("user32")] static extern bool ShowWindow(IntPtr hwnd,int command);
    [DllImport("user32")] static extern bool SetForegroundWindow(IntPtr hwnd);
    internal static bool Quiet(uint now,uint last) {
        // Reject future timestamps as well as recent input (32-bit wrap).
        uint elapsed=unchecked(now-last);
        return elapsed>=3000 && elapsed<=Int32.MaxValue;
    }
    static void CheckActivation(Permit p) {
        p.previous.Verify();
        p.previous.CheckPolicy();
        if(p.previous.PasswordStyle || p.target.PasswordStyle) throw new InvalidOperationException("SENSITIVE");
        if(Target.GetForegroundWindow()!=p.previous.Handle || !p.target.ActivationReady(allowRestore:true) ||
           !p.previous.ActivationReady()) throw new InvalidOperationException("TARGET_CHANGED");
        var info=new LastInput {size=8};
        if(!GetLastInputInfo(ref info) || !Quiet((uint)Ledger.Tick(),info.time))
            throw new InvalidOperationException("HUMAN_ACTIVE_FOREGROUND");
    }
    internal static void CheckPattern(bool enabled,bool readOnly,bool supported) {
        if(!enabled) throw new InvalidOperationException("UIA_DISABLED");
        if(readOnly) throw new InvalidOperationException("READ_ONLY");
        if(!supported) throw new InvalidOperationException("PATTERN_UNSUPPORTED");
    }
    void CheckReady() {
        if(!l.Check()) throw new InvalidOperationException("PERMIT");
    }
    void CheckLease() {
        l.Beat(Ledger.InputBeat);
        CheckReady();
        if(l[Ledger.Armed]==0) throw new InvalidOperationException("PERMIT");
    }
    internal static BoundTree.Item FindControl(Permit p,Action check,out object value,out object invoke) {
        var match=p.op=="uia_set_value"?BoundTree.FocusedEdit(p.target,p.uia_ref,check):null;
        if(match==null) {
            p.target.CheckScopedPrivacy();
            foreach(var node in BoundTree.Walk(p.target,check)) {
                if(node.reference!=null && node.reference==p.uia_ref) {match=node;break;}
            }
        }
        if(match==null) throw new InvalidOperationException("UIA_REF_STALE");
        var el=match.element;
        BoundTree.Check(p.target,el,true);
        bool hasValue=el.TryGetCurrentPattern(ValuePattern.Pattern,out value);
        bool hasInvoke=el.TryGetCurrentPattern(InvokePattern.Pattern,out invoke);
        bool setting=p.op=="uia_set_value";
        CheckPattern(el.Current.IsEnabled,hasValue && ((ValuePattern)value).Current.IsReadOnly,
            setting?hasValue:hasInvoke);
        return match;
    }
    [DllImport("user32")] static extern int GetWindowLong(IntPtr w,int index);
    [DllImport("user32")] static extern bool IsWindowEnabled(IntPtr w);
    static long EditMessage(IntPtr field,int msg,int count,IntPtr data) {
        IntPtr result;
        if(SendMessageTimeout(field,msg,new IntPtr(count),data,0x22,100,out result)==IntPtr.Zero)
            throw new InvalidOperationException("EDIT_TIMEOUT");
        return result.ToInt64();
    }
    static void CheckEdit(IntPtr field) {
        int style=GetWindowLong(field,-16);
        BoundTree.CheckMask(field,100);
        if(style==0 || (style&0x800)!=0 || !IsWindowEnabled(field))
            throw new InvalidOperationException("READ_ONLY");
    }
    static void VerifyText(IntPtr field,string expected) {
        CheckEdit(field);
        // One extra unit beyond the terminator: a longer value must not match a prefix.
        int size=expected.Length+2;
        var buffer=Marshal.AllocHGlobal(size*2);
        try {
            long got=EditMessage(field,0xD,size,buffer);
            if(got!=expected.Length || !String.Equals(Marshal.PtrToStringUni(buffer,(int)got),
                    expected,StringComparison.Ordinal)) throw new InvalidOperationException("VALUE_MISMATCH");
        } finally {Marshal.FreeHGlobal(buffer);}
    }
    static double Elapsed(long start) {
        return Math.Round((Wire.Now-start)*1000.0/Stopwatch.Frequency,3);
    }
    internal static void WriteEdit(IntPtr field,string text) {
        CheckEdit(field);
        var ptr=Marshal.StringToHGlobalUni(text);
        try {
            if(EditMessage(field,0xC,0,ptr)==0) throw new InvalidOperationException("EDIT_REFUSED");
        } finally {Marshal.ZeroFreeGlobalAllocUnicode(ptr);}
    }
    double resolveMs,writeMs,verifyMs;
    bool checkedValue,classic,invoked,activated,focusedEdit;
    // A browser provider can still expose the old value when SetValue returns.
    // Retry only the read, on the same element. Never normalize or rewrite text.
    internal static void VerifyValue(string expected,Func<string> read) {
        foreach(int delay in new[]{0,15,35,70}) {
            if(delay!=0) Thread.Sleep(delay);
            if(String.Equals(read(),expected,StringComparison.Ordinal)) return;
        }
        throw new InvalidOperationException("VALUE_MISMATCH");
    }
    void SetVerified(Permit p,AutomationElement el,ValuePattern pattern) {
        int handle=el.Current.NativeWindowHandle;
        var field=new IntPtr((long)(uint)handle);
        classic=handle!=0 && el.Current.ControlType==ControlType.Edit && Target.PlainEdit(field);
        if(!p.target.LocalControl(handle)) throw new InvalidOperationException("TARGET_CHANGED");
        long start=Wire.Now;
        try {
            if(classic) {
                WriteEdit(field,p.text);
                // Single-line Edit emits EN_CHANGE itself; do not synthesize a second notification.
                if(p.target.LocalControl(handle) && Target.PlainEdit(field))
                    EditMessage(field,0xB1,p.text.Length,new IntPtr(p.text.Length));
            }
            else pattern.SetValue(p.text);
        } finally {writeMs=Elapsed(start); l.Beat(Ledger.InputBeat);}
        start=Wire.Now;
        try {
            p.target.VerifyFast();
            p.target.CheckPolicy();
            if(classic) {
                BoundTree.Check(p.target,el,true);
                if(!Target.PlainEdit(field) || !p.target.LocalControl(handle) || el.Current.NativeWindowHandle!=handle)
                    throw new InvalidOperationException("TARGET_CHANGED");
                VerifyText(field,p.text);
                focusedEdit=field.ToInt64()==p.target.focus;
            } else VerifyValue(p.text,delegate {
                CheckLease();
                BoundTree.Check(p.target,el,true);
                var current=(ValuePattern)el.GetCurrentPattern(ValuePattern.Pattern);
                if(current.Current.IsReadOnly) throw new InvalidOperationException("READ_ONLY");
                return current.Current.Value;
            });
            checkedValue=true;
        } finally {verifyMs=Elapsed(start);}
    }
    Action Resolve(Permit p) {
        object value,invoke;
        long start=Wire.Now;
        var match=FindControl(p,CheckReady,out value,out invoke);
        resolveMs=Elapsed(start);
        var el=match.element;
        bool setting=p.op=="uia_set_value";
        return delegate {
            var current=BoundTree.Describe(p.target,el,match.depth,match.parent);
            if(current.reference!=p.uia_ref) throw new InvalidOperationException("UIA_REF_STALE");
            BoundTree.Check(p.target,el,true);
            CheckPattern(current.enabled,value!=null && ((ValuePattern)value).Current.IsReadOnly,true);
            if(!setting && p.target.ClassName=="#32770")
                confirmation=IsConfirm(p.target,new IntPtr((long)(uint)el.Current.NativeWindowHandle),false);
            FinalCheck(p);
            l.Beat(Ledger.InputBeat);
            l.Semantic(delegate {
                if(setting) SetVerified(p,el,(ValuePattern)value);
                else {((InvokePattern)invoke).Invoke();invoked=true;}
            });
        };
    }
    void FinalCheck(Permit p) {
        p.target.Verify(activation:p.op=="activate_window");
        p.target.CheckPolicy();
        if(p.op=="activate_window") CheckActivation(p);
        if(Ledger.Occupied()) throw new InvalidOperationException("HUMAN_ACTIVE_FOREGROUND");
        CheckLease();
    }
    class Response {public string grant {get;set;}}
    string extensionError;
    void Extension(Permit p) {
        try {
            // UIA provider startup can block. Resolve read-only before arming.
            CheckReady();
            Action apply=p.op=="activate_window"?null:Resolve(p);
            if(!l.ArmWriter(Self)) return;
            FinalCheck(p);
            // One fresh challenge after provider resolution, over inherited pipes only.
            string challenge=Guid.NewGuid().ToString("N");
            Wire.Send(new {challenge});
            var reply=Wire.Command<Response>();
            if(reply==null || reply.grant!=challenge) throw new InvalidOperationException("PERMIT");
            l.Beat(Ledger.InputBeat);
            if(apply!=null) apply();
            else {
                FinalCheck(p);
                l.Semantic(delegate {
                    if(p.target.Minimized) {
                        ShowWindow(p.target.Handle,9); // SW_RESTORE may itself activate.
                        CheckLease();
                        if(p.target.Minimized) throw new InvalidOperationException("ACTIVATION_FAILED");
                        var restored=Target.Bind(p.hwnd);
                        restored.CheckPolicy();
                        if(restored.PasswordStyle) throw new InvalidOperationException("SENSITIVE");
                        if(restored.pid!=p.pid || restored.started!=p.start_ticks)
                            throw new InvalidOperationException("TARGET_CHANGED");
                        if(restored.ActiveFamily()) {activated=true;return;}
                        CheckActivation(p);
                        CheckLease();
                    }
                    long end=Wire.Now+Wire.Ms(150);
                    SetForegroundWindow(p.target.Handle);
                    do {
                        l.Beat(Ledger.InputBeat);
                        if(p.target.ActiveFamily()) {activated=true;return;}
                        if(Wire.Now>=end || l.Halted) break;
                        Thread.Sleep(5);
                    } while(Wire.Now<end);
                    throw new InvalidOperationException("ACTIVATION_FAILED");
                });
            }
        } catch(Exception e) {
            extensionError=e is InvalidOperationException?Wire.ErrorCode(e):"UIA_FAILED";
            l.Halt(F.SendFailed);
        }
    }
    [DllImport("user32")] static extern bool GetClientRect(IntPtr hwnd,out Target.Rect area);
    [DllImport("user32")] static extern bool ClientToScreen(IntPtr hwnd,ref Target.Point origin);
    static bool SameClient(Target t) {
        Target.Rect area;
        var origin=new Target.Point();
        return GetClientRect(t.Handle,out area) && ClientToScreen(t.Handle,ref origin) &&
            area.Equals(t.area) && origin.Equals(t.client);
    }
    // Only Win32 binding data; Ready rechecks process creation, desktop,
    // foreground, focus ownership, DPI, bounds and hit testing on every use.
    static Target mouseTarget;
    static Target BindMouse(Permit p) {
        var t=mouseTarget;
        if(t!=null && t.hwnd==p.hwnd && t.pid==p.pid && t.started==p.start_ticks &&
           t.Ready("mouse") && SameClient(t)) {
            var cls=new StringBuilder(128);
            if(GetClassName(t.Handle,cls,cls.Capacity)>0 && cls.ToString()==t.ClassName) return t;
        }
        return mouseTarget=Target.Bind(p.hwnd);
    }
    string bucket;
    void RunAction() {
        try {
            var p=l.permit;
            l.Beat(Ledger.InputBeat);
            // Prepare just bound this mouse target. Check the process, client
            // transform and Ready() live instead of enumerating processes again.
            if(p.op=="mouse") {
                p.target.VerifyFast();
                if(!SameClient(p.target)) {l.Halt(F.TARGET_CHANGED);return;}
            } else p.target.Verify();
            if(p.Extension) {Extension(p);return;}
            if(!l.ArmWriter(Self)) return;
            if(p.op!=null && p.op!="type_text") {
                if(!Dispatch(p)) l.Halt(F.SendFailed);
                return;
            }
            if(!p.pulse) {
                if(!TypeText(p)) l.Halt(F.SendFailed);
                return;
            }
            for(int i=0;i<120;i++) {
                l.Beat(Ledger.InputBeat);
                if(!l.Down(i,1)) {l.Halt(F.SendFailed);break;}
                // Diagnostic F24 pulse only. The guard owns the hard expiry;
                // release first instead of racing its fallback for the writer.
                long until=l[Ledger.Expires]-Wire.Ms(6);
                while(Wire.Now<until && l.Check()) {
                    l.Beat(Ledger.InputBeat);
                    if(l.peer.WaitOne(2)) {l.Halt(F.GuardExit);break;}
                }
                if(!l.Release()) {l.Halt(F.SendFailed);break;}
            }
        } catch(InvalidOperationException e) {l.Halt(ProbeFault(e));}
        catch {l.Halt(F.Unavailable);}
        finally {
            if(!l.Release()) l.Halt(F.SendFailed);
            PostMessage(Handle,Quit,IntPtr.Zero,IntPtr.Zero);
        }
    }
    internal static void Validate(Permit p) {
        var ip=p as InputPermit;
        int holdBefore=0, holdAfter=0;
        if(ip!=null) {
            if(ip._holdBeforeSet) {
                if(!(ip.hold_before_ms is int) || p.op!="mouse" || p.action!="drag")
                    throw new InvalidOperationException("MOUSE");
                holdBefore=(int)ip.hold_before_ms;
            }
            if(ip._holdAfterSet) {
                if(!(ip.hold_after_ms is int) || p.op!="mouse" || p.action!="drag")
                    throw new InvalidOperationException("MOUSE");
                holdAfter=(int)ip.hold_after_ms;
            }
            if(holdBefore<0 || holdBefore>300 || holdAfter<0 || holdAfter>300)
                throw new InvalidOperationException("MOUSE");
        }
        if(p.Extension) {
            if(p.pulse || p.deadline_ms<=Ledger.Tick() || p.target==null || p.op_id==null ||
               p.sid==null || p.action!=null || p.keys!=null || p.x!=null || p.y!=null)
                throw new InvalidOperationException("PERMIT");
            if(p.op!="activate_window" && !System.Text.RegularExpressions.Regex.IsMatch(
                p.uia_ref??"", @"\A[a-f0-9]{64}\z")) throw new InvalidOperationException("UIA_REF");
            if(p.op=="uia_set_value") {
                if(p.text==null || p.text.Length>2048) throw new InvalidOperationException("TEXT_LIMIT");
                new UnicodeEncoding(false,false,true).GetByteCount(p.text);
                foreach(char c in p.text) if(Char.IsControl(c)) throw new InvalidOperationException("TEXT_CONTROL");
            } else if(p.text!=null || p.op=="activate_window" && p.uia_ref!=null)
                throw new InvalidOperationException("REQUEST");
        } else if(p.pulse) {
            using(var proc=Process.GetProcessById(p.target.pid))
                if(proc.ProcessName!="Scratch" || proc.MainWindowTitle!="Scratch Editor")
                    throw new InvalidOperationException("DIAGNOSTIC_ONLY");
        } else if(p.op==null || p.op=="type_text") {
            if(p.newline_mode==null) p.newline_mode="reject";
            bool multiline=p.newline_mode=="enter" || p.newline_mode=="shift_enter";
            if(p.newline_mode!="reject" && (!multiline || p.op==null))
                throw new InvalidOperationException("NEWLINE_MODE");
            if(multiline && p.text!=null) p.text=p.text.Replace("\r\n","\n");
            if(String.IsNullOrEmpty(p.text) || p.text.Length>2048) throw new InvalidOperationException("TEXT_LIMIT");
            new UnicodeEncoding(false,false,true).GetByteCount(p.text);
            foreach(char c in p.text)
                if(Char.IsControl(c) && !(multiline && (c=='\n' || c=='\t')))
                    throw new InvalidOperationException("TEXT_CONTROL");
        } else if(p.op=="hotkey") {
            var used=new HashSet<int>();
            if(p.keys==null || p.keys.Length<1 || p.keys.Length>8) throw new InvalidOperationException("KEYS");
            foreach(string key in p.keys) if(!used.Add(VirtualKey(key))) throw new InvalidOperationException("KEYS");
        } else if(p.op=="key_hold") {
            if(p.scancode<1 || p.scancode>127 || p.duration_ms<1 || p.duration_ms>5000)
                throw new InvalidOperationException("HOLD_LIMIT");
        } else if(p.op=="mouse") {
            if(Array.IndexOf(new[]{"click","double_click","right_click","hover","drag","wheel"},p.action)<0 ||
               !p.x.HasValue || !p.y.HasValue || (p.action=="drag" && (!p.x2.HasValue || !p.y2.HasValue)) ||
               (p.action=="wheel" && (p.delta==0 || Math.Abs((long)p.delta)>12000)) ||
               (p.button!=null && p.button!="left" && p.button!="right" && p.button!="middle") ||
               p.duration_ms<0 || p.duration_ms>5000 ||
               (p.action=="drag" && !DragWithinGuardBudget(p.duration_ms,holdBefore,holdAfter)))
                throw new InvalidOperationException("MOUSE");
        } else if(p.op!="fill_credential") throw new InvalidOperationException("OP");
    }
    static NativeChild Child(string part,string args) {
        var path=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"WinPilot"+part+".exe");
        return new NativeChild(path,args);
    }
    [StructLayout(LayoutKind.Sequential)]
    struct BasicInfo {internal IntPtr exit,peb,affinity,priority,pid,parent;}
    [DllImport("ntdll")] static extern int NtQueryInformationProcess(IntPtr handle,int type,
        out BasicInfo info,int size,out int length);
    static int Coordinator() {
        BasicInfo info;
        int length;
        if(NtQueryInformationProcess(new IntPtr(-1),0,out info,Marshal.SizeOf(typeof(BasicInfo)),out length)!=0)
            throw new InvalidOperationException("COORDINATOR");
        return info.parent.ToInt32();
    }
    static Target.Point DragStepPoint(Target.Point a,Target.Point b,int step,int steps) {
        return new Target.Point {
            x=a.x+(int)(((long)b.x-a.x)*step/steps),
            y=a.y+(int)(((long)b.y-a.y)*step/steps)
        };
    }
    static void Prepare(Permit p) {
        if(p.pulse || p.op==null || String.IsNullOrWhiteSpace(p.sid) || String.IsNullOrWhiteSpace(p.op_id))
            throw new InvalidOperationException("REQUEST");
        long now=Ledger.Tick();
        if(p.timeout_ms<=0 || p.deadline_ms<0) throw new InvalidOperationException("DEADLINE");
        // Validate has already normalized CRLF and bounded UTF-16 length.
        int defaultMs=p.op=="type_text"?Math.Max(10000,3000+8*p.text.Length):10000;
        long limit=now+Math.Min(p.timeout_ms??(p.deadline_ms==0?defaultMs:30000),30000);
        p.deadline_ms=p.deadline_ms==0?limit:Math.Min(p.deadline_ms,limit);
        if(p.deadline_ms<=now) throw new InvalidOperationException("DEADLINE");
        var original=p.target;
        bool activating=p.op=="activate_window";
        p.target=p.op=="mouse"?BindMouse(p):activating?Target.BindActivation(p.hwnd):Target.Bind(p.hwnd);
        if(p.Extension) {
            original.Verify(activation:activating);
            if(original.identity!=p.target.identity) throw new InvalidOperationException("TARGET_CHANGED");
            p.target.CheckPolicy();
            if(p.op=="activate_window") {
                p.previous=Target.Bind(Target.GetForegroundWindow().ToInt64());
                CheckActivation(p);
            } else if(!p.target.Ready(p.op)) throw new InvalidOperationException("TARGET_CHANGED");
        }
        if(p.pid!=p.target.pid || p.start_ticks!=p.target.started) throw new InvalidOperationException("TARGET_CHANGED");
        p.v=1;
        p.parent=Coordinator();
        p.input_pid=Self;
        p.instance=Instance;
        p.epoch=checked(++generation);
        p.nonce=Guid.NewGuid().ToString("N");
    }
    // Wire.Serve is serial. No replay after a broken pipe or an uncertain send.
    static readonly string Instance=Guid.NewGuid().ToString("N");
    static readonly int Self=Process.GetCurrentProcess().Id;
    static long generation;
    static NativeChild resident;
    static void CloseGuard() {
        if(resident!=null) resident.Dispose();
        resident=null;
    }
    static NativeChild StartGuard(Permit p,Dictionary<string,object> timing) {
        long start=Wire.Now;
        if(resident==null) resident=Child("Watchdog","--serve-headless "+Self+" "+Instance);
        var g=resident;
        timing["guard_take"]=Elapsed(start);
        Wire.Write(g.Input,new {p.v,p.instance,p.input_pid,p.epoch,p.nonce,p.parent,p.deadline_ms,
            p.target,p.previous,p.op,p.action,p.expected_target});
        var ready=Wire.Receive<Dictionary<string,object>>(g.Output);
        if(!(bool)ready["ok"]) throw new InvalidOperationException(Convert.ToString(ready["code"]));
        if((int)ready["pid"]!=g.Id || !Matches(ready,p)) throw new InvalidOperationException("PEER");
        timing["guard_wait"]=Elapsed(start);
        p.watchdog=g.Id;
        return g;
    }
    static bool Matches(Dictionary<string,object> msg,Permit p) {
        return (string)msg["instance"]==p.instance && Convert.ToInt64(msg["epoch"])==p.epoch &&
            (string)msg["nonce"]==p.nonce && (int)msg["input_pid"]==Self;
    }
    static object Redacted(bool ok,string bucket) {
        return new {ok,status=ok?"filled":"denied",filled_len_bucket=ok?bucket:null,cleared=true};
    }
    static void FinishAction(Dictionary<string,object> result) {
        // A mouse move has an effect even with no key/button transitions.
        if(!(bool)result["ok"] && (bool)result["verified"] && Convert.ToInt64(result["sent"])==0 &&
           Convert.ToInt64(result["downs"])==0 && Convert.ToInt64(result["ups"])==0) {
            result["effect"]="none";
            result["cleared"]=true;
        }
        Wire.Send(result);
    }
    static bool serving;
    [STAThread] static void Main(string[] args) {
        Timing.DisableTimerThrottling();
        Target.SetProcessDpiAwarenessContext(new IntPtr(-4));
        if(args.Length>0 && args[0]=="--serve") {
            Wire.Lines=true;
            serving=true;
            try {
                Wire.Serve<InputPermit>(args,delegate(string[] cli,InputPermit request) {
                    if(cli!=null) throw new InvalidOperationException("MODE");
                    Run(request);
                });
            } finally {
                CloseGuard();
            }
            return;
        }
        Wire.Lines=args.Length==0;
        Run(null);
    }
    static void Run(Permit request) {
        NativeChild g=null;
        if(!String.IsNullOrEmpty(Environment.GetEnvironmentVariable("WINPILOT_MCP_TEST_NAMESPACE"))) {
            Wire.Send(new {ok=false,code="TEST_NAMESPACE_NO_PHYSICAL_INPUT",effect="none"});
            return;
        }
        EventWaitHandle pending=null;
        Ledger ledger=null;
        bool secret=false,started=false,raised=false;
        var timing=new Dictionary<string,object>();
        try {
            if(Wire.Lines) pending=new EventWaitHandle(false,EventResetMode.ManualReset,Ledger.StopName);
            var p=request??(Wire.Lines?(Permit)Wire.Command<InputPermit>():Wire.Read<InputPermit>());
            secret=p.op=="fill_credential";
            if(!Wire.Lines && p.op!=null) throw new InvalidOperationException("PRIVATE_MODE");
            Validate(p);
            if(Wire.Lines) {
                Prepare(p);
                if(p.op=="type_text") CheckTextFocus(p.target);
                g=StartGuard(p,timing);
            }
            raised=Timing.timeBeginPeriod(1)==0;
            ledger=new Ledger(p,false);
            if(!Wire.Lines && !p.pulse) {
                // The framed caller already started a guard. Signal a refused
                // probe immediately rather than letting its lease time out.
                try {CheckTextFocus(p.target);}
                catch(InvalidOperationException e) {
                    ledger.Halt(ProbeFault(e));
                    Wire.Send(ledger.Report());
                    return;
                }
            }
            var input=new Input(ledger);
            long sendStart=Wire.Now;
            var action=new Thread(input.RunAction) {IsBackground=true,Priority=ThreadPriority.AboveNormal};
            try {
                input.MonitorRaw(true);
                action.Start();
                started=true;
                Application.Run();
            } finally {
                // Never free the mapping while a writer is still running.
                if(started) action.Join();
                input.MonitorRaw(false);
                input.DestroyHandle();
                Marshal.FreeHGlobal(input.raw);
            }
            timing["send_input"]=Elapsed(sendStart);
            long releaseStart=Wire.Now;
            ledger[Ledger.Finished]=1;
            ledger.wake.Set();
            if(g==null) Wire.Send(ledger.Report());
            else {
                var result=Wire.Receive<Dictionary<string,object>>(g.Output);
                if(!Matches(result,p)) throw new InvalidOperationException("PEER");
                result.Remove("nonce");
                result.Remove("instance");
                result.Remove("input_pid");
                result.Remove("epoch");
                timing["release"]=Elapsed(releaseStart);
                if(secret) Wire.Send(Redacted((bool)result["ok"] && input.bucket!=null,input.bucket));
                else {
                    if(p.op=="hotkey" && p is InputPermit && ((InputPermit)p).sequence_identity!=null) {
                        var stamp=new LastInput {size=8};
                        if(GetLastInputInfo(ref stamp)) result["input_stamp"]=stamp.time;
                    }
                    if(input.readback) result["verified_utf16"]=input.verifiedUnits;
                    result["op_id"]=p.op_id;
                    result["confirmation"]=input.confirmation;
                    result["timing_ms"]=timing;
                    if(p.Extension) {
                        result["activated"]=input.activated;
                        result["invoked"]=input.invoked;
                        if(p.op=="uia_set_value") {
                            result["focused_edit"]=input.focusedEdit;
                            result["value_verified"]=input.checkedValue;
                            result["write_path"]=input.classic?"classic_edit":"value_pattern";
                            timing["resolve"]=input.resolveMs;
                            timing["write"]=input.writeMs;
                            timing["verify"]=input.verifyMs;
                        }
                        if(input.extensionError!=null && (string)result["code"]=="SendFailed")
                            result["code"]=input.extensionError;
                        if(Convert.ToInt64(result["sent"])!=0) {
                            result["effect"]="possibly_written";
                            result["reobserve"]=true;
                        }
                    }
                    FinishAction(result);
                }
            }
        } catch(Exception e) {
            CloseGuard();
            if(secret) Wire.Send(Redacted(false,null));
            else if(Wire.Lines && !started)
                Wire.Send(new {ok=false,code=Wire.ErrorCode(e),effect="none",cleared=true});
            else Wire.Error(e);
        } finally {
            if(raised) Timing.timeEndPeriod(1);
            if(!serving) CloseGuard();
            if(pending!=null) pending.Dispose();
            if(ledger!=null) ledger.Dispose();
        }
    }
}
