using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32.SafeHandles;

// A short-lived native host owns both the physical prompt and the one-use
// pipe. The CLI relay exits as soon as the prompt has a decision.
internal sealed class Confirm : Form {
    [StructLayout(LayoutKind.Sequential)] struct Source {internal int device,origin;}
    [StructLayout(LayoutKind.Sequential)] struct Device {internal ushort page,usage;internal int flags;internal IntPtr hwnd;}
    [DllImport("user32")] static extern bool GetCurrentInputMessageSource(out Source source);
    [DllImport("user32")] static extern bool RegisterRawInputDevices(Device[] devices,int count,int size);
    [DllImport("user32")] static extern uint GetRawInputData(IntPtr raw,uint cmd,byte[] data,ref uint size,uint header);
    [DllImport("kernel32")] static extern uint WTSGetActiveConsoleSessionId();
    [DllImport("user32")] static extern IntPtr WindowFromPoint(Point point);
    long physicalDown;
    sealed class Accept : Button {
        internal Confirm owner;
        bool pressed;
        protected override void OnClick(EventArgs e) {
            // UIA Invoke and BM_CLICK never enter the physical-up branch.
            owner.rejected=true;
        }
        bool Physical() {
            Source s;
            return GetCurrentInputMessageSource(out s) && s.device==2 && s.origin==1 &&
                WTSGetActiveConsoleSessionId()==Process.GetCurrentProcess().SessionId &&
                WindowFromPoint(Cursor.Position)==Handle;
        }
        protected override void WndProc(ref Message m) {
            if(m.Msg==0x21) {m.Result=new IntPtr(3);return;}
            if(m.Msg==0x201) {
                pressed=Physical();
                if(!pressed) owner.rejected=true;
                return; // do not let ButtonBase.Focus activate a background dialog
            }
            if(m.Msg==0x202) {
                bool ok=pressed && Physical() && owner.physicalDown>0 && Wire.Now-owner.physicalDown<Wire.Ms(1200);
                pressed=false;
                owner.physicalDown=0;
                if(ok) {owner.Approve();return;}
                owner.rejected=true;
                return;
            }
            if(m.Msg==0x215 || m.Msg==0x1f) pressed=false;
            base.WndProc(ref m);
        }
    }
    protected override bool ShowWithoutActivation {get {return true;}}
    protected override CreateParams CreateParams {
        get {var cp=base.CreateParams;cp.ExStyle|=0x08000088;return cp;}
    }
    readonly long deadline;
    readonly IntPtr original;
    readonly string alias,target;
    readonly Target initial;
    readonly System.Windows.Forms.Timer timer=new System.Windows.Forms.Timer {Interval=30};
    string binding;
    bool rejected;
    protected override void WndProc(ref Message m) {
        if(m.Msg==0x21) {m.Result=new IntPtr(3);return;}
        if(m.Msg==0xff) {
            uint size=128;
            var data=new byte[size];
            if(GetRawInputData(m.LParam,0x10000003,data,ref size,24)==48 &&
               BitConverter.ToInt32(data,0)==0 && BitConverter.ToInt64(data,8)!=0 &&
               (BitConverter.ToInt16(data,28)&1)!=0) physicalDown=Wire.Now;
        }
        base.WndProc(ref m);
    }
    void Approve() {
        if(!rejected && initial!=null && Wire.Now<deadline && Target.GetForegroundWindow()==original) {
            try {binding=Vault.Binding(alias,target,initial);}
            catch {binding=null;}
        }
        Close();
    }
    Confirm(string[] args,EventWaitHandle stop) {
        alias=Wire.Arg(args,"alias");target=Wire.Arg(args,"target");
        Vault.Key(alias,target);
        int timeout=Int32.Parse(Wire.Arg(args,"timeout-ms","15000"));
        if(timeout<1 || timeout>60000) throw new InvalidOperationException("TIMEOUT");
        deadline=Wire.Now+Wire.Ms(timeout);
        original=Target.GetForegroundWindow();
        // A display-only rejection test may have no eligible foreground window.
        // Only a snapshot taken before showing the prompt can authorize a fill.
        try {initial=Target.Bind(original.ToInt64());} catch {initial=null;}
        Text="WinPilot · Confirm fill";
        StartPosition=FormStartPosition.Manual;
        AutoScaleMode=AutoScaleMode.None;
        FormBorderStyle=FormBorderStyle.None;
        TopMost=true;
        ShowInTaskbar=false;
        var area=Screen.PrimaryScreen.WorkingArea;
        float scale=Math.Max(1,TargetDpi()/96f);
        Func<int,int> px=n=>(int)(scale*n);
        ClientSize=new Size(px(560),px(304));
        Location=new Point(area.Right-Width-px(20),area.Bottom-Height-px(20));
        BackColor=Color.FromArgb(23,36,53);
        Font=new Font("Microsoft YaHei UI",10);
        var label=new Label {ForeColor=Color.White,UseMnemonic=false,
            Text="One-time fill for cred://"+alias+"\r\n\r\n"+target};
        label.SetBounds(px(22),px(20),px(516),px(204));
        var accept=new Accept {owner=this,Text="Confirm fill",BackColor=Color.FromArgb(167,231,211)};
        var cancel=new Button {Text="Cancel",BackColor=Color.WhiteSmoke};
        accept.SetBounds(px(22),px(238),px(250),px(44));
        cancel.SetBounds(px(288),px(238),px(250),px(44));
        foreach(var b in new Button[]{accept,cancel}) {
            b.TabStop=false;b.FlatStyle=FlatStyle.Flat;b.FlatAppearance.BorderSize=0;
        }
        cancel.Click+=delegate {Close();};
        Controls.AddRange(new Control[]{label,accept,cancel});
        Shown+=delegate {
            if(!RegisterRawInputDevices(new[]{new Device{page=1,usage=2,flags=0x100,hwnd=Handle}},
                1,Marshal.SizeOf(typeof(Device)))) {Close();return;}
            if(label.GetPreferredSize(new Size(label.Width,0)).Height>label.Height) {Close();return;}
            Refresh();
            long dismiss=0;
            timer.Tick+=delegate {
                if(Wire.Now>=deadline || stop.WaitOne(0)) {Close();return;}
                if(Target.GetForegroundWindow()!=original) rejected=true;
                if(!rejected) return;
                if(dismiss==0) {
                    // Invalidate immediately. Keep the accessibility provider alive
                    // briefly so an outstanding Invoke receives a normal denial.
                    binding=null;
                    dismiss=Wire.Now+Wire.Ms(Environment.GetEnvironmentVariable("WINPILOT_MCP_CONFIRM_TEST_MODE")
                                             =="reject_synthetic"?200:400);
                    accept.Enabled=false;
                    label.Text="Cancelled: foreground or origin changed.";
                }
                if(Wire.Now>=dismiss) Close();
            };
            timer.Start();
        };
    }
    [DllImport("user32",EntryPoint="GetDpiForSystem")] static extern uint TargetDpi();
    internal static void Host(string[] args) {
        using(var stop=new EventWaitHandle(false,EventResetMode.ManualReset,Ledger.StopName))
        using(var form=new Confirm(args,stop)) {
            Application.Run(form);
            if(form.rejected || form.binding==null || stop.WaitOne(0) || Wire.Now>=form.deadline) {
                Wire.Send(new {ok=false,status=form.rejected?"rejected":"cancelled",code="CONFIRM_DENIED"});
                return;
            }
            Serve(stop,form.binding);
        }
    }
    [StructLayout(LayoutKind.Sequential)]
    struct SecurityAttributes {internal int length; internal IntPtr descriptor; internal int inherit;}
    [DllImport("kernel32",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern SafePipeHandle CreateNamedPipe(string name,int access,int mode,int instances,
        int output,int input,int timeout,ref SecurityAttributes attributes);
    [DllImport("kernel32")] static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe,out int pid);
    static unsafe NamedPipeServerStream LocalPipe(string token) {
        var security=new PipeSecurity();
        security.SetAccessRuleProtection(true,false);
        using(var user=WindowsIdentity.GetCurrent())
            security.AddAccessRule(new PipeAccessRule(user.User,PipeAccessRights.FullControl,AccessControlType.Allow));
        // PipeOptions does not expose PIPE_REJECT_REMOTE_CLIENTS on .NET Framework.
        const int Duplex=3,FirstInstance=0x80000,Overlapped=0x40000000,RejectRemote=8;
        fixed(byte* descriptor=security.GetSecurityDescriptorBinaryForm()) {
            var sa=new SecurityAttributes {length=Marshal.SizeOf(typeof(SecurityAttributes)),descriptor=(IntPtr)descriptor};
            var handle=CreateNamedPipe(@"\\.\pipe\winpilot-mcp.Confirm."+token,Duplex|FirstInstance|Overlapped,
                RejectRemote,1,4096,4096,0,ref sa);
            if(handle.IsInvalid) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            try {return new NamedPipeServerStream(PipeDirection.InOut,true,false,handle);}
            catch {handle.Dispose();throw;}
        }
    }
    internal static void Serve(EventWaitHandle stop,string binding) {
        string token=Guid.NewGuid().ToString("N");
        using(var pipe=LocalPipe(token)) {
            var connect=pipe.BeginWaitForConnection(null,null);
            Wire.Send(new {ok=true,status="confirmed",confirm_token=token});
            using(var ready=connect.AsyncWaitHandle) {
                if(WaitHandle.WaitAny(new[]{ready,stop},8000)!=0) return;
                pipe.EndWaitForConnection(connect);
            }
            int pid;
            if(!GetNamedPipeClientProcessId(pipe.SafePipeHandle,out pid)) return;
            using(var client=Process.GetProcessById(pid))
                if(!String.Equals(client.MainModule.FileName,Path.Combine(AppDomain.CurrentDomain.BaseDirectory,
                    "WinPilotInput.exe"),StringComparison.OrdinalIgnoreCase)) return;
            var request=System.Threading.Tasks.Task.Factory.StartNew(()=>Wire.Receive<string>(pipe));
            if(request.Wait(500) && request.Result==binding && !stop.WaitOne(0)) Wire.Write(pipe,true);
        }
    }
    internal static void Run(string[] args) {
        string alias=Wire.Arg(args,"alias"),target=Wire.Arg(args,"target");
        Vault.Key(alias,target);
        int ms=Int32.Parse(Wire.Arg(args,"timeout-ms","15000"));
        using(var host=new NativeChild(Application.ExecutablePath,"--confirm-host --alias \""+alias+
            "\" --target \""+target+"\" --timeout-ms "+ms))
        using(var reader=new StreamReader(host.Output)) {
            string line=reader.ReadLine();
            if(line==null) throw new InvalidOperationException("CONFIRM_EXIT");
            Wire.Send(new System.Web.Script.Serialization.JavaScriptSerializer().DeserializeObject(line));
        }
    }
}
