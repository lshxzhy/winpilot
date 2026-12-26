using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Automation;

// Only ciphertext, indexed by alias + exact destination, ever reaches disk.
internal static unsafe class Vault {
    static readonly string Dir=Environment.GetEnvironmentVariable("WINPILOT_DATA_DIR") ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"winpilot-mcp","v1");
    static readonly string FileName=Path.Combine(Dir,"vault.dpapi");
    static readonly JavaScriptSerializer Json=new JavaScriptSerializer();
    internal static bool Web(string target) {
        return target!=null && target.StartsWith("https://",StringComparison.OrdinalIgnoreCase);
    }
    internal static string Key(string alias,string target) {
        if(alias==null || !Regex.IsMatch(alias,@"\A[\p{L}0-9_.-]{1,64}\z") ||
           String.IsNullOrEmpty(target) || target.Length>260 ||
           Regex.IsMatch(target,@"[\p{C}\p{Zl}\p{Zp}]")) throw new InvalidOperationException("CREDENTIAL_TARGET");
        if(Web(target)) {
            var uri=new Uri(target,UriKind.Absolute);
            if(uri.GetLeftPart(UriPartial.Authority)!=target || uri.UserInfo!="" ||
               uri.IdnHost!=uri.Host) throw new InvalidOperationException("ORIGIN");
        } else if(!Regex.IsMatch(target,@"\A[A-Za-z]:\\.+\.exe\z",RegexOptions.IgnoreCase) ||
                  Path.GetFullPath(target)!=target) throw new InvalidOperationException("EXE_PATH");
        return Wire.Digest(Encoding.UTF8.GetBytes(alias+"\n"+target.ToUpperInvariant()));
    }
    static void CheckLocation() {
        for(var d=new DirectoryInfo(Dir);d!=null;d=d.Parent)
            if(d.Exists && (d.Attributes&FileAttributes.ReparsePoint)!=0)
                throw new InvalidOperationException("VAULT_PATH");
        if(File.Exists(FileName) && (File.GetAttributes(FileName)&FileAttributes.ReparsePoint)!=0)
            throw new InvalidOperationException("VAULT_PATH");
    }
    static Dictionary<string,string> Records() {
        CheckLocation();
        return File.Exists(FileName)?Json.Deserialize<Dictionary<string,string>>(
            File.ReadAllText(FileName,Encoding.UTF8)):new Dictionary<string,string>();
    }
    static void Store(string key,byte[] encrypted) {
        using(var mutex=new Mutex(false,@"Local\winpilot-mcp.Vault")) {
            if(!mutex.WaitOne(1000)) throw new InvalidOperationException("BUSY");
            try {
                var records=Records();
                if(records.ContainsKey(key)) throw new InvalidOperationException("ALIAS_EXISTS");
                records.Add(key,Convert.ToBase64String(encrypted));
                Directory.CreateDirectory(Dir);
                var security=new FileSecurity();
                security.SetAccessRuleProtection(true,false);
                security.AddAccessRule(new FileSystemAccessRule(WindowsIdentity.GetCurrent().User,
                    FileSystemRights.FullControl,AccessControlType.Allow));
                string tmp=FileName+"."+Guid.NewGuid().ToString("N");
                using(var file=new FileStream(tmp,FileMode.CreateNew,FileSystemRights.FullControl,
                    FileShare.None,4096,FileOptions.WriteThrough,security)) {
                    byte[] bytes=Encoding.UTF8.GetBytes(Json.Serialize(records));
                    file.Write(bytes,0,bytes.Length);
                }
                if(File.Exists(FileName)) File.Replace(tmp,FileName,null);
                else File.Move(tmp,FileName);
                File.SetAccessControl(FileName,security);
            } finally {mutex.ReleaseMutex();}
        }
    }
    internal static void Add(string[] args) {
        string key=Key(Wire.Arg(args,"vault-add"),Wire.Arg(args,"target"));
        var chars=new char[257];
        var bytes=new byte[1028];
        int n=0;
        try {
            if(Array.IndexOf(args,"--secret-stdin")>=0) {
                if(!Console.IsInputRedirected) throw new InvalidOperationException("REDIRECT_ONLY");
                int b;
                while((b=Wire.In.ReadByte())!=-1 && b!=10) {
                    if(n>=bytes.Length) throw new InvalidOperationException("SIZE");
                    bytes[n++]=(byte)b;
                }
                if(n>0 && bytes[n-1]==13) n--;
                n=new UTF8Encoding(false,true).GetChars(bytes,0,n,chars,0);
            } else {
                if(Console.IsInputRedirected) throw new InvalidOperationException("CONSOLE_ONLY");
                while(n<chars.Length) {
                    char c=Console.ReadKey(true).KeyChar;
                    if(c=='\r') break;
                    if(c=='\b') {if(n>0) chars[--n]='\0';continue;}
                    chars[n++]=c;
                }
            }
            if(n==0 || n>256) throw new InvalidOperationException("SIZE");
            for(int i=0;i<n;i++) if(Char.IsControl(chars[i])) throw new InvalidOperationException("CONTROL");
            var plain=new UnicodeEncoding(false,false,true).GetBytes(chars,0,n);
            byte[] cipher;
            try {cipher=ProtectedData.Protect(plain,Encoding.ASCII.GetBytes(key),DataProtectionScope.CurrentUser);}
            finally {Array.Clear(plain,0,plain.Length);}
            Store(key,cipher);
        } finally {Array.Clear(bytes,0,bytes.Length);Array.Clear(chars,0,chars.Length);}
        Wire.Send(new {ok=true,status="stored",cleared=true});
    }

    // For a browser the trusted coordinator must also freeze observers and
    // check the tab/frame origin. Never infer an origin from a window title.
    internal static string Binding(string alias,string target,Target t) {
        string key=Key(alias,target);
        t.Verify();
        string element="";
        string exe=Path.GetFileName(t.PathName).ToLowerInvariant();
        if(Web(target)) {
            if((exe!="msedge.exe" && exe!="chrome.exe") || !t.Ready("browser_password"))
                throw new InvalidOperationException("BROWSER");
            var focus=AutomationElement.FocusedElement;
            if(!focus.Current.IsPassword || focus.Current.ProcessId!=t.pid) throw new InvalidOperationException("FIELD");
            element=String.Join(".",focus.GetRuntimeId());
            var parent=focus;
            int documents=0;
            for(int depth=0;parent!=null && depth<64;depth++) {
                if(parent.Current.ControlType==ControlType.Document) {
                    var pattern=(ValuePattern)parent.GetCurrentPattern(ValuePattern.Pattern);
                    var uri=new Uri(pattern.Current.Value,UriKind.Absolute);
                    if(uri.GetLeftPart(UriPartial.Authority)!=target) throw new InvalidOperationException("ORIGIN");
                    documents++;
                    element+="/"+String.Join(".",parent.GetRuntimeId());
                }
                if(parent.Current.NativeWindowHandle==t.hwnd) break;
                parent=TreeWalker.RawViewWalker.GetParent(parent);
            }
            if(documents==0 || parent==null || parent.Current.NativeWindowHandle!=t.hwnd)
                throw new InvalidOperationException("DOCUMENT");
        } else {
            // Desktop binding must not substitute an EXE path for the origin.
            if(exe=="msedge.exe" || exe=="chrome.exe" || exe=="firefox.exe" || exe=="brave.exe")
                throw new InvalidOperationException("BROWSER");
            if(!String.Equals(t.PathName,target,StringComparison.OrdinalIgnoreCase) ||
               !t.Ready("fill_credential")) throw new InvalidOperationException("FIELD");
            if(!t.PasswordStyle) {
                // WPF and other windowless controls can share a single HWND.
                var focus=AutomationElement.FocusedElement;
                if(focus==null || focus.Current.ProcessId!=t.pid || !focus.Current.IsPassword)
                    throw new InvalidOperationException("FIELD");
                element=String.Join(".",focus.GetRuntimeId());
                if(!t.Ready("fill_credential")) throw new InvalidOperationException("FIELD");
            }
        }
        return Wire.Digest(Encoding.UTF8.GetBytes(key+t.identity+element));
    }
    [StructLayout(LayoutKind.Sequential)] struct Blob {internal int size; internal IntPtr ptr;}
    [DllImport("crypt32")] static extern bool CryptUnprotectData(ref Blob input,IntPtr description,
        ref Blob entropy,IntPtr reserved,IntPtr prompt,uint flags,out Blob output);
    [DllImport("kernel32")] static extern IntPtr LocalFree(IntPtr ptr);
    [DllImport("kernel32")] static extern bool GetNamedPipeServerProcessId(IntPtr pipe,out int pid);
    internal static string Fill(Permit p,Ledger l) {
        string alias=p.alias,target=p.expected_target,key=Key(alias,target);
        var token=Guid.ParseExact(p.confirm_token,"N");
        string binding=Binding(alias,target,p.target);
        using(var pipe=new NamedPipeClientStream(".","winpilot-mcp.Confirm."+token.ToString("N"),PipeDirection.InOut,
                                                  PipeOptions.None,TokenImpersonationLevel.Identification)) {
            pipe.Connect(250);
            int pid;
            if(!GetNamedPipeServerProcessId(pipe.SafePipeHandle.DangerousGetHandle(),out pid)) return null;
            using(var server=Process.GetProcessById(pid))
                if(!String.Equals(server.MainModule.FileName,Path.Combine(AppDomain.CurrentDomain.BaseDirectory,
                    "WinPilotWatchdog.exe"),StringComparison.OrdinalIgnoreCase)) return null;
            Wire.Write(pipe,binding);
            if(!Wire.Receive<bool>(pipe)) return null;
        }
        byte[] data=Convert.FromBase64String(Records()[key]),salt=Encoding.ASCII.GetBytes(key);
        if(!l.Check() || Binding(alias,target,p.target)!=binding) return null;
        fixed(byte* encrypted=data,extra=salt) {
            var input=new Blob{size=data.Length,ptr=(IntPtr)encrypted};
            var entropy=new Blob{size=salt.Length,ptr=(IntPtr)extra};
            Blob plain;
            if(!CryptUnprotectData(ref input,IntPtr.Zero,ref entropy,IntPtr.Zero,IntPtr.Zero,1,out plain)) return null;
            try {
                int n=plain.size/2;
                if(n==0 || n>256 || plain.size%2!=0 ||
                   !l.Secret((char*)plain.ptr,n,()=>Binding(alias,target,p.target)==binding))
                    return null;
                return n<=8?"1-8":n<=16?"9-16":n<=32?"17-32":"33+";
            } finally {
                for(int i=0;i<plain.size;i++) Marshal.WriteByte(plain.ptr,i,0);
                LocalFree(plain.ptr);
            }
        }
    }
}
