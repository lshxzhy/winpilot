using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Threading;
using System.Threading.Tasks;
using Encoding=System.Text.Encoding;
using System.Web.Script.Serialization;
using Windows.Graphics.Capture;
using Windows.Graphics.DirectX;
using Windows.Graphics.DirectX.Direct3D11;

internal partial class Observe {
    sealed class Request {
        internal long before;
        public long hwnd {get;set;}
        public int pid {get;set;}
        public long start_ticks {get;set;}
        public long since_100ns {get;set;}
        public int[][] regions {get;set;}
        public string proof {get;set;}
        public bool frozen {get;set;}
        public string op_id {get;set;}
        public string op {get;set;}
    }

    static readonly List<StreamWindow> windows=new List<StreamWindow>(4);
    static readonly ImageCodecInfo JpegCodec=Array.Find(ImageCodecInfo.GetImageEncoders(),c=>c.FormatID==ImageFormat.Jpeg.Guid);
    static EventWaitHandle freeze,cleared;
    static volatile bool blocked;
    static long lastRequest;

    static void CheckGate() {
        if(blocked || (freeze!=null && freeze.WaitOne(0))) throw new InvalidOperationException("SENSITIVE");
    }

    static double Ms(long ticks) {
        return Math.Round(ticks*1000.0/System.Diagnostics.Stopwatch.Frequency,3);
    }

    sealed class StreamWindow : IDisposable {
        internal readonly Target target;
        internal long used;
        readonly string stream=Guid.NewGuid().ToString("N");
        long latestStamp;
        readonly ImageData image;
        readonly AutoResetEvent arrived=new AutoResetEvent(false);
        readonly object frameLock=new object();
        Direct3D11CaptureFrame latestFrame;
        bool disposed;
        readonly Readback readback;
        readonly IDirect3DDevice gpu;
        Direct3D11CaptureFramePool pool;
        readonly GraphicsCaptureItem item;
        GraphicsCaptureSession session;
        readonly Windows.Foundation.TypedEventHandler<Direct3D11CaptureFramePool,object> notify;

        internal StreamWindow(Query q,Rect ext) {
            target=q.target;
            try {
                if(target.Layered || !GraphicsCaptureSession.IsSupported())
                    throw new InvalidOperationException("WGC_UNAVAILABLE");
                var factory=(CaptureInterop)WindowsRuntimeMarshal.GetActivationFactory(typeof(GraphicsCaptureItem));
                var iid=new Guid("79C3F95B-31F7-4EC2-A464-632EF5D30760");
                IntPtr ptr=factory.CreateForWindow(target.Handle,ref iid);
                try {item=(GraphicsCaptureItem)Marshal.GetObjectForIUnknown(ptr);}
                finally {Marshal.Release(ptr);}
                var size=item.Size;
                image=new ImageData(size.Width,size.Height,ext,"wgc",q);
                readback=new Readback(image.w,image.h);
                gpu=readback.Device();
                notify=(s,a)=>{
                    try {
                        var f=s.TryGetNextFrame();
                        if(f==null) return;
                        Direct3D11CaptureFrame old=null;
                        lock(frameLock) {
                            if(disposed) old=f;
                            else {old=latestFrame; latestFrame=f;}
                        }
                        if(old!=null) old.Dispose();
                        arrived.Set();
                    } catch(ObjectDisposedException) {}
                };
                Start();
            } catch {Dispose();throw;}
        }
        void Start() {
            pool=Direct3D11CaptureFramePool.CreateFreeThreaded(gpu,DirectXPixelFormat.B8G8R8A8UIntNormalized,2,item.Size);
            session=pool.CreateCaptureSession(item);
            session.IsCursorCaptureEnabled=false;
            pool.FrameArrived+=notify;
            CheckGate();
            session.StartCapture();
        }
        Direct3D11CaptureFrame TakeFrame(long minNeed) {
            // Drain any frame still in the pool into latestFrame.
            while(true) {
                var f=pool.TryGetNextFrame();
                if(f==null) break;
                Direct3D11CaptureFrame old=null;
                lock(frameLock) {
                    if(disposed) old=f;
                    else {old=latestFrame; latestFrame=f;}
                }
                if(old!=null) old.Dispose();
            }
            lock(frameLock) {
                if(latestFrame==null) return null;
                long stamp=latestFrame.SystemRelativeTime.Ticks;
                if(stamp<=latestStamp) {
                    latestFrame.Dispose();
                    latestFrame=null;
                    return null;
                }
                // Keep a valid buffered frame intact until the fresh-frame grace window expires.
                if(stamp<=minNeed) return null;
                var f=latestFrame;
                latestFrame=null;
                return f;
            }
        }
        // Bind once per stream. Verify the process creation time and the live
        // transform on both sides of capture, including client origin and DPI.
        internal bool Valid() {
            try {
                target.VerifyFast();
                var w=target.Handle;
                Rect ext,outer,area;
                var origin=new Target.Point();
                var gui=new Gui {size=Marshal.SizeOf(typeof(Gui))};
                int pid;
                int tid=GetWindowThreadProcessId(w,out pid);
                return tid!=0 && pid==target.pid && GetGUIThreadInfo(tid,ref gui) &&
                    (gui.focus==IntPtr.Zero?w:gui.focus).ToInt64()==target.focus &&
                    IsWindowVisible(w) && !IsIconic(w) && Target.GetAncestor(w,2)==w &&
                    GetDpiForWindow(w)==target.dpi && !target.Layered &&
                    GetWindowRect(w,out outer) && outer.x==target.bounds.left && outer.y==target.bounds.top &&
                    outer.right==target.bounds.right && outer.bottom==target.bounds.bottom &&
                    GetClientRect(w,out area) && area.right==target.area.right && area.bottom==target.area.bottom &&
                    ClientToScreen(w,ref origin) && origin.x==target.client.x && origin.y==target.client.y &&
                    DwmGetWindowAttribute(w,9,out ext,16)==0 && ext.Equals(image.ext);
            } catch {return false;}
        }
        public void Dispose() {
            Direct3D11CaptureFrame leftover=null;
            lock(frameLock) {
                disposed=true;
                leftover=latestFrame;
                latestFrame=null;
            }
            if(leftover!=null) leftover.Dispose();
            if(image!=null) Array.Clear(image.data,0,image.data.Length);
            if(pool!=null && notify!=null) pool.FrameArrived-=notify;
            if(session!=null) session.Dispose();
            if(pool!=null) pool.Dispose();
            if(gpu!=null) gpu.Dispose();
            if(readback!=null) readback.Dispose();
            arrived.Dispose();
        }
        internal object Grab(Request request) {
            bool raised=Timing.timeBeginPeriod(1)==0;
            try {
                long start=Wire.Now,read=0;
                bool source=request.proof=="source";
                bool unchanged=false,repaint=false;
                // FrameArrived keeps the 2-slot pool drained so latestFrame always holds
                // the newest DWM frame. Prefer a frame composed after request.before
                // (superseding any pre-call transition frame); once graceEnd passes
                // (100ms for since>0, 120ms for since=0), accept any valid buffered
                // frame newer than since_100ns so static GPU/Chromium windows never stall.
                long minStamp=request.since_100ns;
                long freshStamp=Math.Max(minStamp,To100ns(request.before));
                long graceEnd=start+Wire.Ms(request.since_100ns==0?120:100);
                var waits=new WaitHandle[]{freeze,arrived};
                while(true) {
                    CheckGate();
                    if(Wire.Now-start>Wire.Ms(1600)) throw new InvalidOperationException("NO_NEW_FRAME");
                    long need=(!source && latestStamp!=0 && Wire.Now<graceEnd)?freshStamp:minStamp;
                    using(var frame=TakeFrame(source?0:need)) {
                        if(frame==null) {
                            if(source) {
                                if(latestStamp==0) throw new InvalidOperationException("NO_NEW_FRAME");
                                unchanged=true;
                                break;
                            }
                            // Static GPU/DirectComposition windows ignore GDI RedrawWindow.
                            // For plain current-frame reads (since=0), return verified image.
                            if(repaint && request.since_100ns==0 &&
                               image!=null && image.time==latestStamp &&
                               Wire.Now>=graceEnd && Valid()) {
                                unchanged=true;
                                break;
                            }
                            // Request one asynchronous paint. Background-only GDI
                            // windows also need WM_ERASEBKGND to present again.
                            if(!repaint && latestStamp!=0 && request.since_100ns<=To100ns(Wire.Now)) {
                                const int RDW_INVALIDATE=1,RDW_ERASE=4,RDW_ALLCHILDREN=128;
                                RedrawWindow(target.Handle,IntPtr.Zero,IntPtr.Zero,RDW_INVALIDATE|RDW_ERASE|RDW_ALLCHILDREN);
                                repaint=true;
                            }
                            if(WaitHandle.WaitAny(waits,6)==WaitHandle.WaitTimeout && !Valid())
                                throw new InvalidOperationException("WINDOW_UNAVAILABLE");
                            continue;
                        }
                        long stamp=frame.SystemRelativeTime.Ticks;
                        if(frame.ContentSize.Width!=image.w || frame.ContentSize.Height!=image.h)
                            throw new InvalidOperationException("RESIZED");
                        latestStamp=stamp;
                        // A source proof consumes only WGC metadata. Never relabel old pixels.
                        if(source) break;
                        long copy=Wire.Now;
                        using(var surface=frame.Surface) readback.Read(surface,image);
                        CheckGate();
                        if(BrightPixels(image.data,16)<16) throw new InvalidOperationException("BLACK_FRAME");
                        read=Wire.Now-copy;
                        image.time=stamp;
                        break;
                    }
                }
                CheckGate();
                long encode=Wire.Now;
                var boxes=request.regions??new[]{new[]{0,0,image.w,image.h}};
                List<object> parts;
                if(request.proof!=null) parts=Proof(image,boxes,request.proof);
                else if(request.regions==null && Math.Max(image.w,image.h)>960) {
                    var preview=Preview(image,boxes[0]);
                    if(preview.ByteLength>650000) throw new InvalidOperationException("FRAME_UNAVAILABLE");
                    parts=new List<object>{preview.Dict};
                } else parts=EncodeRegions(image,boxes,650000,true);
                used=Wire.Now;
                return new {ok=true,request.op_id,stream,unchanged,
                    timing_ms=new {frame_wait=Ms(encode-start-read),readback=Ms(read),
                        encode=request.proof==null?Ms(used-encode):0},
                    target.hwnd,target.pid,start_ticks=target.started,target.dpi,
                    bounds=target.Bounds,client=target.Client,
                    focused=Target.GetForegroundWindow()==target.Handle,frame_source="wgc",
                    source_100ns=latestStamp,width=image.w,height=image.h,screen=image.ext,
                    content_screen=Content(target.Handle),regions=parts};
            } finally {
                if(raised) Timing.timeEndPeriod(1);
            }
        }
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Gui {public int size,flags; public IntPtr active,focus,capture,menu,move,caret; public Rect rect;}
    [DllImport("user32")] static extern bool GetGUIThreadInfo(int tid,ref Gui info);
    [DllImport("user32")] static extern bool GetClientRect(IntPtr hwnd,out Rect rect);
    [DllImport("user32")] static extern bool ClientToScreen(IntPtr hwnd,ref Target.Point point);
    [DllImport("user32")] static extern uint GetDpiForWindow(IntPtr hwnd);
    [DllImport("user32")] static extern bool RedrawWindow(IntPtr hwnd,IntPtr rect,IntPtr region,int flags);
    [DllImport("user32")] static extern bool IsIconic(IntPtr hwnd);

    sealed class EncodedPart {
        internal Dictionary<string,object> Dict;
        internal int ByteLength;
        internal int Tier; // 0 = JPEG 65, 1 = JPEG 82, 2 = PNG
    }

    static EncodedPart FinalizePart(ImageData image,int[] r,int pw,int ph,double scale,string hash,
        MemoryStream bytes,bool png,int tier) {
        int len=(int)bytes.Length;
        string imageSha=Wire.Digest(bytes.GetBuffer(),0,len);
        string b64=Convert.ToBase64String(bytes.GetBuffer(),0,len);
        Array.Clear(bytes.GetBuffer(),0,bytes.Capacity);
        var result=new Dictionary<string,object> {
            {"source_100ns",image.time},{"region",r},{"preview",new[]{pw,ph}},
            {"capture_scale",scale},{"region_sha256",hash},{"image_sha256",imageSha},
            {"mime_type",png?"image/png":"image/jpeg"},
            {png?"png_base64":"jpeg_base64",b64}
        };
        return new EncodedPart {Dict=result,ByteLength=len,Tier=tier};
    }

    // Fixed-point bilinear preview. Work in BGRA rows and preserve the original
    // buffer for the unscaled digest. No GDI+ full-size intermediate bitmap.
    static int Mix(int a,int b,int fraction) {
        int inv=256-fraction;
        return ((((a&0xff00ff)*inv+(b&0xff00ff)*fraction)>>8)&0xff00ff) |
               ((((a&0xff00)*inv+(b&0xff00)*fraction)>>8)&0xff00);
    }
    static EncodedPart Preview(ImageData image,int[] r) {
        int w=image.w,h=image.h;
        double scale=960.0/Math.Max(w,h);
        int pw=Math.Max(1,(int)Math.Round(w*scale)),ph=Math.Max(1,(int)Math.Round(h*scale));
        var pixels=new int[pw*ph];
        var xmap=new int[pw];
        for(int x=0;x<pw;x++) xmap[x]=(int)((x+.5)*w/pw*256)-128;
        var pin=GCHandle.Alloc(pixels,GCHandleType.Pinned);
        string hash=null;
        try {
            Parallel.Invoke(()=>hash=Wire.Digest(image.data),()=>Parallel.For(0,ph,
                ()=>new int[w*2],(y,state,rows)=>{
                    int fy=(int)((y+.5)*h/ph*256)-128;
                    int top=fy>>8,bottom=Math.Min(h-1,top+1);
                    Buffer.BlockCopy(image.data,4*w*top,rows,0,4*w);
                    Buffer.BlockCopy(image.data,4*w*bottom,rows,4*w,4*w);
                    for(int x=0;x<pw;x++) {
                        int fx=xmap[x],a=fx>>8,b=Math.Min(w-1,a+1);
                        pixels[y*pw+x]=Mix(Mix(rows[a],rows[b],fx&255),
                            Mix(rows[w+a],rows[w+b],fx&255),fy&255);
                    }
                    return rows;
                },rows=>Array.Clear(rows,0,rows.Length)));
            CheckGate();
            using(var bmp=new Bitmap(pw,ph,pw*4,PixelFormat.Format32bppRgb,pin.AddrOfPinnedObject()))
            using(var bytes=new MemoryStream())
            using(var options=new EncoderParameters(1)) {
                options.Param[0]=new EncoderParameter(Encoder.Quality,82L);
                bmp.Save(bytes,JpegCodec,options);
                return FinalizePart(image,r,pw,ph,scale,hash,bytes,false,1);
            }
        } finally {pin.Free();Array.Clear(pixels,0,pixels.Length);}
    }

    static EncodedPart EncodeOne(ImageData image,int[] r,int maxBudget,long fixedJpegQuality=0,bool pngOnly=false) {
        int w=r[2],h=r[3];
        double scale=Math.Min(1.0,960.0/Math.Max(w,h));
        int pw=Math.Max(1,(int)Math.Round(w*scale)),ph=Math.Max(1,(int)Math.Round(h*scale));
        bool whole=w==image.w && h==image.h;
        byte[] raw=whole?image.data:new byte[4*w*h];
        var pin=GCHandle.Alloc(raw,GCHandleType.Pinned);
        Bitmap scaled=null;
        try {
            if(!whole) for(int y=0;y<h;y++)
                Buffer.BlockCopy(image.data,4*((y+r[1])*image.w+r[0]),raw,4*y*w,4*w);
            string hash=Wire.Digest(raw);
            CheckGate();
            using(var src=new Bitmap(w,h,w*4,PixelFormat.Format32bppRgb,pin.AddrOfPinnedObject()))
            using(var bytes=new MemoryStream()) {
                Bitmap targetBmp=src;
                if(pw!=w || ph!=h) {
                    scaled=new Bitmap(pw,ph);
                    using(var g=Graphics.FromImage(scaled)) g.DrawImage(src,0,0,pw,ph);
                    targetBmp=scaled;
                }
                if(fixedJpegQuality>0) {
                    CheckGate();
                    using(var options=new EncoderParameters(1)) {
                        options.Param[0]=new EncoderParameter(Encoder.Quality,fixedJpegQuality);
                        targetBmp.Save(bytes,JpegCodec,options);
                    }
                    int tier=fixedJpegQuality>=82?1:0;
                    return FinalizePart(image,r,pw,ph,scale,hash,bytes,false,tier);
                }
                CheckGate();
                targetBmp.Save(bytes,ImageFormat.Png);
                bool png=bytes.Length<=maxBudget;
                int chosenTier=2;
                if(!png && pngOnly) throw new InvalidOperationException("FRAME_UNAVAILABLE");
                if(!png) {
                    foreach(long quality in new long[]{82,65}) {
                        CheckGate();
                        bytes.SetLength(0);
                        using(var options=new EncoderParameters(1)) {
                            options.Param[0]=new EncoderParameter(Encoder.Quality,quality);
                            targetBmp.Save(bytes,JpegCodec,options);
                        }
                        chosenTier=quality>=82?1:0;
                        if(bytes.Length<=maxBudget) break;
                    }
                }
                if(bytes.Length>maxBudget) {
                    Array.Clear(bytes.GetBuffer(),0,bytes.Capacity);
                    throw new InvalidOperationException("FRAME_UNAVAILABLE");
                }
                return FinalizePart(image,r,pw,ph,scale,hash,bytes,png,chosenTier);
            }
        } finally {
            if(scaled!=null) scaled.Dispose();
            pin.Free();
            if(!whole) Array.Clear(raw,0,raw.Length);
        }
    }

    static void RunParallelRegions(int count,Action<int> body) {
        try {
            Parallel.For(0,count,body);
        } catch(AggregateException ae) {
            Exception first=null;
            foreach(var inner in ae.Flatten().InnerExceptions) {
                var ioe=inner as InvalidOperationException;
                if(ioe!=null && ioe.Message=="SENSITIVE") throw ioe;
                if(first==null) first=inner;
            }
            throw first??ae;
        }
    }

    internal static List<object> EncodeRawRegions(byte[] bgra,int width,int height,long time,int[][] boxes,int totalBudget) {
        var img=new ImageData(width,height,new Rect{x=0,y=0,right=width,bottom=height},"wgc",new Query());
        Buffer.BlockCopy(bgra,0,img.data,0,Math.Min(bgra.Length,img.data.Length));
        img.time=time;
        return EncodeRegions(img,boxes,totalBudget);
    }

    static List<object> Proof(ImageData image,int[][] boxes,string mode) {
        var result=new List<object>();
        if(mode=="source") return result;
        ValidateBoxes(image,boxes);
        foreach(var r in boxes) {
            CheckGate();
            byte[] raw=new byte[checked(4*r[2]*r[3])];
            try {
                for(int y=0;y<r[3];y++)
                    Buffer.BlockCopy(image.data,4*((y+r[1])*image.w+r[0]),raw,4*y*r[2],4*r[2]);
                // PNG preview is RGB, not premultiplied BGRA. Compare only visible channels.
                if(mode=="pointer") for(int i=3;i<raw.Length;i+=4) raw[i]=255;
                result.Add(new {source_100ns=image.time,region=r,region_sha256=Wire.Digest(raw)});
            } finally {Array.Clear(raw,0,raw.Length);}
        }
        return result;
    }
    static void ValidateBoxes(ImageData image,int[][] boxes) {
        if(boxes==null || boxes.Length<1 || boxes.Length>8) throw new InvalidOperationException("REGION");
        for(int i=0;i<boxes.Length;i++) {
            var r=boxes[i];
            if(r==null || r.Length!=4 || r[0]<0 || r[1]<0 || r[2]<=0 || r[3]<=0 ||
                r[0]>image.w-r[2] || r[1]>image.h-r[3]) throw new InvalidOperationException("REGION");
        }
    }
    static List<object> EncodeRegions(ImageData image,int[][] boxes,int totalBudget,bool pngOnly=false) {
        ValidateBoxes(image,boxes);
        var parts=new List<object>(boxes.Length);
        if(boxes.Length==1) {
            CheckGate();
            parts.Add(EncodeOne(image,boxes[0],totalBudget,0,pngOnly).Dict);
            return parts;
        }
        var results=new EncodedPart[boxes.Length];
        RunParallelRegions(boxes.Length,i=>{
            CheckGate();
            results[i]=EncodeOne(image,boxes[i],totalBudget,0,pngOnly);
        });
        long sum=0;
        for(int i=0;i<results.Length;i++) sum+=results[i].ByteLength;
        if(sum>totalBudget && pngOnly) throw new InvalidOperationException("FRAME_UNAVAILABLE");
        if(sum>totalBudget) {
            // Order-independent global allocation: compute every region's minimum feasible
            // floor (JPEG 65, or already-smaller PNG), fail closed only if the global floor
            // sum exceeds totalBudget, then greedily upgrade in input order within surplus.
            var floors=new EncodedPart[boxes.Length];
            RunParallelRegions(boxes.Length,i=>{
                CheckGate();
                if(results[i].Tier==0) {
                    floors[i]=results[i];
                } else {
                    var j65=EncodeOne(image,boxes[i],totalBudget,65);
                    floors[i]=results[i].ByteLength<=j65.ByteLength?results[i]:j65;
                }
            });
            long minSum=0;
            for(int i=0;i<floors.Length;i++) minSum+=floors[i].ByteLength;
            if(minSum>totalBudget) throw new InvalidOperationException("FRAME_UNAVAILABLE");
            int surplus=totalBudget-(int)minSum;
            for(int i=0;i<boxes.Length;i++) {
                CheckGate();
                var chosen=floors[i];
                int cap=chosen.ByteLength+surplus;
                if(results[i].Tier>chosen.Tier) {
                    if(results[i].ByteLength<=cap) {
                        chosen=results[i];
                    } else if(results[i].Tier==2 && chosen.Tier==0) {
                        var j82=EncodeOne(image,boxes[i],totalBudget,82);
                        if(j82.ByteLength<=cap) chosen=j82;
                    }
                }
                surplus-=chosen.ByteLength-floors[i].ByteLength;
                results[i]=chosen;
            }
        }
        for(int i=0;i<results.Length;i++) parts.Add(results[i].Dict);
        return parts;
    }

    static void Drop(StreamWindow entry) {
        entry.Dispose();
        windows.Remove(entry);
    }
    static void Sweep(bool all) {
        for(int i=windows.Count-1;i>=0;i--) {
            var entry=windows[i];
            if(all || Wire.Now-entry.used>=Wire.Ms(30000) || !entry.Valid()) Drop(entry);
        }
    }
    // No stdin, stdout, UIA or Python RPC lock on the interrupt path.
    static void Interrupt() {
        while(!freeze.WaitOne(15)) {
            if(!Monitor.TryEnter(windows)) continue;
            try {
                Sweep(false);
                if(Wire.Now-Interlocked.Read(ref lastRequest)>=Wire.Ms(30000)) Environment.Exit(0);
            } finally {Monitor.Exit(windows);}
        }
        blocked=true;
        lock(windows) Sweep(true);
        cleared.Set();
        Environment.Exit(0);
    }

    static object Snapshot(Request r) {
        CheckGate();
        if(r.op=="status") lock(windows) return new {ok=true,count=windows.Count};
        if(r.op!="frame" || r.since_100ns<0) throw new InvalidOperationException("MODE");
        if(r.proof!=null && (r.since_100ns!=0 ||
            (r.proof!="source" && r.proof!="pointer" && r.proof!="digest")))
            throw new InvalidOperationException("MODE");
        if(r.frozen) throw new InvalidOperationException("SENSITIVE");
        r.before=Wire.Now;
        lock(windows) {
            CheckGate();
            Sweep(false);
            var entry=windows.Find(e=>e.target.hwnd==r.hwnd);
            if(entry==null) {
                if(r.proof=="source") throw new InvalidOperationException("NO_NEW_FRAME");
                var t=Target.Bind(r.hwnd);
                if(t.pid!=r.pid || t.started!=r.start_ticks) throw new InvalidOperationException("TARGET_CHANGED");
                if(t.PasswordStyle) throw new InvalidOperationException("SENSITIVE");
                Rect ext;
                if(DwmGetWindowAttribute(t.Handle,9,out ext,16)!=0)
                    throw new InvalidOperationException("NO_FRAME_TRANSFORM");
                if(windows.Count>=4) Drop(windows[0]);
                entry=new StreamWindow(new Query {target=t,inspect=true},ext);
            } else windows.Remove(entry);
            windows.Add(entry);
            if(entry.target.pid!=r.pid || entry.target.started!=r.start_ticks)
                throw new InvalidOperationException("TARGET_CHANGED");
            if(entry.target.PasswordStyle) throw new InvalidOperationException("SENSITIVE");
            var result=entry.Grab(r);
            CheckGate();
            if(!entry.Valid()) throw new InvalidOperationException("TARGET_CHANGED");
            if(entry.target.PasswordStyle) throw new InvalidOperationException("SENSITIVE");
            return result;
        }
    }
    static void Publish(object result) {
        var json=new JavaScriptSerializer {MaxJsonLength=1048576};
        var bytes=Encoding.UTF8.GetBytes(json.Serialize(result)+"\n");
        try {
            if(bytes.Length>1048576) throw new InvalidOperationException("REPLY_LIMIT");
            var output=Console.OpenStandardOutput();
            for(int i=0;i<bytes.Length;i+=4096) {
                CheckGate();
                output.Write(bytes,i,Math.Min(4096,bytes.Length-i));
            }
            output.Flush();
        } finally {Array.Clear(bytes,0,bytes.Length);}
    }

    static void Daemon(string[] args) {
        string key=@"Local\winpilot-mcp.Frames."+Guid.ParseExact(Wire.Arg(args,"event"),"N").ToString("N");
        freeze=EventWaitHandle.OpenExisting(key);
        cleared=EventWaitHandle.OpenExisting(key+".cleared");
        lastRequest=Wire.Now;
        var interrupt=new Thread(Interrupt){IsBackground=true,Priority=ThreadPriority.Highest};
        interrupt.Start();
        try {
            while(true) {
                var request=Wire.Command<Request>();
                if(request==null || request.op=="close") break;
                Interlocked.Exchange(ref lastRequest,Wire.Now);
                try {
                    var result=Snapshot(request);
                    CheckGate();
                    Publish(result);
                } catch(Exception e) {
                    lock(windows) Sweep(true);
                    if(!blocked && !freeze.WaitOne(0)) Wire.Error(e);
                    if(e.Message=="SENSITIVE" && !freeze.WaitOne(0)) break;
                }
            }
        } finally {lock(windows) Sweep(true);}
    }
}
