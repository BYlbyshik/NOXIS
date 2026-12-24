// Small, per-user shell host. No Python or media tools are loaded here.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Net;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace NoxisQuick {
    internal enum LaunchTarget { Main, Background, Explorer, File, Cloud }
    internal static class LaunchIntent {
        internal static LaunchTarget Resolve(string[] args) {
            if(args==null||args.Length==0)return LaunchTarget.Main;
            if(args.Contains("--resident")||args.Contains("--background")||args.Contains("--warmup"))return LaunchTarget.Background;
            if(args.Any(a=>a.StartsWith("noxis://cloud/",StringComparison.OrdinalIgnoreCase)))return LaunchTarget.Cloud;
            if(args.Contains("--app"))return LaunchTarget.Main;
            if(args.Contains("--explorer"))return LaunchTarget.Explorer;
            if(args.Contains("--integration")||args.Contains("--shell-new"))return LaunchTarget.File;
            throw new ArgumentException("Неизвестная команда запуска NOXIS.");
        }
    }
    static class Program {
        internal static readonly string Home = AppDomain.CurrentDomain.BaseDirectory;
        internal static readonly string CoreExe = Path.Combine(Home,"NOXIS.exe");
        internal static readonly string Data = Path.GetFullPath(Environment.GetEnvironmentVariable("TGEXPORT_DATA_ROOT") ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),"Noxis"));
        internal static readonly string Sid = WindowsIdentity.GetCurrent().User.Value;
        internal static readonly string Pipe = "NOXIS.Quick."+Sid+"."+Process.GetCurrentProcess().SessionId;
        internal static JavaScriptSerializer Json { get { return new JavaScriptSerializer{MaxJsonLength=int.MaxValue}; } }
        internal static bool Background() {
            try { return Convert.ToBoolean(Json.Deserialize<Dictionary<string,object>>(File.ReadAllText(Path.Combine(Data,"runtime","quick_preferences.json")))["background"]); }
            catch { return true; }
        }
        internal static void WriteJson(string path, object value) {
            Directory.CreateDirectory(Path.GetDirectoryName(path));
            string temp=path+"."+Guid.NewGuid().ToString("N")+".tmp";
            try { File.WriteAllText(temp,Json.Serialize(value),new UTF8Encoding(false)); File.Move(temp,path); }
            finally { if(File.Exists(temp))File.Delete(temp); }
        }
        internal static void Regular(string path) {
            string cursor=path;
            while(!String.IsNullOrEmpty(cursor)) {
                if((File.GetAttributes(cursor)&FileAttributes.ReparsePoint)!=0)throw new IOException("Ссылки и точки перенаправления не поддерживаются.");
                cursor=Path.GetDirectoryName(cursor);
            }
        }
        internal static string Enqueue(string[] args) {
            int offset=Array.IndexOf(args,"--integration");
            bool creating=args.Contains("--shell-new");
            string action=creating?"new":offset>=0&&offset+1<args.Length?args[offset+1]:"";
            if(!new[]{"new","encrypt","open","embed","send"}.Contains(action))throw new ArgumentException("Неизвестная команда NOXIS.");
            string[] paths;
            if(creating) {
                int index=Array.IndexOf(args,"--shell-new");
                if(index+1>=args.Length)throw new ArgumentException("Не указана папка контейнера.");
                string target=Path.GetFullPath(args[index+1]);
                paths=new[]{Directory.Exists(target)?target:Path.GetDirectoryName(target)};
            } else {
                int separator=Array.IndexOf(args,"--");
                if(separator<0)throw new ArgumentException("Не выбраны файлы.");
                paths=args.Skip(separator+1).Select(Path.GetFullPath).ToArray();
            }
            if(paths.Length<1)throw new ArgumentException("Выберите файлы или папки.");
            foreach(string path in paths) { Regular(path); if(!File.Exists(path)&&!Directory.Exists(path))throw new IOException("Файл или папка больше не доступны."); }
            string id=Guid.NewGuid().ToString("N");
            WriteJson(Path.Combine(Data,"runtime","integration_inbox",id+".json"),new {
                id=id,action=action,paths=paths,can_delete=!creating,created=(DateTime.UtcNow-new DateTime(1970,1,1)).TotalSeconds,
                seen=false,quick=true,native_destination=creating
            });
            return id;
        }
        internal static int ProbePort() {
            try {
                var rendezvous=Json.Deserialize<Dictionary<string,object>>(File.ReadAllText(Path.Combine(Data,"runtime","integration_server.json")));
                int port=Convert.ToInt32(rendezvous["port"]),pid=Convert.ToInt32(rendezvous["pid"]);
                if(port<1024||port>65535)return 0;
                using(var process=Process.GetProcessById(pid)) {
                    if(!String.Equals(process.MainModule.FileName,CoreExe,StringComparison.OrdinalIgnoreCase))return 0;
                }
                var request=(HttpWebRequest)WebRequest.Create("http://127.0.0.1:"+port+"/api/noxis/integration/ping");
                request.Timeout=600;request.Proxy=null;request.AllowAutoRedirect=false;
                using(var response=request.GetResponse())using(var reader=new StreamReader(response.GetResponseStream())) {
                    var info=Json.Deserialize<Dictionary<string,object>>(reader.ReadToEnd());
                    return (string)info["app"]=="NOXIS"&&Convert.ToInt32(info["pid"])==pid?port:0;
                }
            } catch { return 0; }
        }
        internal static int EnsureCore() {
            int port=ProbePort();if(port>0)return port;
            using(var mutex=new Mutex(false,"Local\\NOXIS.Core.Start."+Sid)) {
                bool held=false;
                try {
                    try{held=mutex.WaitOne(90000);}catch(AbandonedMutexException){held=true;}
                    if(!held)throw new IOException("Ядро ещё запускается. Повторите открытие.");
                    port=ProbePort();if(port>0)return port;
                    if(!File.Exists(CoreExe))throw new FileNotFoundException("Рядом с обработчиком отсутствует NOXIS.exe.");
                    Process.Start(new ProcessStartInfo(CoreExe,"--background"){UseShellExecute=false,CreateNoWindow=true,WindowStyle=ProcessWindowStyle.Hidden});
                    for(int i=0;i<180;i++) { Thread.Sleep(500);port=ProbePort();if(port>0)return port; }
                    throw new IOException("Не удалось запустить ядро NOXIS. Проверьте журнал приложения.");
                } finally { if(held)mutex.ReleaseMutex(); }
            }
        }
        static bool Forward(string[] args) {
            try {
                using(var client=new NamedPipeClientStream(".",Pipe,PipeDirection.Out)) {
                    client.Connect(3000);
                    using(var writer=new StreamWriter(client,new UTF8Encoding(false))){writer.WriteLine(Json.Serialize(args));writer.Flush();}
                }
                return true;
            } catch { return false; }
        }
        [STAThread] static int Main(string[] args) {
            try {
                if(args.Contains("--self-test")) {
                    int report=Array.IndexOf(args,"--report");
                    string version=CoreWebView2Environment.GetAvailableBrowserVersionString();
                    if(String.IsNullOrEmpty(version))throw new Exception("WebView2 runtime unavailable");
                    WriteJson(args[report+1],new{ok=true,runtime=version,helper_bytes=new FileInfo(Application.ExecutablePath).Length});return 0;
                }
                if(args.Contains("--enqueue-only")) { Enqueue(args.Where(a=>a!="--enqueue-only").ToArray());return 0; }
                bool created;
                var security=new MutexSecurity();security.AddAccessRule(new MutexAccessRule(new SecurityIdentifier(Sid),MutexRights.FullControl,AccessControlType.Allow));
                using(var mutex=new Mutex(true,"Local\\"+Pipe,out created,security)) {
                    if(!created) {
                        if(Forward(args))return 0;
                        // The first process may still be initializing its pipe.
                        if(Forward(args))return 0;
                        throw new IOException("Обработчик файлов занят. Повторите команду.");
                    }
                    Application.EnableVisualStyles();Application.SetCompatibleTextRenderingDefault(false);
                    Application.Run(new QuickContext(args));
                    mutex.ReleaseMutex();
                }
                return 0;
            } catch(Exception error) {
                if(args.Contains("--self-test")||args.Contains("--enqueue-only"))return 1;
                MessageBox.Show(error.Message,"NOXIS",MessageBoxButtons.OK,MessageBoxIcon.Warning);return 1;
            }
        }
    }
    sealed class QuickContext : ApplicationContext {
        readonly Control dispatcher=new Control();
        readonly Queue<string[]> queue=new Queue<string[]>();
        bool busy=false; QuickForm window;QuickForm mainWindow;QuickForm networkWindow;
        readonly NotifyIcon tray=new NotifyIcon();
        readonly System.Windows.Forms.Timer idle=new System.Windows.Forms.Timer();
        public QuickContext(string[] args) {
            var handle=dispatcher.Handle;
            string iconPath=Path.Combine(Program.Home,"NOXIS.ico");
            tray.Icon=File.Exists(iconPath)?new Icon(iconPath):SystemIcons.Application;
            tray.Text="NOXIS · фоновое ядро";
            var menu=new ContextMenuStrip();
            menu.Items.Add("Открыть NOXIS",null,async(s,e)=>await OpenMain());
            menu.Items.Add("Сеть · компактная панель",null,async(s,e)=>await OpenNetwork());
            menu.Items.Add("Камеры",null,async(s,e)=>await OpenMain("#network-cameras"));
            tray.ContextMenuStrip=menu;tray.DoubleClick+=async(s,e)=>await OpenMain();tray.Visible=true;
            Task.Run((Action)Listen);
            idle.Interval=5000;idle.Tick+=(s,e)=>{if(!Program.Background()&&!busy&&(window==null||!window.Visible)&&(mainWindow==null||!mainWindow.Visible)&&(networkWindow==null||!networkWindow.Visible))ExitThread();};idle.Start();
            dispatcher.BeginInvoke((Action)(()=>Dispatch(args)));
        }
        void Listen() {
            var acl=new PipeSecurity();acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(Program.Sid),PipeAccessRights.FullControl,AccessControlType.Allow));
            while(true) {
                try {
                    using(var server=new NamedPipeServerStream(Program.Pipe,PipeDirection.In,1,PipeTransmissionMode.Byte,PipeOptions.None,4096,65536,acl)) {
                        server.WaitForConnection();
                        using(var reader=new StreamReader(server,Encoding.UTF8)) {
                            var pending=reader.ReadLineAsync();if(!pending.Wait(3000))continue;
                            string line=pending.Result;if(line==null||line.Length>65536)continue;
                            string[] args=Program.Json.Deserialize<string[]>(line);
                            dispatcher.BeginInvoke((Action)(()=>Dispatch(args)));
                        }
                    }
                } catch(ObjectDisposedException){return;}catch{Thread.Sleep(100);}
            }
        }
        async void Dispatch(string[] args) {
            if(args==null)return;
            if(busy){queue.Enqueue(args);return;}busy=true;
            try {
                LaunchTarget target=LaunchIntent.Resolve(args);
                bool resident=target==LaunchTarget.Background;
                if(resident) { if((args.Contains("--warmup")||args.Contains("--background"))&&Program.Background())await Task.Run((Func<int>)Program.EnsureCore); }
                else {
                    string cloudLink=args.FirstOrDefault(a=>a.StartsWith("noxis://cloud/",StringComparison.OrdinalIgnoreCase));
                    if(cloudLink!=null){
                        Uri parsed;
                        if(cloudLink.Length>16384||!Uri.TryCreate(cloudLink,UriKind.Absolute,out parsed)||parsed.Scheme!="noxis"||parsed.Host!="cloud")throw new ArgumentException("Некорректная ссылка Cloud.");
                        await OpenMain("#noxis-cloud?link="+Uri.EscapeDataString(cloudLink));return;
                    }
                    bool app=target==LaunchTarget.Main,blank=app||target==LaunchTarget.Explorer;
                    string id=blank?null:Program.Enqueue(args);
                    if(app){int routeIndex=Array.IndexOf(args,"--route");string route=routeIndex>=0&&routeIndex+1<args.Length?args[routeIndex+1]:"";await OpenMain(route);return;}
                    if(window==null||window.IsDisposed)window=new QuickForm(false,url=>{var ignored=OpenMain(new Uri(url).Fragment);});
                    window.Show();window.WindowState=FormWindowState.Normal;window.Activate();
                    window.Status("Подключение к ядру NOXIS…");
                    int port=await Task.Run((Func<int>)Program.EnsureCore);
                    await window.Open("http://127.0.0.1:"+port+"/quick"+(id==null?"":"?ticket="+id));
                }
            } catch(Exception error) { if(window!=null)window.Status(error.Message);else if(!args.Contains("--resident"))MessageBox.Show(error.Message,"NOXIS",MessageBoxButtons.OK,MessageBoxIcon.Warning); }
            finally { busy=false;if(queue.Count>0)Dispatch(queue.Dequeue()); }
        }
        async Task OpenMain(string route=""){
            if(!System.Text.RegularExpressions.Regex.IsMatch(route,"^#noxis-cloud\\?link=[A-Za-z0-9%_.~-]+$")&&!System.Text.RegularExpressions.Regex.IsMatch(route,"^#[a-z0-9-]+(?:\\?ticket=[a-f0-9]{32}(?:&send=1)?)?$"))route="";
            if(mainWindow==null||mainWindow.IsDisposed)mainWindow=new QuickForm(true,null);
            mainWindow.Show();mainWindow.WindowState=FormWindowState.Normal;mainWindow.Activate();
            int port=await Task.Run((Func<int>)Program.EnsureCore);
            await mainWindow.Open("http://127.0.0.1:"+port+"/"+route);
        }
        async Task OpenNetwork(){
            if(networkWindow==null||networkWindow.IsDisposed){
                networkWindow=new QuickForm(true,null){Text="NOXIS · Сеть",MinimumSize=new Size(390,450),Size=new Size(460,720),TopMost=true};
            }
            networkWindow.Show();networkWindow.WindowState=FormWindowState.Normal;networkWindow.Activate();
            int port=await Task.Run((Func<int>)Program.EnsureCore);
            await networkWindow.Open("http://127.0.0.1:"+port+"/#network-mini");
        }
        protected override void ExitThreadCore(){tray.Visible=false;tray.Dispose();idle.Dispose();base.ExitThreadCore();}
    }
    sealed class QuickForm : Form {
        readonly Label status=new Label();WebView2 web;
        readonly bool appMode;readonly Action<string> openMain;string origin="";bool nativeBusy;
        readonly Dictionary<string,Tuple<string,DateTime>> destinations=new Dictionary<string,Tuple<string,DateTime>>();
        public QuickForm():this(false,null){}
        public QuickForm(bool app,Action<string> showMain) {
            appMode=app;openMain=showMain;
            Text=app?"NOXIS":"NOXIS · Проводник";Size=app?new Size(1280,880):new Size(1100,800);MinimumSize=new Size(650,500);
            StartPosition=FormStartPosition.CenterScreen;BackColor=Color.FromArgb(11,11,20);
            string icon=Path.Combine(Program.Home,"NOXIS.ico");if(File.Exists(icon))Icon=new Icon(icon);
            status.Dock=DockStyle.Fill;status.ForeColor=Color.FromArgb(208,197,235);status.TextAlign=ContentAlignment.MiddleCenter;status.Font=new Font("Segoe UI",12);
            Controls.Add(status);
            FormClosing+=(s,e)=>{if(nativeBusy&&!Program.Background()){e.Cancel=true;return;}if(e.CloseReason==CloseReason.UserClosing&&Program.Background()){e.Cancel=true;Hide();}};
        }
        [System.Runtime.InteropServices.DllImport("dwmapi.dll")]
        static extern int DwmSetWindowAttribute(IntPtr hwnd,int attribute,ref int value,int size);
        protected override void OnHandleCreated(EventArgs e) {
            base.OnHandleCreated(e);
            try { int dark=1,caption=0x00160d0d;DwmSetWindowAttribute(Handle,20,ref dark,4);DwmSetWindowAttribute(Handle,35,ref caption,4); } catch { }
        }
        public void Status(string text){status.Text=text;status.Visible=true;status.BringToFront();}
        public async Task Open(string url) {
            origin=new Uri(url).GetLeftPart(UriPartial.Authority);
            try {
                if(web==null) {
                    web=new WebView2{Dock=DockStyle.Fill,DefaultBackgroundColor=BackColor};Controls.Add(web);
                    var environment=await CoreWebView2Environment.CreateAsync(null,Path.Combine(Program.Data,"runtime","quick_webview"));
                    await web.EnsureCoreWebView2Async(environment);
                    web.CoreWebView2.Settings.AreDevToolsEnabled=false;web.CoreWebView2.Settings.IsStatusBarEnabled=false;
                    web.CoreWebView2.NavigationStarting+=(s,e)=>{
                        Uri target;if(!Uri.TryCreate(e.Uri,UriKind.Absolute,out target)){e.Cancel=true;return;}
                        if(target.GetLeftPart(UriPartial.Authority)!=origin){e.Cancel=true;if(e.IsUserInitiated&&(target.Scheme=="https"||target.Scheme=="http"))Process.Start(new ProcessStartInfo(e.Uri){UseShellExecute=true});return;}
                        if(target.AbsolutePath=="/"&&!appMode&&openMain!=null){e.Cancel=true;openMain(e.Uri);}
                    };
                    web.CoreWebView2.NewWindowRequested+=(s,e)=>{e.Handled=true;Uri target;if(!Uri.TryCreate(e.Uri,UriKind.Absolute,out target))return;if(target.GetLeftPart(UriPartial.Authority)==origin)web.CoreWebView2.Navigate(e.Uri);else if(e.IsUserInitiated&&(target.Scheme=="https"||target.Scheme=="http"))Process.Start(new ProcessStartInfo(e.Uri){UseShellExecute=true});};
                    web.CoreWebView2.DocumentTitleChanged+=(s,e)=>{Text=web.CoreWebView2.DocumentTitle.StartsWith("NOXIS")?web.CoreWebView2.DocumentTitle:"NOXIS";};
                    web.CoreWebView2.PermissionRequested+=(s,e)=>{Uri requested;if(Uri.TryCreate(e.Uri,UriKind.Absolute,out requested)&&requested.GetLeftPart(UriPartial.Authority)==origin&&(e.PermissionKind==CoreWebView2PermissionKind.Microphone||e.PermissionKind==CoreWebView2PermissionKind.ClipboardRead&&e.IsUserInitiated))e.State=CoreWebView2PermissionState.Allow;else e.State=CoreWebView2PermissionState.Deny;};
                    web.CoreWebView2.WebMessageReceived+=HandleNative;
                    web.CoreWebView2.NavigationCompleted+=(s,e)=>{
                        // A rejected PIN/expired CSRF form is a rendered HTTP 4xx
                        // document. WebView2 reports IsSuccess=false for it; keep
                        // the page and its validation error accessible for retry.
                        if(e.IsSuccess||e.HttpStatusCode>=400&&e.HttpStatusCode<=599){status.Visible=false;web.BringToFront();}
                        else if(e.WebErrorStatus!=CoreWebView2WebErrorStatus.ConnectionAborted&&e.WebErrorStatus!=CoreWebView2WebErrorStatus.OperationCanceled)
                            Status("Не удалось загрузить страницу NOXIS ("+e.WebErrorStatus+"). Повторите открытие файла.");
                    };
                    web.CoreWebView2.DownloadStarting+=(s,e)=>{using(var save=new SaveFileDialog{FileName=Path.GetFileName(e.ResultFilePath),Filter="Все файлы|*.*"}){if(save.ShowDialog(this)==DialogResult.OK)e.ResultFilePath=save.FileName;else e.Cancel=true;e.Handled=true;}};
                }
                web.CoreWebView2.Navigate(url);
            } catch(Exception error) {
                Status("Не удалось открыть окно NOXIS. Проверьте установку WebView2. "+error.Message);
            }
        }
        async void HandleNative(object sender,CoreWebView2WebMessageReceivedEventArgs e){
            string id="";
            try{
                Uri source;if(!Uri.TryCreate(e.Source,UriKind.Absolute,out source)||source.GetLeftPart(UriPartial.Authority)!=origin)return;
                var message=Program.Json.Deserialize<Dictionary<string,object>>(e.WebMessageAsJson);
                id=NoxisFileExports.Token(Convert.ToString(message["id"]));string type=Convert.ToString(message["type"]);
                object response;
                if(type=="pick-export-destination"||type=="pick-folder-path"){
                    using(var picker=new FolderBrowserDialog{Description="Выберите папку для извлечения файлов NOXIS",ShowNewFolderButton=true}){
                        if(picker.ShowDialog(this)!=DialogResult.OK)response=new{id=id,ok=true,cancelled=true};
                        else if(type=="pick-folder-path")response=new{id=id,ok=true,path=picker.SelectedPath};
                        else {string token=Guid.NewGuid().ToString("N");destinations[token]=Tuple.Create(picker.SelectedPath,DateTime.UtcNow);response=new{id=id,ok=true,destination=token};}
                    }
                }else if(type=="pick-integration-source"||type=="native-drop"){
                    string action=Convert.ToString(message["action"]);if(!new[]{"open","encrypt","embed","send"}.Contains(action))throw new IOException("Неизвестное действие.");
                    string[] paths=null;
                    if(type=="native-drop"){
                        var list=new List<string>();foreach(object item in e.AdditionalObjects){var file=item as CoreWebView2File;var handle=item as CoreWebView2FileSystemHandle;if(file!=null)list.Add(file.Path);else if(handle!=null)list.Add(handle.Path);}
                        paths=list.ToArray();
                    }else if(message.ContainsKey("directory")&&Convert.ToBoolean(message["directory"])){
                        using(var picker=new FolderBrowserDialog{Description="Выберите папку для NOXIS",ShowNewFolderButton=true}){if(picker.ShowDialog(this)==DialogResult.OK)paths=new[]{picker.SelectedPath};}
                    }else{
                        using(var picker=new OpenFileDialog{Title="Выберите файлы для NOXIS",Filter="Все файлы|*.*",Multiselect=action=="encrypt"||action=="send",CheckFileExists=true}){if(picker.ShowDialog(this)==DialogResult.OK)paths=picker.FileNames;}
                    }
                    if(paths==null)response=new{id=id,ok=true,cancelled=true};
                    else{var args=new List<string>{"--integration",action,"--"};args.AddRange(paths);string ticket=await Task.Run(()=>Program.Enqueue(args.ToArray()));response=new{id=id,ok=true,ticket=ticket};}
                }else if(type=="save-export"){
                    string destination=NoxisFileExports.Token(Convert.ToString(message["destination"]));Tuple<string,DateTime> selected;
                    if(!destinations.TryGetValue(destination,out selected)||(DateTime.UtcNow-selected.Item2).TotalHours>24)throw new IOException("Выберите папку назначения заново.");
                    string token=NoxisFileExports.Token(Convert.ToString(message["export_token"]));nativeBusy=true;
                    int count;try{count=await Task.Run(()=>NoxisFileExports.Copy(token,selected.Item1));}finally{nativeBusy=false;}
                    destinations.Remove(destination);response=new{id=id,ok=true,files=count};
                }else if(type=="drag-begin"){Capture=true;response=new{id=id,ok=true};}
                else if(type=="drag-export"){
                    var data=NoxisFileExports.DragData(Convert.ToString(message["export_token"]));Capture=false;
                    bool pressed=(Control.MouseButtons&MouseButtons.Left)!=0;
                    if(pressed){nativeBusy=true;try{DoDragDrop(data,DragDropEffects.Copy);}finally{nativeBusy=false;}}
                    response=new{id=id,ok=true,started=pressed,ready=true};
                }else if(type=="open-explorer"){
                    Process.Start(new ProcessStartInfo(Application.ExecutablePath,"--explorer"){UseShellExecute=false,CreateNoWindow=true});response=new{id=id,ok=true};
                }else throw new IOException("Неизвестная команда приложения.");
                web.CoreWebView2.PostWebMessageAsJson(Program.Json.Serialize(response));
            }catch(Exception error){Capture=false;if(web!=null&&web.CoreWebView2!=null)web.CoreWebView2.PostWebMessageAsJson(Program.Json.Serialize(new{id=id,ok=false,error=error.Message}));}
        }
    }
}
