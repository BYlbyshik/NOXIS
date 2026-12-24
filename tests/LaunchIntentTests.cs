using System;
using System.IO;
using System.Linq;
using NoxisQuick;

class LaunchIntentTests {
    static int checks;
    static void Expect(LaunchTarget expected,params string[] args) {
        if(LaunchIntent.Resolve(args)!=expected)throw new Exception("Unexpected launch target: "+String.Join(" ",args));
        checks++;
    }
    static int Main() {
        Expect(LaunchTarget.Main);
        Expect(LaunchTarget.Main,"--app");
        Expect(LaunchTarget.Main,"--app","--route","#home");
        Expect(LaunchTarget.Background,"--resident");
        Expect(LaunchTarget.Background,"--resident","--warmup");
        Expect(LaunchTarget.Background,"--background");
        Expect(LaunchTarget.Background,"--warmup");
        Expect(LaunchTarget.Explorer,"--explorer");
        Expect(LaunchTarget.File,"--integration","open","--","C:\\fixture.noxisc");
        Expect(LaunchTarget.File,"--integration","encrypt","--","C:\\fixture.txt");
        Expect(LaunchTarget.File,"--shell-new","C:\\fixture.noxisc");
        Expect(LaunchTarget.Cloud,"noxis://cloud/fixture#test");
        bool rejected=false;
        try{LaunchIntent.Resolve(new[]{"--unexpected"});}catch(ArgumentException){rejected=true;}
        if(!rejected)throw new Exception("An unknown command must not open Explorer");
        checks++;
        string source=Path.Combine(Program.Data,"own fixture.txt");
        Directory.CreateDirectory(Program.Data);File.WriteAllText(source,"own test data");
        string ticket=Program.Enqueue(new[]{"--integration","encrypt","--",source});
        var row=Program.Json.Deserialize<System.Collections.Generic.Dictionary<string,object>>(File.ReadAllText(Path.Combine(Program.Data,"runtime","integration_inbox",ticket+".json")));
        if(!Convert.ToBoolean(row["quick"])||(string)row["action"]!="encrypt")throw new Exception("Native requests must stay in the dedicated file window");
        checks++;
        Console.WriteLine("PASS: "+checks+" launch scenarios; default=Main, background=no window, files=explicit only");
        return 0;
    }
}
