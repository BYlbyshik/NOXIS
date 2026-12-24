using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Windows.Forms;

namespace NoxisQuick {
 internal sealed class ExportEntry { public string name{get;set;} public bool directory{get;set;} public long size{get;set;} }
 internal sealed class ExportTree { public string Root; public List<ExportEntry> Entries; }
 internal static class NoxisFileExports {
  internal static string Token(string value){if(value==null||!Regex.IsMatch(value,"^[0-9a-f]{32}$"))throw new IOException("Недопустимый запрос извлечения.");return value;}
  internal static string Child(string root,string relative){
   if(String.IsNullOrEmpty(relative)||relative.Split('/','\\').Any(s=>s==".."||s=="."||s==""))throw new IOException("Недопустимое имя в контейнере.");
   string path=Path.GetFullPath(Path.Combine(root,relative.Replace('/',Path.DirectorySeparatorChar)));
   if(!path.StartsWith(Path.GetFullPath(root).TrimEnd('\\')+"\\",StringComparison.OrdinalIgnoreCase))throw new IOException("Путь вне папки извлечения.");
   return path;
  }
  internal static ExportTree Read(string token){
   string path=Path.Combine(Program.Data,"runtime","integration_exports",Token(token)+".json");
   if(!File.Exists(path))throw new IOException("Результат извлечения не найден.");
   var data=Program.Json.Deserialize<Dictionary<string,object>>(File.ReadAllText(path));
   string job=Token(Convert.ToString(data["job"]));
   double age=(DateTime.UtcNow-new DateTime(1970,1,1)).TotalSeconds-Convert.ToDouble(data["created"]);
   if(Convert.ToString(data["id"])!=token||age< -300||age>86400)throw new IOException("Запрос извлечения устарел.");
   string root=Path.GetFullPath(Convert.ToString(data["root"]));
   string expected=Path.GetFullPath(Path.Combine(Program.Data,"downloads","integration",job));
   if(!String.Equals(root,expected,StringComparison.OrdinalIgnoreCase)||!Directory.Exists(root))throw new IOException("Недопустимая папка результата.");
   Program.Regular(root);
   var entries=Program.Json.ConvertToType<List<ExportEntry>>(data["entries"]);
   foreach(var entry in entries){string item=Child(root,entry.name);Program.Regular(item);if(entry.directory?!Directory.Exists(item):!File.Exists(item)||new FileInfo(item).Length!=entry.size)throw new IOException("Результат изменился. Повторите извлечение.");}
   return new ExportTree{Root=root,Entries=entries};
  }
  internal static int Copy(string token,string destination){
   var tree=Read(token);destination=Path.GetFullPath(destination);Program.Regular(destination);
   if(!Directory.Exists(destination))throw new IOException("Папка назначения недоступна.");
   foreach(var entry in tree.Entries){string target=Child(destination,entry.name);if(entry.directory?File.Exists(target):File.Exists(target)||Directory.Exists(target))throw new IOException("Уже существует: "+entry.name+". Выберите другую папку.");}
   var files=new List<string>();var directories=new List<string>();
   Action<string> ensure=null;ensure=path=>{if(Directory.Exists(path)){Program.Regular(path);return;}if(File.Exists(path))throw new IOException("Имя папки занято файлом.");string parent=Path.GetDirectoryName(path);if(!String.IsNullOrEmpty(parent))ensure(parent);Directory.CreateDirectory(path);directories.Add(path);};
   try{
    foreach(var entry in tree.Entries.OrderBy(e=>e.name.Count(c=>c=='/'))){
     string target=Child(destination,entry.name);
     if(entry.directory){ensure(target);continue;}
     ensure(Path.GetDirectoryName(target));
     string temporary=target+".noxis-"+Guid.NewGuid().ToString("N")+".tmp";
     try{File.Copy(Child(tree.Root,entry.name),temporary,false);if(new FileInfo(temporary).Length!=entry.size)throw new IOException("Ошибка копирования файла.");File.Move(temporary,target);files.Add(target);}finally{if(File.Exists(temporary))File.Delete(temporary);}
    }
    return files.Count;
   }catch{
    foreach(string file in files.AsEnumerable().Reverse()){try{File.Delete(file);}catch{}}
    foreach(string dir in directories.AsEnumerable().Reverse()){try{Directory.Delete(dir,false);}catch{}}
    throw;
   }
  }
  internal static DataObject DragData(string token){
   var tree=Read(token);string[] paths=Directory.GetFileSystemEntries(tree.Root);
   if(paths.Length==0)throw new IOException("Контейнер пуст.");
   var list=new StringCollection();list.AddRange(paths);var data=new DataObject();data.SetFileDropList(list);return data;
  }
 }
}
