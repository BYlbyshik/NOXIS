package com.kgstudio.noxis;
import android.app.Activity;
import android.content.Intent;
import android.content.ClipData;
import android.net.Uri;
import android.os.SystemClock;
import android.widget.Toast;
import org.json.JSONObject;
import org.json.JSONArray;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;

public final class NoxisIncoming {
    private static void toast(Activity a,String text){a.runOnUiThread(()->Toast.makeText(a,text,Toast.LENGTH_LONG).show());}
    private static void publish(File queue,String id,JSONObject ticket,boolean durable)throws Exception{
        File temp=new File(queue,id+".tmp");try(FileOutputStream output=new FileOutputStream(temp)){output.write(ticket.toString().getBytes(StandardCharsets.UTF_8));if(durable)output.getFD().sync();}
        if(!temp.renameTo(new File(queue,id+".json")))throw new IOException("Cannot publish integration request");
    }
    private static JSONObject importing(String id,long bytes,long total,int done,int count,String current)throws Exception{
        JSONObject progress=new JSONObject().put("phase","import").put("bytes",bytes).put("total_bytes",total<0?JSONObject.NULL:total).put("completed_files",done).put("total_files",count).put("current",current);
        return new JSONObject().put("id",id).put("action","import").put("paths",new JSONArray()).put("can_delete",false).put("created",System.currentTimeMillis()/1000.0).put("seen",false).put("quick",true).put("producer_pid",android.os.Process.myPid()).put("progress",progress);
    }
    public static void accept(Activity activity,Intent intent,java.util.function.Consumer<String> ready){
        if(intent==null)return;String action=intent.getAction();if(!Intent.ACTION_SEND.equals(action)&&!Intent.ACTION_SEND_MULTIPLE.equals(action)&&!Intent.ACTION_VIEW.equals(action))return;
        final boolean opening=Intent.ACTION_VIEW.equals(action);final ArrayList<Uri> uris=new ArrayList<>();
        if(opening&&intent.getData()!=null)uris.add(intent.getData());else if(Intent.ACTION_SEND_MULTIPLE.equals(action)){ArrayList<Uri> incoming=intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM);if(incoming!=null)uris.addAll(incoming);}else{Uri incoming=intent.getParcelableExtra(Intent.EXTRA_STREAM);if(incoming!=null)uris.add(incoming);}
        if(uris.isEmpty()&&intent.getClipData()!=null){ClipData clip=intent.getClipData();for(int i=0;i<clip.getItemCount();i++)if(clip.getItemAt(i).getUri()!=null)uris.add(clip.getItemAt(i).getUri());}
        intent.setAction(Intent.ACTION_MAIN);intent.setData(null);intent.removeExtra(Intent.EXTRA_STREAM);if(uris.isEmpty()){toast(activity,"Выберите файлы для NOXIS");return;}
        new Thread(()->{
            File importDir=null,queue=null;String id=java.util.UUID.randomUUID().toString().replace("-","");
            try{
                File dataRoot=new File(activity.getFilesDir(),"Noxis");queue=new File(dataRoot,"runtime/integration_inbox");if(!queue.isDirectory()&&!queue.mkdirs())throw new IOException("Queue unavailable");
                importDir=new File(dataRoot,"integration/incoming/"+id);if(!importDir.mkdirs())throw new IOException("Import directory unavailable");
                publish(queue,id,importing(id,0,-1,0,uris.size(),"Подготовка выбранных файлов"),false);activity.runOnUiThread(()->ready.accept(id));
                ArrayList<String> names=new ArrayList<>();long totalSize=0;boolean knownSize=true;
                for(Uri uri:uris){
                    if(uri==null||!"content".equalsIgnoreCase(uri.getScheme()))throw new IOException("Content URI required");String name="incoming.noxis";long size=-1;
                    try(android.database.Cursor cursor=activity.getContentResolver().query(uri,new String[]{android.provider.OpenableColumns.DISPLAY_NAME,android.provider.OpenableColumns.SIZE},null,null,null)){
                        if(cursor!=null&&cursor.moveToFirst()){if(!cursor.isNull(0))name=cursor.getString(0);if(!cursor.isNull(1))size=cursor.getLong(1);}
                    }
                    StringBuilder clean=new StringBuilder();for(char c:name.toCharArray())clean.append(c<32||c==47||c==92||c==58||c==42||c==63||c==34||c==60||c==62||c==124?'_':c);
                    name=clean.toString();if(name.isEmpty()||name.equals(".")||name.equals(".."))name="incoming.noxis";names.add(name);if(size<0)knownSize=false;else totalSize=Math.addExact(totalSize,size);
                }
                if(knownSize&&totalSize>importDir.getUsableSpace())throw new IOException("Недостаточно свободного места для импорта");
                JSONArray paths=new JSONArray();byte[] buffer=new byte[1024*1024];long copied=0,last=0;
                for(int i=0;i<uris.size();i++){
                    String name=names.get(i);File dest=new File(importDir,name);int duplicate=1;while(dest.exists())dest=new File(importDir,(duplicate++)+"_"+name);
                    try(InputStream input=activity.getContentResolver().openInputStream(uris.get(i));FileOutputStream output=new FileOutputStream(dest)){
                        if(input==null)throw new IOException("Cannot open shared content");int count;while((count=input.read(buffer))!=-1){output.write(buffer,0,count);copied+=count;long now=SystemClock.elapsedRealtime();if(now-last>150){publish(queue,id,importing(id,copied,knownSize?totalSize:-1,i,uris.size(),name),false);last=now;}}
                    }
                    paths.put(dest.getAbsolutePath());publish(queue,id,importing(id,copied,knownSize?totalSize:-1,i+1,uris.size(),name),false);
                }
                JSONObject ticket=new JSONObject().put("id",id).put("action",opening?"open":"encrypt").put("paths",paths).put("can_delete",false).put("created",System.currentTimeMillis()/1000.0).put("seen",false).put("quick",true);publish(queue,id,ticket,true);
            }catch(Exception error){
                if(importDir!=null){File[] partial=importDir.listFiles();if(partial!=null)for(File file:partial)if(file.isFile())file.delete();importDir.delete();}
                try{if(queue!=null)publish(queue,id,importing(id,0,-1,0,uris.size(),"").put("error","Не удалось импортировать файлы. Проверьте свободное место и доступ к источнику."),true);}catch(Exception ignored){}
                android.util.Log.w("NOXIS","Integration import failed: "+error.getClass().getSimpleName());toast(activity,"Не удалось импортировать файлы. Повторите отправку через «Поделиться».");
            }
        },"noxis-incoming-file").start();
    }
}
