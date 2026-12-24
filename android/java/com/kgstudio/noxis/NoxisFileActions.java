package com.kgstudio.noxis;

import android.app.Activity;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.provider.DocumentsContract;
import android.webkit.JavascriptInterface;
import android.webkit.WebView;
import android.widget.Toast;
import org.json.*;
import java.io.*;
import java.util.*;

/** User-selected SAF destinations; no broad storage permission or arbitrary paths. */
public final class NoxisFileActions {
    public static final int PICK_TREE=6231;
    private final Activity activity;
    private final WebView web;
    private final Map<String,Uri> destinations=new java.util.concurrent.ConcurrentHashMap<>();
    private String pending;
    public volatile boolean busy=false;
    public NoxisFileActions(Activity owner,WebView view){activity=owner;web=view;web.addJavascriptInterface(this,"NoxisFiles");}
    private boolean token(String text){return text!=null&&text.matches("[0-9a-f]{32}");}
    private void reply(String id,JSONObject values){try{values.put("id",id);if(!values.has("ok"))values.put("ok",true);final String script="window.NoxisNative&&window.NoxisNative._receive("+values.toString()+");";activity.runOnUiThread(()->{if(!activity.isDestroyed())web.evaluateJavascript(script,null);});}catch(Exception ignored){}}
    private void error(String id,Exception error){try{reply(id,new JSONObject().put("ok",false).put("error",error.getMessage()==null?"Не удалось извлечь файлы":error.getMessage()));}catch(Exception ignored){}}
    @JavascriptInterface public void request(String raw){
        activity.runOnUiThread(()->{
            String id="";
            try{
                Uri source=Uri.parse(web.getUrl());
                if(!"http".equals(source.getScheme())||!("127.0.0.1".equals(source.getHost())||"localhost".equals(source.getHost()))||source.getPort()!=8090)return;
                JSONObject message=new JSONObject(raw);id=message.getString("id");if(!token(id))return;
                String type=message.getString("type");
                if("pick-export-destination".equals(type)){
                    if(pending!=null||busy)throw new IOException("Дождитесь завершения текущего действия");pending=id;
                    Intent pick=new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE);
                    pick.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION|Intent.FLAG_GRANT_WRITE_URI_PERMISSION|Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);
                    activity.startActivityForResult(pick,PICK_TREE);
                }else if("save-export".equals(type)){
                    String destination=message.getString("destination"),export=message.getString("export_token");
                    Uri target=destinations.get(destination);if(!token(export)||target==null)throw new IOException("Выберите папку назначения заново");
                    if(busy)throw new IOException("Извлечение уже выполняется");busy=true;
                    final String request=id;
                    new Thread(()->{try{int count=copy(export,target);destinations.remove(destination);reply(request,new JSONObject().put("files",count));}catch(Exception error){error(request,error);}finally{busy=false;}},"noxis-extract-saf").start();
                }else throw new IOException("Неизвестная команда файлов");
            }catch(Exception error){if(id.equals(pending))pending=null;error(id,error);}
        });
    }
    public boolean onActivityResult(int request,int result,Intent data){
        if(request!=PICK_TREE)return false;String id=pending;pending=null;if(id==null)return true;
        try{
            if(result!=Activity.RESULT_OK||data==null||data.getData()==null){reply(id,new JSONObject().put("cancelled",true));return true;}
            Uri uri=data.getData();String nonce=UUID.randomUUID().toString().replace("-","");destinations.put(nonce,uri);
            reply(id,new JSONObject().put("destination",nonce));
        }catch(Exception error){error(id,error);}return true;
    }
    private Uri child(Uri parent,String name)throws Exception{
        Uri children=DocumentsContract.buildChildDocumentsUriUsingTree(parent,DocumentsContract.getDocumentId(parent));
        try(Cursor cursor=activity.getContentResolver().query(children,new String[]{DocumentsContract.Document.COLUMN_DOCUMENT_ID,DocumentsContract.Document.COLUMN_DISPLAY_NAME},null,null,null)){
            if(cursor!=null)while(cursor.moveToNext())if(name.equals(cursor.getString(1)))return DocumentsContract.buildDocumentUriUsingTree(parent,cursor.getString(0));
        }return null;
    }
    private Uri create(Uri parent,String name,boolean directory,List<Uri> made)throws Exception{
        Uri existing=child(parent,name);
        if(existing!=null){
            if(!directory)throw new IOException("Уже существует: "+name+". Выберите другую папку.");
            try(Cursor cursor=activity.getContentResolver().query(existing,new String[]{DocumentsContract.Document.COLUMN_MIME_TYPE},null,null,null)){
                if(cursor==null||!cursor.moveToFirst()||!DocumentsContract.Document.MIME_TYPE_DIR.equals(cursor.getString(0)))throw new IOException("Имя папки занято файлом: "+name);
            }return existing;
        }
        Uri created=DocumentsContract.createDocument(activity.getContentResolver(),parent,directory?DocumentsContract.Document.MIME_TYPE_DIR:"application/octet-stream",name);
        if(created==null)throw new IOException("Не удалось создать: "+name);made.add(created);return created;
    }
    private int copy(String token,Uri tree)throws Exception{
        File dataRoot=new File(activity.getFilesDir(),"Noxis");
        File descriptor=new File(dataRoot,"runtime/integration_exports/"+token+".json");
        if(!descriptor.isFile())throw new IOException("Результат извлечения не найден");
        Runtime vm=Runtime.getRuntime();long headroom=vm.maxMemory()-vm.totalMemory()+vm.freeMemory();
        if(descriptor.length()>headroom/10)throw new IOException("Недостаточно свободной памяти для списка извлечения. Извлеките выбранные папки по очереди.");
        ByteArrayOutputStream buffer=new ByteArrayOutputStream();try(InputStream input=new FileInputStream(descriptor)){byte[] bytes=new byte[65536];int count;while((count=input.read(bytes))!=-1)buffer.write(bytes,0,count);}
        JSONObject metadata=new JSONObject(buffer.toString("UTF-8"));String job=metadata.getString("job");
        if(!token(job)||!token.equals(metadata.getString("id"))||Math.abs(System.currentTimeMillis()/1000.0-metadata.getDouble("created"))>86400)throw new IOException("Запрос извлечения устарел");
        File root=new File(dataRoot,"downloads/integration/"+job).getCanonicalFile();
        if(!root.equals(new File(metadata.getString("root")).getCanonicalFile())||!root.isDirectory())throw new IOException("Недопустимая папка результата");
        JSONArray entries=metadata.getJSONArray("entries");
        Uri destination=DocumentsContract.buildDocumentUriUsingTree(tree,DocumentsContract.getTreeDocumentId(tree));
        Map<String,Uri> directories=new HashMap<>();directories.put("",destination);List<Uri> made=new ArrayList<>();int files=0;
        try{
            for(int i=0;i<entries.length();i++){
                JSONObject entry=entries.getJSONObject(i);String relative=entry.getString("name");
                if(relative.startsWith("/")||relative.contains("\\")||Arrays.asList(relative.split("/",-1)).stream().anyMatch(part->part.isEmpty()||part.equals(".")||part.equals("..")))throw new IOException("Недопустимое имя в контейнере");
                File source=new File(root,relative).getCanonicalFile();if(!source.getPath().startsWith(root.getPath()+File.separator))throw new IOException("Путь вне папки результата");
                String[] parts=relative.split("/");String prefix="";Uri parent=destination;
                for(int p=0;p<parts.length-1;p++){prefix+=(prefix.isEmpty()?"":"/")+parts[p];Uri folder=directories.get(prefix);if(folder==null){folder=create(parent,parts[p],true,made);directories.put(prefix,folder);}parent=folder;}
                boolean directory=entry.getBoolean("directory");Uri output=create(parent,parts[parts.length-1],directory,made);
                if(directory){directories.put(relative,output);continue;}
                if(!source.isFile()||source.length()!=entry.getLong("size"))throw new IOException("Результат изменился. Повторите извлечение.");
                try(InputStream input=new FileInputStream(source);OutputStream stream=activity.getContentResolver().openOutputStream(output,"w")){
                    if(stream==null)throw new IOException("Папка недоступна для записи");byte[] bytes=new byte[1024*1024];int count;while((count=input.read(bytes))!=-1)stream.write(bytes,0,count);stream.flush();
                }files++;
            }return files;
        }catch(Exception error){Collections.reverse(made);for(Uri uri:made)try{
            boolean directory=false;
            try(Cursor cursor=activity.getContentResolver().query(uri,new String[]{DocumentsContract.Document.COLUMN_MIME_TYPE},null,null,null)){
                directory=cursor!=null&&cursor.moveToFirst()&&DocumentsContract.Document.MIME_TYPE_DIR.equals(cursor.getString(0));
            }
            if(directory){try(Cursor cursor=activity.getContentResolver().query(DocumentsContract.buildChildDocumentsUriUsingTree(uri,DocumentsContract.getDocumentId(uri)),new String[]{DocumentsContract.Document.COLUMN_DOCUMENT_ID},null,null,null)){if(cursor==null||cursor.moveToFirst())continue;}}
            DocumentsContract.deleteDocument(activity.getContentResolver(),uri);
        }catch(Exception ignored){}throw error;}
    }
}
