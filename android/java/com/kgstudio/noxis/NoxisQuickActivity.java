package com.kgstudio.noxis;

import android.app.Activity;
import android.os.Bundle;
import android.content.Intent;
import android.content.ClipData;
import android.net.Uri;
import android.webkit.*;
import android.widget.Toast;
import android.graphics.Color;
import android.view.View;
import java.io.*;
import java.net.URL;
import java.net.HttpURLConnection;
import org.kivy.android.PythonUtil;
import org.json.JSONObject;

/** Native file window; shares cookies/core but never starts PythonActivity. */
public class NoxisQuickActivity extends Activity {
    private NoxisFileActions fileActions;
    private WebView web;
    private ValueCallback<Uri[]> chooser;
    private String downloadUrl;
    private volatile String ticket;
    private volatile boolean ready=false;
    private static final String BASE="http://127.0.0.1:8090";
    private static final int PICK=6131,SAVE=6132;
    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        getWindow().setStatusBarColor(Color.rgb(11,11,20));
        getWindow().setNavigationBarColor(Color.rgb(11,11,20));
        web=new WebView(this);web.setBackgroundColor(Color.rgb(11,11,20));setContentView(web);
        if(android.os.Build.VERSION.SDK_INT>=35)web.setOnApplyWindowInsetsListener((view,insets)->{
            android.graphics.Insets safe=insets.getInsets(android.view.WindowInsets.Type.systemBars()|android.view.WindowInsets.Type.displayCutout());
            view.setPadding(safe.left,safe.top,safe.right,safe.bottom);return insets;
        });
        web.getSettings().setJavaScriptEnabled(true);web.getSettings().setDomStorageEnabled(true);
        web.getSettings().setAllowFileAccess(false);web.getSettings().setAllowContentAccess(true);
        CookieManager.getInstance().setAcceptCookie(true);
        fileActions=new NoxisFileActions(this,web);
        web.setWebViewClient(new WebViewClient(){
            @Override public boolean shouldOverrideUrlLoading(WebView view,WebResourceRequest request){
                Uri uri=request.getUrl();
                if(!"http".equals(uri.getScheme())||!"127.0.0.1".equals(uri.getHost())||uri.getPort()!=8090)return true;
                if("/".equals(uri.getPath())) {
                    Intent main=new Intent(NoxisQuickActivity.this,NoxisActivity.class);
                    main.addFlags(Intent.FLAG_ACTIVITY_REORDER_TO_FRONT);
                    main.putExtra("noxis_main_route",uri.getFragment());startActivity(main);return true;
                }
                return false;
            }
        });
        web.setWebChromeClient(new WebChromeClient(){
            @Override public boolean onShowFileChooser(WebView view,ValueCallback<Uri[]> callback,FileChooserParams params){
                if(chooser!=null)chooser.onReceiveValue(null);chooser=callback;
                Intent pick=new Intent(Intent.ACTION_OPEN_DOCUMENT);pick.addCategory(Intent.CATEGORY_OPENABLE);
                pick.setType("*/*");pick.putExtra(Intent.EXTRA_ALLOW_MULTIPLE,true);pick.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                try{startActivityForResult(pick,PICK);}catch(Exception error){chooser=null;callback.onReceiveValue(null);toast("Выбор файла недоступен");}return true;
            }
        });
        web.setDownloadListener((url,agent,disposition,mime,length)->{
            if(!local(url))return;
            downloadUrl=url;
            Intent save=new Intent(Intent.ACTION_CREATE_DOCUMENT);save.addCategory(Intent.CATEGORY_OPENABLE);
            save.setType(mime==null?"application/octet-stream":mime);
            save.putExtra(Intent.EXTRA_TITLE,URLUtil.guessFileName(url,disposition,mime));
            try{startActivityForResult(save,SAVE);}catch(Exception error){toast("Сохранение файла недоступно");}
        });
        web.loadDataWithBaseURL(null,"<html><body style='background:#0b0b14;color:#cfc3ec;font:16px sans-serif;padding:48px'>NOXIS · Подготовка файлового окна…</body></html>","text/html","UTF-8",null);
        handle(getIntent());
        new Thread(()->{
            try{
                if(!ping()){
                    File app=new File(getFilesDir(),"app");
                    // p4a checks private_version, so existing installations skip extraction.
                    PythonUtil.unpackAsset(this,"private",app,true);
                    PythonUtil.unpackPyBundle(this,getApplicationInfo().nativeLibraryDir+"/libpybundle",app,false);
                    ServiceNoxiscore.start(this,"","NOXIS","Готов к открытию файлов","noxis-core");
                    for(int n=0;n<180&&!ping();n++)Thread.sleep(500);
                    if(!ping())throw new IOException("Core timeout");
                }
                ready=true;runOnUiThread(()->navigate());
            }catch(Exception error){toast("Не удалось запустить файловое окно. Откройте NOXIS и повторите.");}
        },"noxis-quick-core").start();
    }
    private boolean ping(){
        HttpURLConnection conn=null;
        try{conn=(HttpURLConnection)new URL(BASE+"/api/noxis/integration/ping").openConnection();conn.setConnectTimeout(500);conn.setReadTimeout(500);
            try(InputStream input=conn.getInputStream()){byte[] buffer=new byte[2048];int count=input.read(buffer);return count>0&&new String(buffer,0,count,"UTF-8").contains("NOXIS");}
        }catch(Exception error){return false;}finally{if(conn!=null)conn.disconnect();}
    }
    private void handle(Intent intent){
        String incoming=intent.getStringExtra("noxis_ticket");
        if(incoming!=null&&incoming.matches("[0-9a-f]{32}")){ticket=incoming;navigate();return;}
        NoxisIncoming.accept(this,intent,id->{ticket=id;navigate();});
    }
    private void navigate(){if(ready&&!isFinishing()&&!isDestroyed())web.loadUrl(BASE+"/quick"+(ticket==null?"":"?ticket="+ticket));}
    @Override public void onNewIntent(Intent intent){super.onNewIntent(intent);setIntent(intent);handle(intent);}
    private boolean local(String url){try{Uri uri=Uri.parse(url);return "http".equals(uri.getScheme())&&"127.0.0.1".equals(uri.getHost())&&uri.getPort()==8090;}catch(Exception error){return false;}}
    private void toast(String message){runOnUiThread(()->Toast.makeText(this,message,Toast.LENGTH_LONG).show());}
    @Override protected void onActivityResult(int code,int result,Intent data){
        if(fileActions!=null&&fileActions.onActivityResult(code,result,data))return;
        if(code==PICK){ValueCallback<Uri[]> callback=chooser;chooser=null;if(callback==null)return;
            if(result!=RESULT_OK||data==null){callback.onReceiveValue(null);return;}
            ClipData clip=data.getClipData();if(clip!=null){Uri[] uris=new Uri[clip.getItemCount()];for(int n=0;n<uris.length;n++)uris[n]=clip.getItemAt(n).getUri();callback.onReceiveValue(uris);}else callback.onReceiveValue(data.getData()==null?null:new Uri[]{data.getData()});return;}
        if(code==SAVE){final String url=downloadUrl;downloadUrl=null;
            if(result==RESULT_OK&&data!=null&&data.getData()!=null&&local(url)){
                final Uri target=data.getData();final String cookie=CookieManager.getInstance().getCookie(url);
                new Thread(()->{HttpURLConnection conn=null;try{
                    conn=(HttpURLConnection)new URL(url).openConnection();conn.setInstanceFollowRedirects(false);conn.setConnectTimeout(15000);conn.setReadTimeout(60000);
                    if(cookie!=null)conn.setRequestProperty("Cookie",cookie);conn.setRequestProperty("Accept-Encoding","identity");
                    if(conn.getResponseCode()!=200)throw new IOException("Download failed");
                    try(InputStream input=conn.getInputStream();OutputStream output=getContentResolver().openOutputStream(target,"w")){
                        if(output==null)throw new IOException("Output unavailable");byte[] buffer=new byte[1024*1024];int count;
                        while((count=input.read(buffer))!=-1)output.write(buffer,0,count);output.flush();
                    }toast("Файл сохранён");
                }catch(Exception error){toast("Не удалось сохранить файл");}finally{if(conn!=null)conn.disconnect();}},"noxis-quick-save").start();
            }return;}
        super.onActivityResult(code,result,data);
    }
    private void foreground(boolean visible){
        try{File directory=new File(getFilesDir(),"Noxis/runtime");directory.mkdirs();
            try(FileOutputStream output=new FileOutputStream(new File(directory,"quick_foreground.flag"))){output.write(((visible?"1":"0")+"|"+System.currentTimeMillis()/1000).getBytes("US-ASCII"));}
        }catch(Exception ignored){}
    }
    @Override public void onBackPressed(){if(fileActions!=null&&fileActions.busy){toast("Дождитесь завершения извлечения");return;}super.onBackPressed();}
    @Override protected void onResume(){super.onResume();foreground(true);}
    @Override protected void onPause(){CookieManager.getInstance().flush();foreground(false);super.onPause();}
    @Override protected void onDestroy(){if(chooser!=null)chooser.onReceiveValue(null);web.destroy();super.onDestroy();}
}
