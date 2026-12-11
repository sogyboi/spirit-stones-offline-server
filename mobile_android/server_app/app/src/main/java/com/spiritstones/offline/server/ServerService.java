package com.spiritstones.offline.server;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.os.Build;
import android.os.IBinder;

import com.chaquo.python.PyObject;
import com.chaquo.python.Python;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import android.util.Base64;
import android.util.Log;
import java.security.SecureRandom;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.URL;
import javax.net.ssl.HttpsURLConnection;
import java.util.concurrent.atomic.AtomicInteger;
import org.json.JSONObject;

public final class ServerService extends Service {
    public static final String ACTION_STOP = BuildConfig.APPLICATION_ID+".STOP";
    private static final String CHANNEL = "server";
    private volatile PyObject module;
    private static volatile boolean endToEndReady;
    private static volatile String readinessDetail="Stopped";
    private static final AtomicInteger readinessGeneration=new AtomicInteger();
    private static final Object readinessLock=new Object();
    private static volatile Thread readinessThread;
    private static volatile boolean stopComplete=true;
    private static volatile boolean startupInProgress=false;
    private static volatile String operationBusyReason="";
    private volatile String readinessChallenge="";
    private volatile boolean destroyed;
    private volatile Thread deferredStartThread;
    private static volatile ServerService currentService;
    public static void refreshFederationNotification(){ServerService value=currentService;if(value!=null)value.update("Federation "+FederationCoordinator.transportStatusIfCreated());}
    public static boolean isEndToEndReady(){return endToEndReady;}
    public static String getReadinessDetail(){return readinessDetail;}
    public static boolean isStopComplete(){return stopComplete&&TlsTerminator.isStopped();}
    public static String getOperationBusyReason(){return operationBusyReason;}

    @Override public void onCreate() {
        super.onCreate();
        destroyed=false;
        currentService=this;
        NotificationManager nm = (NotificationManager)getSystemService(NOTIFICATION_SERVICE);
        if(Build.VERSION.SDK_INT>=Build.VERSION_CODES.O)NotificationApi26.ensureChannel(nm);
        Intent open = new Intent(this, MainActivity.class);
        PendingIntent content = PendingIntent.getActivity(this, 1, open, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Intent stopIntent=new Intent(this,ServerService.class).setAction(ACTION_STOP);
        PendingIntent stopAction=PendingIntent.getService(this,2,stopIntent,PendingIntent.FLAG_UPDATE_CURRENT|PendingIntent.FLAG_IMMUTABLE);
        Notification note = notificationBuilder().setSmallIcon(android.R.drawable.stat_sys_upload)
            .setContentTitle(BuildConfig.APP_LABEL).setContentText("Validating embedded runtime").setContentIntent(content).addAction(new Notification.Action.Builder(null,"Stop all",stopAction).build()).build();
        startForeground(7100, note);
        // Integrity extraction and Python startup can exceed Android's service
        // callback timeout on older ARM32 devices. They run in the generation-
        // owned worker scheduled by onStartCommand.
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {stopSelf();return START_NOT_STICKY;}
        final int generation;
        final Thread worker;
        synchronized(readinessLock){
            if(endToEndReady)return START_STICKY;
            if(startupInProgress||!stopComplete){
                scheduleDeferredStart(startId);
                return START_STICKY;
            }
            startupInProgress=true;endToEndReady=false;
            readinessDetail="Starting embedded runtime";
            generation=readinessGeneration.incrementAndGet();
            worker=new Thread(()->startInBackground(startId,generation),"spirit-startup");
            readinessThread=worker;
            worker.start();
        }
        return START_STICKY;
    }

    private void scheduleDeferredStart(int startId) {
        Thread existing=deferredStartThread;
        if(existing!=null&&existing.isAlive())return;
        readinessDetail="Waiting for previous embedded runtime to stop";
        Thread retry=new Thread(()->{
            long deadline=System.currentTimeMillis()+120000L;
            try{
                while(!Thread.currentThread().isInterrupted()&&System.currentTimeMillis()<deadline){
                    synchronized(readinessLock){
                        if(destroyed||currentService!=this||endToEndReady)return;
                        if(!startupInProgress&&stopComplete){
                            startupInProgress=true;endToEndReady=false;
                            readinessDetail="Starting embedded runtime after prior cleanup";
                            int generation=readinessGeneration.incrementAndGet();
                            Thread worker=new Thread(()->startInBackground(startId,generation),"spirit-startup");
                            readinessThread=worker;
                            worker.start();
                            return;
                        }
                    }
                    try{Thread.sleep(100);}catch(InterruptedException interrupted){Thread.currentThread().interrupt();return;}
                }
                if(!destroyed&&currentService==this&&!endToEndReady){
                    readinessDetail="Start refused: prior runtime cleanup did not finish";
                    update(readinessDetail);
                    stopSelf(startId);
                }
            }finally{
                synchronized(readinessLock){
                    if(deferredStartThread==Thread.currentThread())deferredStartThread=null;
                }
            }
        },"spirit-startup-retry");
        deferredStartThread=retry;
        retry.setDaemon(true);
        retry.start();
    }

    private void startInBackground(int startId,int generation) {
        try {
            if(!startupCurrent(generation)){abortBackgroundStart();return;}
            ModePolicy.requireSupported(this);
            SecureApplication.initialize(this);
            if(!startupCurrent(generation)){abortBackgroundStart();return;}
            readinessDetail="Starting authenticated loopback probe";
            if (!SecureApplication.isIntegrityReady()) throw new SecurityException(SecureApplication.getIntegrityError());
            File state = new File(getFilesDir(), "state");
            if (!state.exists() && !state.mkdirs()) throw new IllegalStateException("Cannot create state directory");
            boolean freshStateAtStart=!new File(state,"progression_state.json").exists();
            module = Python.getInstance().getModule("android_full_server");
            JSONObject operation=new JSONObject(module.callAttr("operation_status").toString());
            if(operation.optBoolean("busy")){operationBusyReason=operation.optString("reason","state operation");throw new IllegalStateException("runtime operation busy: "+operationBusyReason);}
            operationBusyReason="";
            String version = getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
            byte[] random=new byte[32];new SecureRandom().nextBytes(random);String proxySecret=Base64.encodeToString(random,Base64.NO_WRAP|Base64.URL_SAFE);
            byte[] challengeBytes=new byte[32];new SecureRandom().nextBytes(challengeBytes);readinessChallenge=Base64.encodeToString(challengeBytes,Base64.NO_WRAP|Base64.URL_SAFE);
            if(!startupCurrent(generation)){abortBackgroundStart();return;}
            module.callAttr("start", state.getAbsolutePath(), version,
                SecureApplication.getPayloadDir().getAbsolutePath(), "android-keystore-token-v1", proxySecret, readinessChallenge,
                BuildConfig.PYTHON_PORT, BuildConfig.TLS_PORT);
            // Python's serialized start operation requires positive proof that
            // the prior runtime is fully stopped. Keep that proof true until
            // start has acquired ownership and created the new listener.
            boolean cancelled;
            synchronized(readinessLock){
                cancelled=!startupCurrent(generation);
                if(!cancelled)stopComplete=false;
            }
            if(cancelled){abortBackgroundStart();return;}
            // Initialize the signed home identity during normal quick start so
            // the game can receive its stable friend code on first login. The
            // player should not need to open the advanced federation panel.
            FederationCoordinator.get(this);
            if(!startupCurrent(generation)){abortBackgroundStart();return;}
            TlsTerminator.start(this,proxySecret,freshStateAtStart);
            if(!startupCurrent(generation)){abortBackgroundStart();return;}
            update("Starting local-only server; checking readiness");
            completeReadiness(startId,generation);
        } catch (Throwable error) {
            boolean current=startupCurrent(generation);
            boolean stopped=stopRuntimeOwnership();
            synchronized(readinessLock){
                if(current){
                    startupInProgress=false;endToEndReady=false;stopComplete=stopped;
                }
            }
            if(!current)return;
            String detail=String.valueOf(error.getMessage());if(detail.contains("runtime operation busy"))operationBusyReason=detail;
            readinessDetail="Start refused: " + detail;
            Log.e("SpiritServer","Server start refused",error);
            update(readinessDetail);stopSelf();
        } finally {
            synchronized(readinessLock){
                if(readinessThread==Thread.currentThread())readinessThread=null;
            }
        }
    }

    private boolean startupCurrent(int generation){
        return !destroyed&&currentService==this&&generation==readinessGeneration.get()&&!Thread.currentThread().isInterrupted();
    }

    private void abortBackgroundStart(){
        boolean stopped=stopRuntimeOwnership();
        synchronized(readinessLock){
            if(readinessThread==Thread.currentThread()){
                startupInProgress=false;endToEndReady=false;stopComplete=stopped;
                readinessDetail=stopped?"Stopped":"STOP FAILED: cancelled startup retained runtime ownership";
            }
        }
    }

    private boolean stopRuntimeOwnership(){
        boolean federationStopped=FederationCoordinator.killIfCreated();
        boolean tlsStopped=TlsTerminator.stop();
        boolean pythonStopped=module==null;
        PyObject value=module;
        if(value!=null)try{JSONObject result=new JSONObject(value.callAttr("stop").toString());pythonStopped="stopped".equals(result.optString("state"));}catch(Throwable ignored){}
        return federationStopped&&tlsStopped&&TlsTerminator.isStopped()&&pythonStopped;
    }

    private void completeReadiness(int startId,int generation){
        String failure="No authenticated response";
        for(int attempt=1;attempt<=30&&generation==readinessGeneration.get();attempt++){
            try{JSONObject response=probeAuthenticatedRoute();JSONObject status=new JSONObject(module.callAttr("status").toString());JSONObject data=response.optJSONObject("data");String build=data==null?"":data.optString("build","");boolean owned=data!=null&&readinessChallenge.equals(data.optString("readinessChallenge",""));boolean exact=response.optString("error","marker").isEmpty()&&!build.isEmpty()&&build.equals(status.optString("build",""));if(owned&&exact&&"running".equals(status.optString("state"))&&generation==readinessGeneration.get()){synchronized(readinessLock){if(generation!=readinessGeneration.get())return;startupInProgress=false;endToEndReady=true;readinessDetail="Authenticated owned TLS -> proxy -> Python OK";}try{String restored=FederationCoordinator.get(this).resumeRequestedMode();update(restored);}catch(Throwable restoreError){update("Local server ready; saved multiplayer mode is waiting: "+String.valueOf(restoreError.getMessage()));}return;}failure="Unexpected or foreign debug response";}
            catch(Exception error){failure=error.getClass().getSimpleName()+": "+String.valueOf(error.getMessage());}
            try{Thread.sleep(200);}catch(InterruptedException interrupted){Thread.currentThread().interrupt();failure="Readiness interrupted";break;}
        }
        synchronized(readinessLock){if(generation!=readinessGeneration.get())return;startupInProgress=false;endToEndReady=false;readinessDetail="FAILED: "+failure;}
        update("Local server readiness failed; stopped safely");stopSelf(startId);
    }

    private JSONObject probeAuthenticatedRoute() throws Exception {
        HttpsURLConnection connection=(HttpsURLConnection)new URL("https://127.0.0.1:"+BuildConfig.TLS_PORT+"/debug_build").openConnection();
        connection.setRequestProperty("X-Spirit-Capability",TokenAuthority.issueAdminToken("/debug_build"));
        connection.setRequestProperty("X-Spirit-Readiness-Challenge",readinessChallenge);
        TlsTerminator.pinLoopbackConnection(connection);
        connection.setConnectTimeout(1000);connection.setReadTimeout(2000);
        try(BufferedReader reader=new BufferedReader(new InputStreamReader(connection.getInputStream()))){return new JSONObject(reader.readLine());}finally{connection.disconnect();}
    }

    private void update(String text) {
        int peers=FederationCoordinator.peerCountIfCreated();
        Intent stopIntent=new Intent(this,ServerService.class).setAction(ACTION_STOP);PendingIntent stopAction=PendingIntent.getService(this,2,stopIntent,PendingIntent.FLAG_UPDATE_CURRENT|PendingIntent.FLAG_IMMUTABLE);
        Notification note = notificationBuilder().setSmallIcon(android.R.drawable.stat_sys_upload_done)
            .setContentTitle(BuildConfig.APP_LABEL+" — federation status").setContentText(text+"; "+FederationCoordinator.transportStatusIfCreated()+"; peers "+peers).addAction(new Notification.Action.Builder(null,"Stop all",stopAction).build()).build();
        ((NotificationManager)getSystemService(NOTIFICATION_SERVICE)).notify(7100, note);
    }
    private Notification.Builder notificationBuilder(){return Build.VERSION.SDK_INT>=Build.VERSION_CODES.O?NotificationApi26.builder(this):new Notification.Builder(this);}
    @android.annotation.TargetApi(Build.VERSION_CODES.O)
    private static final class NotificationApi26{
        static void ensureChannel(NotificationManager manager){manager.createNotificationChannel(new NotificationChannel(CHANNEL,"Local server",NotificationManager.IMPORTANCE_LOW));}
        static Notification.Builder builder(android.content.Context context){return new Notification.Builder(context,CHANNEL);}
    }
    @Override public void onDestroy() {
        destroyed=true;
        final Thread worker;
        final Thread retry;
        synchronized(readinessLock){
            readinessGeneration.incrementAndGet();endToEndReady=false;
            readinessDetail="Stopping";worker=readinessThread;
            retry=deferredStartThread;deferredStartThread=null;
            startupInProgress=true;stopComplete=false;
            if(worker!=null)worker.interrupt();
            if(retry!=null)retry.interrupt();
        }
        Thread cleanup=new Thread(()->{
            boolean stopped=stopRuntimeOwnership();
            if(worker!=null&&worker!=Thread.currentThread())try{worker.join();}catch(InterruptedException interrupted){Thread.currentThread().interrupt();stopped=false;}
            stopped=stopRuntimeOwnership()&&stopped;
            readinessChallenge="";
            synchronized(readinessLock){
                if(readinessThread==worker)readinessThread=null;
                startupInProgress=false;stopComplete=stopped;
                String prior=readinessDetail;
                readinessDetail=stopComplete?(prior.startsWith("Start refused:")?prior:(operationBusyReason.isEmpty()?"Stopped":"Start refused: "+operationBusyReason)):"STOP FAILED: runtime or federation ownership remains";
            }
        },"spirit-stop");
        cleanup.setDaemon(true);cleanup.start();
        if(currentService==this)currentService=null;
        super.onDestroy();
    }
    @Override public void onTimeout(int startId, int fgsType) {
        update("Android requested timeout; stopping safely");
        stopSelf(startId);
    }
    @Override public IBinder onBind(Intent intent) { return null; }
}
