package com.spiritstones.offline.server;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.database.Cursor;
import android.net.Uri;
import android.os.Binder;
import android.os.Build;
import android.os.Bundle;

import java.security.MessageDigest;
import java.util.Arrays;

/** Signature-gated handoff for the future patched game client. */
public final class CapabilityProvider extends ContentProvider {
    private static final String GAME=BuildConfig.GAME_PACKAGE;
    private static final String DEBUG_PATH="/debug_build";
    @Override public boolean onCreate(){return true;}
    @Override public Bundle call(String method,String arg,Bundle extras){
        String caller=enforceCanonicalGameCaller();
        if("getAccountResetState".equals(method)){
            Bundle result=new Bundle();result.putString("accountResetToken",FederationCoordinator.accountResetToken(getContext()));return result;
        }
        if(!"getCapability".equals(method))throw new SecurityException("Unsupported capability operation");
        String path=extras==null?DEBUG_PATH:extras.getString("path",DEBUG_PATH);
        if(!isCanonicalGamePath(path))throw new SecurityException("Capability path denied");
        Bundle result=new Bundle();result.putString("capability",TokenAuthority.issue(caller,path));result.putLong("expiresInMs",60000);result.putString("endpoint","https://127.0.0.1:"+BuildConfig.TLS_PORT);result.putString("tlsLeafSha256",TlsTerminator.getFingerprint());result.putBoolean("ready",ServerService.isEndToEndReady());result.putString("readinessDetail",ServerService.getReadinessDetail());return result;
    }
    private boolean isCanonicalGamePath(String path){
        return path!=null&&path.length()<=200&&path.matches("/[A-Za-z0-9_./-]+")&&!path.contains("..")&&!path.contains("//");
    }
    private String enforceCanonicalGameCaller(){
        int uid=Binder.getCallingUid();String[] packages=getContext().getPackageManager().getPackagesForUid(uid);
        if(packages==null||!Arrays.asList(packages).contains(GAME))throw new SecurityException("Caller package denied");
        try{if(sameSigner(GAME,getContext().getPackageName()))return GAME;throw new SecurityException("Caller signer denied");}
        catch(PackageManager.NameNotFoundException e){throw new SecurityException("Caller unavailable");}
    }
    private boolean sameSigner(String left,String right)throws PackageManager.NameNotFoundException{
        PackageManager pm=getContext().getPackageManager();Signature[] sa=signers(pm,left),sb=signers(pm,right);if(sa==null||sb==null||sa.length!=1||sb.length!=1)return false;
        try{return MessageDigest.isEqual(MessageDigest.getInstance("SHA-256").digest(sa[0].toByteArray()),MessageDigest.getInstance("SHA-256").digest(sb[0].toByteArray()));}catch(Exception e){throw new SecurityException("Signer verification failed");}
    }
    private Signature[] signers(PackageManager pm,String packageName)throws PackageManager.NameNotFoundException{return Build.VERSION.SDK_INT>=Build.VERSION_CODES.P?SigningApi28.signers(pm,packageName):pm.getPackageInfo(packageName,PackageManager.GET_SIGNATURES).signatures;}
    @android.annotation.TargetApi(Build.VERSION_CODES.P)
    private static final class SigningApi28{static Signature[] signers(PackageManager pm,String packageName)throws PackageManager.NameNotFoundException{return pm.getPackageInfo(packageName,PackageManager.GET_SIGNING_CERTIFICATES).signingInfo.getApkContentsSigners();}}
    @Override public Cursor query(Uri u,String[]p,String s,String[]a,String o){throw new UnsupportedOperationException();}
    @Override public String getType(Uri u){return null;}
    @Override public Uri insert(Uri u,ContentValues v){throw new UnsupportedOperationException();}
    @Override public int delete(Uri u,String s,String[]a){throw new UnsupportedOperationException();}
    @Override public int update(Uri u,ContentValues v,String s,String[]a){throw new UnsupportedOperationException();}
}
