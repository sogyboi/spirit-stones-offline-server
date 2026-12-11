package com.spiritstones.offline.server;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;

/** Short-lived, path-bound, replay-resistant capabilities backed by Android Keystore. */
public final class TokenAuthority {
    private static final String ALIAS="spirit_server_capability_hmac_v1";
    private static final long LIFE_MS=60_000L;
    private static final Map<String,Long> USED=new ConcurrentHashMap<>();
    private TokenAuthority(){}

    public static synchronized String issue(String packageName,String path){
        try{long issued=System.currentTimeMillis(),expiry=issued+LIFE_MS;byte[] nonce=new byte[18];new SecureRandom().nextBytes(nonce);String body=packageName+"|"+issued+"|"+expiry+"|"+b64(nonce)+"|"+path;return b64(body.getBytes(StandardCharsets.UTF_8))+"."+b64(sign(body));}catch(Exception e){throw new SecurityException("Capability issue failed",e);}
    }
    public static String issueAdminToken(String path){return issue(BuildConfig.APPLICATION_ID,path);}
    public static boolean selfTest(){String path="/debug_selftest";String token=issueAdminToken(path);return verifyToken(token,path)&&!verifyToken(token,path);}
    public static synchronized boolean verifyToken(String token,String path){
        try{String[] outer=token.split("\\.",2);if(outer.length!=2)return false;String body=new String(Base64.decode(outer[0],Base64.URL_SAFE|Base64.NO_WRAP),StandardCharsets.UTF_8);if(!java.security.MessageDigest.isEqual(sign(body),Base64.decode(outer[1],Base64.URL_SAFE|Base64.NO_WRAP)))return false;String[] row=body.split("\\|",5);if(row.length!=5||!row[4].equals(path))return false;if(!row[0].equals(BuildConfig.APPLICATION_ID)&&!row[0].equals(BuildConfig.GAME_PACKAGE))return false;long now=System.currentTimeMillis(),issued=Long.parseLong(row[1]),expiry=Long.parseLong(row[2]);if(issued>now+5000||expiry<now||expiry-issued>LIFE_MS+1000)return false;cleanup(now);return USED.putIfAbsent(row[3],expiry)==null;}catch(Exception e){return false;}
    }
    private static void cleanup(long now){for(Map.Entry<String,Long> row:USED.entrySet())if(row.getValue()<now)USED.remove(row.getKey(),row.getValue());}
    private static byte[] sign(String value)throws Exception{Mac mac=Mac.getInstance("HmacSHA256");mac.init(key());return mac.doFinal(value.getBytes(StandardCharsets.UTF_8));}
    private static SecretKey key()throws Exception{KeyStore store=KeyStore.getInstance("AndroidKeyStore");store.load(null);if(!store.containsAlias(ALIAS)){KeyGenerator generator=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256,"AndroidKeyStore");generator.init(new KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_SIGN|KeyProperties.PURPOSE_VERIFY).setDigests(KeyProperties.DIGEST_SHA256).build());generator.generateKey();}return(SecretKey)store.getKey(ALIAS,null);}
    private static String b64(byte[] value){return Base64.encodeToString(value,Base64.URL_SAFE|Base64.NO_WRAP|Base64.NO_PADDING);}
}
